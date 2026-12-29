//! Server-certificate trust policies for the TLS upgrade (issue #36, ADR-0005).
//!
//! slice-2 shipped a deliberately permissive verifier (accept-any) so the connect sequence could
//! be built before validation existed. This module replaces it with a caller-chosen
//! [`TrustPolicy`]: real chain/SAN validation by default, and accept-any only behind an
//! explicitly danger-named opt-in. The platform verifier's verdict is reached once the handshake
//! has completed and before anything else is sent, on a thread of its own (#802).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, OtherError, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::ServerAddr;

/// How the connect decides whether to trust the server's TLS certificate.
///
/// The default is [`TrustPolicy::Chain`] — never accept-any. An untrusted, name-mismatched, or
/// (for TOFU) changed certificate, or one the host's [`TrustDecider`] refuses, fails the
/// `tls-handshake` stage with
/// [`ConnectFailure::TlsHandshake`](crate::ConnectFailure::TlsHandshake); the connect never
/// reaches NLA, so credentials are never exposed to an unauthenticated peer.
#[derive(Debug, Clone, Default)]
pub enum TrustPolicy {
    /// Chain-of-trust + SAN/hostname validation against [`ServerAddr::host`], whatever address was
    /// dialed, using the **operating-system trust store** (`rustls-platform-verifier`). Real RDP
    /// server certificates are overwhelmingly issued by enterprise CAs that live in the OS store; a
    /// Mozilla-roots-only verifier would reject most legitimate deployments.
    ///
    /// The certificate is judged once the rustls handshake has completed and before anything else
    /// is sent, so a server that is refused sees a completed handshake and then the connection
    /// closed. On `NlaPath::OsCredSsp` it is judged before the first CredSSP message is sent, which
    /// over TLS 1.3 is before the client's Finished, so there a refused server does not see the
    /// handshake complete. The check runs on a thread of its own and the stage timeout bounds it together with
    /// the handshake. When that timeout fires, or the host drops the connect, the thread ends only
    /// when the operating system's check does, which on Windows may be waiting for a revocation
    /// server.
    ///
    /// Whether a **revoked** certificate is refused depends on the platform
    /// (`rustls-platform-verifier` 0.7.1):
    ///
    /// - Windows checks the server certificate's revocation, over the network where needed.
    /// - macOS and iOS check it, mostly from what the system already has: a stapled OCSP response,
    ///   its cache and Apple's own revocation data.
    /// - Android checks it from 7.0 (API 24), if the chain ends in a root the system ships or the
    ///   server staples an OCSP response. A certificate from a CA the user or an administrator
    ///   installed is otherwise not checked.
    /// - Linux and the remaining platforms do not check it.
    ///
    /// On Windows, macOS and iOS a status that cannot be fetched does not refuse the certificate,
    /// and nothing reports that it was missing. On Android that holds for a network error while
    /// the certificate names an OCSP responder; a certificate that names none, and whose CRL is
    /// missing or cannot be fetched, is refused as revoked. A host that needs a stricter check
    /// makes it itself in [`TrustPolicy::Decider`].
    #[default]
    Chain,
    /// Trust-On-First-Use: pin the server's `subjectPublicKey` per host in the given
    /// [`PinStore`]. The first connect to a host stores its key; every later connect compares —
    /// an unchanged key connects, a changed one fails the handshake with an error naming the
    /// host and both SHA-256 fingerprints (and the old pin is **not** overwritten). Meant
    /// for single-server scenarios, where no CA chain exists to validate (ADR-0005).
    Tofu(Arc<dyn PinStore>),
    /// Accept **any** certificate, with no validation of any kind — the connection is open to
    /// man-in-the-middle interception. Lab and test use only; never reachable via `Default`.
    /// A connect with an [`RdstlsSignIn`](crate::RdstlsSignIn) still takes only the certificate the
    /// redirection names, from a server that holds its key.
    DangerAcceptAny,
    /// The host decides, taking as long as it needs: once the handshake has completed, and
    /// before anything else is sent, the [`TrustDecider`] is handed the presented certificate
    /// and the [`ChainVerdict`] [`TrustPolicy::Chain`] reaches for [`ServerAddr::host`], and
    /// accepts or refuses it. A certificate the operating system trusts is not accepted on the
    /// library's own: it reaches the decider with [`ChainVerdict::Trusted`].
    ///
    /// The handshake still verifies the server's signatures with the leaf certificate's key, as
    /// [`TrustPolicy::Tofu`] does, so a peer that does not hold that key fails the handshake
    /// before the decider is asked. Under Standard RDP Security (ADR-0020) the server's
    /// certificate reaches the same decider as [`CertificateKind::StandardRdpSecurity`].
    ///
    /// The stage timeout bounds the handshake and reaching the verdict, as under
    /// [`TrustPolicy::Chain`]. None runs while the decider is deciding, and the library sets no timer of its
    /// own on it: a host cancels by dropping the connect future. Through an RD Gateway nothing
    /// is read from the tunnel while the target's decider decides, so a keep-alive or a WebSocket
    /// ping the gateway sends meanwhile goes unanswered, as while `open_gateway` awaits the PAA
    /// cookie, the gateway's account or a consent answer. A refusal fails the
    /// `tls-handshake` stage with `ConnectFailure::TlsHandshake` whose `refused_by_host` is
    /// `true` (`gateway-tls-handshake` with `GatewayFailureKind::Tls` for an RD Gateway's own
    /// certificate, or `gateway-in-connection` for its second connection's), or, under Standard RDP Security,
    /// [`ConnectFailure::ServerCertificateRefused`](crate::ConnectFailure::ServerCertificateRefused).
    Decider(Arc<dyn TrustDecider>),
}

/// The host's side of [`TrustPolicy::Decider`]: whether to trust the certificate a server
/// presented. The decision is a future, so it may wait for a person; nothing in the connect
/// bounds how long it takes.
pub trait TrustDecider: Send + Sync + std::fmt::Debug {
    /// Accept or refuse `certificate`.
    fn decide(&self, certificate: PresentedCertificate) -> DecisionFuture<'_>;
}

/// The future a [`TrustDecider`] answers with.
pub type DecisionFuture<'a> = Pin<Box<dyn Future<Output = TrustDecision> + Send + 'a>>;

/// A [`TrustDecider`]'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustDecision {
    /// Trust the certificate: the connect carries on.
    Accept,
    /// Do not trust it: the connect ends.
    Refuse,
}

/// What a [`TrustDecider`] is asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PresentedCertificate {
    /// [`ServerAddr::host`]: the name TLS SNI carries and [`ChainVerdict`] was reached for. The
    /// address dialed can be another one
    /// ([`ConnectOptions::dial_address`](crate::ConnectOptions::dial_address)).
    pub host: String,
    /// The port as the caller gave it. Through an RD Gateway the target's port is not dialed
    /// (`connect_over_gateway`), and this is the one its `ServerAddr` holds.
    pub port: u16,
    /// Which certificate, with what comes with it.
    pub kind: CertificateKind,
}

impl PresentedCertificate {
    /// A presented certificate, for a host that tests its own [`TrustDecider`].
    ///
    /// ```
    /// use justrdp_tokio::{CertificateKind, ChainVerdict, PresentedCertificate};
    ///
    /// let certificate = PresentedCertificate::new(
    ///     "rdp.example.test",
    ///     3389,
    ///     CertificateKind::Tls {
    ///         chain: vec![vec![0x30, 0x82]],
    ///         verdict: ChainVerdict::Trusted,
    ///     },
    /// );
    /// assert_eq!((certificate.host.as_str(), certificate.port), ("rdp.example.test", 3389));
    /// ```
    pub fn new(host: impl Into<String>, port: u16, kind: CertificateKind) -> Self {
        Self {
            host: host.into(),
            port,
            kind,
        }
    }
}

/// Which certificate a [`PresentedCertificate`] carries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateKind {
    /// The server's TLS certificate.
    Tls {
        /// The chain the server presented, each certificate DER-encoded, its leaf first.
        chain: Vec<Vec<u8>>,
        /// What [`TrustPolicy::Chain`] reached for this chain and [`PresentedCertificate::host`].
        verdict: ChainVerdict,
    },
    /// The certificate a server sends under Standard RDP Security (ADR-0020), where no chain
    /// validation applies.
    StandardRdpSecurity {
        /// The `serverCertificate` field as the server sent it (`[MS-RDPBCGR]` 2.2.1.4.3): a
        /// proprietary certificate or an X.509 certificate chain in that field's own encoding,
        /// not DER.
        certificate: Vec<u8>,
    },
}

/// What chain validation against the operating-system trust store, [`TrustPolicy::Chain`]'s
/// check, reached for a presented certificate and [`ServerAddr::host`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainVerdict {
    /// `Chain` would have accepted it.
    Trusted,
    /// `Chain` would have refused it.
    Refused {
        /// The platform verifier's reason.
        reason: String,
    },
}

/// Where TOFU pins live, keyed by [`ServerAddr::host`] as the caller wrote it (the same string that
/// reaches TLS SNI and the CredSSP SPN). The pin is the certificate's inner `subjectPublicKey`
/// — the same material CredSSP's `pubKeyAuth` binds to, extracted by
/// [`justrdp::tls::extract_subject_public_key`]. The library itself does no file I/O beyond the
/// bundled stores; hosts with their own persistence (a connection profile, a keychain)
/// implement this trait.
pub trait PinStore: Send + Sync + std::fmt::Debug {
    /// The pin stored for `host`, or `None` if this is the first use.
    fn lookup(&self, host: &str) -> io::Result<Option<Vec<u8>>>;
    /// Persist `pin` as the trusted key for `host`.
    fn store(&self, host: &str, pin: &[u8]) -> io::Result<()>;
}

pub(crate) async fn evaluate_standard_security_certificate(
    policy: &TrustPolicy,
    server: &ServerAddr,
    certificate: &[u8],
) -> Result<(), String> {
    let host = server.host.as_str();
    match policy {
        TrustPolicy::DangerAcceptAny => Ok(()),
        TrustPolicy::Decider(decider) => {
            let presented = PresentedCertificate {
                host: server.host.clone(),
                port: server.port,
                kind: CertificateKind::StandardRdpSecurity {
                    certificate: certificate.to_vec(),
                },
            };
            match decider.decide(presented).await {
                TrustDecision::Accept => Ok(()),
                TrustDecision::Refuse => Err(format!(
                    "the host refused Standard RDP Security's certificate from {host}"
                )),
            }
        }
        TrustPolicy::Chain => Err(format!(
            "chain validation cannot apply to Standard RDP Security's certificate from {host}: \
             use TrustPolicy::Tofu, or TrustPolicy::DangerAcceptAny in a lab"
        )),
        TrustPolicy::Tofu(store) => {
            let key = format!("standard-rdp-security:{host}");
            let pinned = store
                .lookup(&key)
                .map_err(|e| format!("TOFU pin lookup for {host} failed: {e}"))?;
            match pinned {
                None => store
                    .store(&key, certificate)
                    .map_err(|e| format!("TOFU first-use pin store for {host} failed: {e}")),
                Some(pinned) if pinned == certificate => Ok(()),
                Some(pinned) => Err(format!(
                    "TOFU pin mismatch for {host}: pinned certificate SHA-256 {} but the server \
                     presented SHA-256 {}",
                    pin_fingerprint(&pinned),
                    pin_fingerprint(certificate),
                )),
            }
        }
    }
}

/// An in-memory [`PinStore`]: pins live for the lifetime of the process. Useful for tests and
/// for hosts that load/save pins themselves around it.
#[derive(Debug, Default)]
pub struct MemoryPinStore {
    pins: Mutex<HashMap<String, Vec<u8>>>,
}

impl PinStore for MemoryPinStore {
    fn lookup(&self, host: &str) -> io::Result<Option<Vec<u8>>> {
        Ok(self
            .pins
            .lock()
            .expect("pin store poisoned")
            .get(host)
            .cloned())
    }

    fn store(&self, host: &str, pin: &[u8]) -> io::Result<()> {
        self.pins
            .lock()
            .expect("pin store poisoned")
            .insert(host.to_string(), pin.to_vec());
        Ok(())
    }
}

/// A minimal file-backed [`PinStore`] for tests and PoC hosts: one `host<TAB>hex-pin` line per
/// host. Every lookup re-reads the file (external edits are seen immediately); every store
/// rewrites it through a temp-file rename, so a crash never leaves a half-written pin file. A
/// corrupt file is an **error**, not first-use — failing open would let an attacker re-pin by
/// corrupting the store. Production hosts should implement [`PinStore`] over their own profile
/// storage instead: this store does synchronous file I/O inside the TLS handshake and does no
/// cross-process locking.
#[derive(Debug)]
pub struct FilePinStore {
    path: std::path::PathBuf,
    /// Serializes in-process read-modify-write cycles.
    write_lock: Mutex<()>,
}

impl FilePinStore {
    /// A pin store backed by the file at `path` (created on first store).
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_lock: Mutex::new(()),
        }
    }

    fn read_all(&self) -> io::Result<HashMap<String, Vec<u8>>> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
            Err(e) => return Err(e),
        };
        let mut pins = HashMap::new();
        for (idx, line) in text.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let parsed = line
                .split_once('\t')
                .and_then(|(host, hex)| Some((host, hex_to_bytes(hex)?)));
            let Some((host, pin)) = parsed else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed pin file {:?} at line {}", self.path, idx + 1),
                ));
            };
            pins.insert(host.to_string(), pin);
        }
        Ok(pins)
    }
}

impl PinStore for FilePinStore {
    fn lookup(&self, host: &str) -> io::Result<Option<Vec<u8>>> {
        Ok(self.read_all()?.remove(host))
    }

    fn store(&self, host: &str, pin: &[u8]) -> io::Result<()> {
        let _guard = self.write_lock.lock().expect("pin store poisoned");
        let mut pins = self.read_all()?;
        pins.insert(host.to_string(), pin.to_vec());

        let mut text = String::new();
        for (host, pin) in &pins {
            use std::fmt::Write as _;
            let _ = writeln!(text, "{host}\t{}", bytes_to_hex(pin));
        }
        // Write-then-rename: the file is replaced atomically, never observed half-written.
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.path)
    }
}

pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

/// The SHA-256 fingerprint of a pin, lowercase hex — the form TOFU mismatch errors use, exposed
/// so host applications can render their own "server key changed" warnings consistently.
pub fn pin_fingerprint(pin: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, pin);
    digest
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Apply `policy` to a certificate chain a TLS stack other than rustls presented, the OS
/// CredSSP package's (ADR-0023), as [`tls_handshake`] applies it to the one rustls was presented.
/// `chain` is DER, leaf first. `platform` builds the verifier that reaches
/// [`TrustPolicy::Chain`]'s verdict for `ServerAddr::host`, and for [`TrustPolicy::Decider`] the
/// verdict it is handed. The verdict has what is left of `stage` since `started`.
#[cfg(any(windows, test))]
pub(crate) async fn evaluate_tls_chain<V: ServerCertVerifier + 'static>(
    policy: &TrustPolicy,
    server: &ServerAddr,
    chain: &[Vec<u8>],
    started: tokio::time::Instant,
    stage: Duration,
    platform: impl FnOnce() -> Result<V, rustls::Error>,
) -> Result<(), TlsFailure> {
    let Some(leaf) = chain.first() else {
        return Err(TlsFailure::Handshake(
            "server presented no certificate".to_string(),
        ));
    };
    match policy {
        TrustPolicy::DangerAcceptAny => return Ok(()),
        TrustPolicy::Tofu(store) => {
            return check_pin(store.as_ref(), &server.host, leaf)
                .map_err(|e| TlsFailure::Handshake(e.to_string()));
        }
        TrustPolicy::Chain | TrustPolicy::Decider(_) => {}
    }
    let verifier = platform()
        .map_err(|e| TlsFailure::Handshake(format!("building the platform verifier: {e}")))?;
    let name = ServerName::try_from(server.host.clone()).map_err(|e| {
        TlsFailure::Handshake(format!("invalid server name {:?}: {e}", server.host))
    })?;
    let presented = Presented {
        chain: chain
            .iter()
            .map(|der| CertificateDer::from(der.clone()))
            .collect(),
        ocsp_response: Vec::new(),
        at: UnixTime::now(),
    };
    let left = stage.saturating_sub(started.elapsed());
    let verdict = tokio::time::timeout(left, platform_verdict(verifier, name, presented.clone()))
        .await
        .map_err(|_| TlsFailure::Timeout)??;
    apply_verdict(policy, server, presented, verdict).await
}

#[derive(Debug, Clone)]
struct Presented {
    chain: Vec<CertificateDer<'static>>,
    ocsp_response: Vec<u8>,
    at: UnixTime,
}

// The operating system's check may wait for the network, and dropping a tokio runtime waits for
// the tasks `spawn_blocking` started (#802).
async fn platform_verdict(
    platform: impl ServerCertVerifier + 'static,
    name: ServerName<'static>,
    presented: Presented,
) -> Result<ChainVerdict, TlsFailure> {
    let (answer, answered) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("justrdp-certificate-check".to_string())
        .spawn(move || {
            let _ = answer.send(chain_verdict(&platform, &name, &presented));
        })
        .map_err(|e| {
            TlsFailure::Handshake(format!("starting the server certificate's check: {e}"))
        })?;
    answered.await.map_err(|_| {
        TlsFailure::Handshake("the server certificate's check ended without a verdict".to_string())
    })
}

/// What `platform` reaches for what the server presented and `ServerAddr::host`.
fn chain_verdict(
    platform: &dyn ServerCertVerifier,
    name: &ServerName<'_>,
    presented: &Presented,
) -> ChainVerdict {
    let Some((leaf, intermediates)) = presented.chain.split_first() else {
        return ChainVerdict::Refused {
            reason: "server presented no certificate".to_string(),
        };
    };
    match platform.verify_server_cert(
        leaf,
        intermediates,
        name,
        &presented.ocsp_response,
        presented.at,
    ) {
        Ok(_) => ChainVerdict::Trusted,
        Err(e) => ChainVerdict::Refused {
            reason: e.to_string(),
        },
    }
}

async fn apply_verdict(
    policy: &TrustPolicy,
    server: &ServerAddr,
    presented: Presented,
    verdict: ChainVerdict,
) -> Result<(), TlsFailure> {
    if let TrustPolicy::Decider(decider) = policy {
        let chain = presented
            .chain
            .iter()
            .map(|certificate| certificate.as_ref().to_vec())
            .collect();
        return ask_decider(decider.as_ref(), server, chain, verdict).await;
    }
    match verdict {
        ChainVerdict::Trusted => Ok(()),
        ChainVerdict::Refused { reason } => Err(TlsFailure::Handshake(reason)),
    }
}

/// Hand the host's decider the certificate `server` presented over TLS, with the platform
/// verifier's verdict on it.
async fn ask_decider(
    decider: &dyn TrustDecider,
    server: &ServerAddr,
    chain: Vec<Vec<u8>>,
    verdict: ChainVerdict,
) -> Result<(), TlsFailure> {
    let presented = PresentedCertificate {
        host: server.host.clone(),
        port: server.port,
        kind: CertificateKind::Tls { chain, verdict },
    };
    match decider.decide(presented).await {
        TrustDecision::Accept => Ok(()),
        TrustDecision::Refuse => Err(TlsFailure::RefusedByHost),
    }
}

/// [`TrustPolicy::Tofu`]'s check of a leaf certificate: its `subjectPublicKey` against the pin
/// for `host`, stored on first use.
fn check_pin(store: &dyn PinStore, host: &str, end_entity: &[u8]) -> Result<(), rustls::Error> {
    let presented = justrdp::tls::extract_subject_public_key(end_entity)
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    let pinned = store
        .lookup(host)
        .map_err(|e| rustls::Error::General(format!("TOFU pin lookup for {host} failed: {e}")))?;
    match pinned {
        None => store.store(host, &presented).map_err(|e| {
            rustls::Error::General(format!("TOFU first-use pin store for {host} failed: {e}"))
        }),
        Some(pinned) if pinned == presented => Ok(()),
        Some(pinned) => Err(rustls::Error::General(format!(
            "TOFU pin mismatch for {host}: pinned key SHA-256 {} but the server presented \
             SHA-256 {} — the server key changed (possible interception); remove the \
             stored pin only if the change is expected",
            pin_fingerprint(&pinned),
            pin_fingerprint(&presented),
        ))),
    }
}

pub(crate) fn default_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[derive(Debug)]
pub(crate) enum TlsFailure {
    Handshake(String),
    Timeout,
    RefusedByHost,
    NotTheRedirectedServer,
}

impl TlsFailure {
    pub(crate) fn reason(&self) -> String {
        match self {
            TlsFailure::Handshake(reason) => reason.clone(),
            TlsFailure::Timeout => "timed out".to_string(),
            TlsFailure::RefusedByHost => "the host refused the server's certificate".to_string(),
            TlsFailure::NotTheRedirectedServer => NotTheRedirectedServer.to_string(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct NotTheRedirectedServer;

impl std::fmt::Display for NotTheRedirectedServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the server's certificate is not the one the redirection names as the target's")
    }
}

impl std::error::Error for NotTheRedirectedServer {}

pub(crate) async fn tls_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    trust: &TrustPolicy,
    server: &ServerAddr,
    provider: &Arc<rustls::crypto::CryptoProvider>,
    stream: IO,
    stage: Duration,
    redirected_to: Option<&[u8]>,
) -> Result<TlsStream<IO>, TlsFailure> {
    let platform = || rustls_platform_verifier::Verifier::new(provider.clone());
    handshake_then_judge(
        trust,
        server,
        provider,
        stream,
        stage,
        redirected_to,
        platform,
    )
    .await
}

async fn handshake_then_judge<IO, V>(
    trust: &TrustPolicy,
    server: &ServerAddr,
    provider: &Arc<rustls::crypto::CryptoProvider>,
    stream: IO,
    stage: Duration,
    redirected_to: Option<&[u8]>,
    platform: impl FnOnce() -> Result<V, rustls::Error>,
) -> Result<TlsStream<IO>, TlsFailure>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    V: ServerCertVerifier + 'static,
{
    let building = |e| TlsFailure::Handshake(format!("building the TLS configuration: {e}"));
    let (config, recorded) =
        verified_config(trust, &server.host, provider, redirected_to).map_err(building)?;
    let judge = match recorded {
        Some(recorded) => Some((platform().map_err(building)?, recorded)),
        None => None,
    };
    let server_name = ServerName::try_from(server.host.clone()).map_err(|e| {
        TlsFailure::Handshake(format!(
            "invalid server name {:?} for SNI: {e}",
            server.host
        ))
    })?;
    let connector = TlsConnector::from(Arc::new(config));
    let handshake_and_verdict = async {
        let tls = connector
            .connect(server_name.clone(), stream)
            .await
            .map_err(handshake_failure)?;
        let Some((platform, recorded)) = judge else {
            return Ok((tls, None));
        };
        let presented = recorded.get().cloned().ok_or_else(|| {
            TlsFailure::Handshake("the server's certificate was never presented".to_string())
        })?;
        let verdict = platform_verdict(platform, server_name, presented.clone()).await?;
        Ok((tls, Some((presented, verdict))))
    };
    let (tls, judged) = tokio::time::timeout(stage, handshake_and_verdict)
        .await
        .map_err(|_| TlsFailure::Timeout)??;
    if let Some((presented, verdict)) = judged {
        apply_verdict(trust, server, presented, verdict).await?;
    }
    Ok(tls)
}

fn handshake_failure(error: io::Error) -> TlsFailure {
    let verdict = error.get_ref().and_then(|e| e.downcast_ref());
    if let Some(rustls::Error::InvalidCertificate(CertificateError::Other(why))) = verdict
        && why.0.is::<NotTheRedirectedServer>()
    {
        return TlsFailure::NotTheRedirectedServer;
    }
    TlsFailure::Handshake(error.to_string())
}

type PresentedSlot = Arc<OnceLock<Presented>>;

#[cfg(test)]
pub(crate) fn client_config(
    trust: &TrustPolicy,
    host: &str,
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<rustls::ClientConfig, rustls::Error> {
    Ok(verified_config(trust, host, provider, None)?.0)
}

fn verified_config(
    trust: &TrustPolicy,
    host: &str,
    provider: &Arc<rustls::crypto::CryptoProvider>,
    redirected_to: Option<&[u8]>,
) -> Result<(rustls::ClientConfig, Option<PresentedSlot>), rustls::Error> {
    let signatures = HandshakeSignatures(provider.clone());
    let mut recorded = None;
    let verifier: Arc<dyn ServerCertVerifier> = match trust {
        TrustPolicy::Chain | TrustPolicy::Decider(_) => {
            let presented = PresentedSlot::default();
            recorded = Some(presented.clone());
            Arc::new(RecordingVerifier {
                signatures,
                presented,
            })
        }
        TrustPolicy::Tofu(store) => Arc::new(TofuVerifier {
            signatures,
            store: store.clone(),
            host: host.to_string(),
        }),
        TrustPolicy::DangerAcceptAny => Arc::new(AcceptAnyServerCert {
            provider: provider.clone(),
        }),
    };
    let verifier = match redirected_to {
        Some(certificate) => Arc::new(RedirectedServerVerifier {
            signatures: HandshakeSignatures(provider.clone()),
            certificate: certificate.to_vec(),
            then: verifier,
        }),
        None => verifier,
    };
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok((config, recorded))
}

#[derive(Debug)]
struct RecordingVerifier {
    signatures: HandshakeSignatures,
    presented: PresentedSlot,
}

#[derive(Debug)]
struct HandshakeSignatures(Arc<rustls::crypto::CryptoProvider>);

impl HandshakeSignatures {
    fn tls12(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn tls13(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let _ = self.presented.set(Presented {
            chain: std::iter::once(end_entity)
                .chain(intermediates)
                .map(|certificate| certificate.clone().into_owned())
                .collect(),
            ocsp_response: ocsp_response.to_vec(),
            at: now,
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.tls12(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.schemes()
    }
}

/// `[MS-RDPBCGR]` 5.4.5.3.1: the target's certificate has to be the one the redirection names.
#[derive(Debug)]
struct RedirectedServerVerifier {
    signatures: HandshakeSignatures,
    certificate: Vec<u8>,
    then: Arc<dyn ServerCertVerifier>,
}

impl ServerCertVerifier for RedirectedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() != self.certificate {
            let why = OtherError(Arc::new(NotTheRedirectedServer));
            return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                why,
            )));
        }
        self.then
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.tls12(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.schemes()
    }
}

/// The TOFU `ServerCertVerifier`: compares the presented certificate's `subjectPublicKey`
/// against the per-host pin, storing it on first use. Unlike [`AcceptAnyServerCert`], handshake
/// signatures are **really** verified — the pin is only meaningful if the peer proves possession
/// of the pinned key.
#[derive(Debug)]
struct TofuVerifier {
    signatures: HandshakeSignatures,
    store: Arc<dyn PinStore>,
    /// `ServerAddr::host` — the pin-store key (kept verbatim rather than re-derived from the
    /// rustls `ServerName`, so the store key always matches what the caller wrote).
    host: String,
}

impl ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        check_pin(self.store.as_ref(), &self.host, end_entity.as_ref())?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.tls12(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn evaluate(policy: &TrustPolicy, host: &str, certificate: &[u8]) -> Result<(), String> {
        let server = ServerAddr::new(host, 3389);
        super::evaluate_standard_security_certificate(policy, &server, certificate).await
    }

    #[tokio::test]
    async fn standard_security_certificates_follow_the_trust_policy() {
        let chain = evaluate(&TrustPolicy::Chain, "h", b"cert")
            .await
            .unwrap_err();
        assert!(chain.contains("h"), "{chain}");
        assert_eq!(
            evaluate(&TrustPolicy::DangerAcceptAny, "h", b"cert").await,
            Ok(())
        );

        let store = Arc::new(MemoryPinStore::default());
        let tofu = TrustPolicy::Tofu(store.clone());
        assert_eq!(
            evaluate(&tofu, "h", b"cert").await,
            Ok(()),
            "first use pins"
        );
        assert_eq!(evaluate(&tofu, "h", b"cert").await, Ok(()), "unchanged");
        let changed = evaluate(&tofu, "h", b"other").await.unwrap_err();
        assert!(changed.contains(&pin_fingerprint(b"cert")), "{changed}");
        assert!(changed.contains(&pin_fingerprint(b"other")), "{changed}");
        assert_eq!(
            store.lookup("h").unwrap(),
            None,
            "a TLS pin for the host stays apart"
        );
    }

    #[derive(Debug, Default)]
    struct Recorder(Mutex<Vec<PresentedCertificate>>);

    impl TrustDecider for Recorder {
        fn decide(&self, certificate: PresentedCertificate) -> DecisionFuture<'_> {
            self.0.lock().unwrap().push(certificate);
            Box::pin(std::future::ready(TrustDecision::Accept))
        }
    }

    /// A root and a leaf it issued for `localhost`, with the leaf's key.
    fn localhost_chain() -> (
        CertificateDer<'static>,
        CertificateDer<'static>,
        rcgen::KeyPair,
    ) {
        localhost_chain_with(|_| {})
    }

    fn localhost_chain_with(
        shape_leaf: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> (
        CertificateDer<'static>,
        CertificateDer<'static>,
        rcgen::KeyPair,
    ) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose,
        };
        let mut root = CertificateParams::new(Vec::<String>::new()).unwrap();
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.distinguished_name
            .push(DnType::CommonName, "justrdp test root");
        root.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let root_key = KeyPair::generate().unwrap();
        let root_der = root.self_signed(&root_key).unwrap().der().clone();
        let issuer = Issuer::new(root, root_key);
        let mut leaf = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.use_authority_key_identifier_extension = true;
        shape_leaf(&mut leaf);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_der = leaf.signed_by(&leaf_key, &issuer).unwrap().der().clone();
        (root_der, leaf_der, leaf_key)
    }

    #[tokio::test]
    async fn a_certificate_the_verifier_trusts_reaches_the_decider_trusted() {
        let (root_der, leaf_der, leaf_key) = localhost_chain();
        let server_config = rustls::ServerConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_der.clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        for with_root in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let _ = acceptor.accept(sock).await;
            });
            let provider = default_crypto_provider();
            let chain = if with_root {
                rustls_platform_verifier::Verifier::new_with_extra_roots(
                    [root_der.clone()],
                    provider.clone(),
                )
            } else {
                rustls_platform_verifier::Verifier::new(provider.clone())
            }
            .unwrap();
            let recorder = Arc::new(Recorder::default());
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            handshake_then_judge(
                &TrustPolicy::Decider(recorder.clone()),
                &ServerAddr::new("localhost", addr.port()),
                &provider,
                stream,
                Duration::from_secs(5),
                None,
                || Ok(chain),
            )
            .await
            .unwrap();

            let seen = recorder.0.lock().unwrap().clone();
            assert_eq!(seen.len(), 1, "{seen:?}");
            let CertificateKind::Tls { chain, verdict } = &seen[0].kind else {
                panic!("a TLS certificate: {seen:?}");
            };
            assert_eq!(chain, &[leaf_der.as_ref().to_vec()]);
            if with_root {
                assert_eq!(verdict, &ChainVerdict::Trusted);
            } else {
                assert!(
                    matches!(verdict, ChainVerdict::Refused { .. }),
                    "{verdict:?}"
                );
            }
        }
    }

    /// The platform verifier given `root` as an extra root, so it trusts what `root` issued, or
    /// with no extra root, so it trusts nothing the test made.
    fn platform_verifier(
        root: Option<&CertificateDer<'static>>,
    ) -> rustls_platform_verifier::Verifier {
        let provider = default_crypto_provider();
        match root {
            Some(root) => {
                rustls_platform_verifier::Verifier::new_with_extra_roots([root.clone()], provider)
            }
            None => rustls_platform_verifier::Verifier::new(provider),
        }
        .unwrap()
    }

    async fn evaluate_chain(
        policy: &TrustPolicy,
        chain: &[Vec<u8>],
        root: Option<&CertificateDer<'static>>,
    ) -> Result<(), TlsFailure> {
        evaluate_tls_chain(
            policy,
            &ServerAddr::new("localhost", 3389),
            chain,
            tokio::time::Instant::now(),
            Duration::from_secs(60),
            || Ok(platform_verifier(root)),
        )
        .await
    }

    #[tokio::test]
    async fn only_a_policy_that_reads_a_verdict_builds_the_platform_verifier() {
        let (_, leaf_der, _) = localhost_chain();
        let chain = [leaf_der.as_ref().to_vec()];
        let store: Arc<dyn PinStore> = Arc::new(MemoryPinStore::default());
        let decider = Arc::new(Recorder::default());
        for (policy, reads) in [
            (TrustPolicy::DangerAcceptAny, false),
            (TrustPolicy::Tofu(store), false),
            (TrustPolicy::Chain, true),
            (TrustPolicy::Decider(decider.clone()), true),
        ] {
            let built = std::cell::Cell::new(false);
            let result = evaluate_tls_chain(
                &policy,
                &ServerAddr::new("localhost", 3389),
                &chain,
                tokio::time::Instant::now(),
                Duration::from_secs(60),
                || {
                    built.set(true);
                    Err::<rustls_platform_verifier::Verifier, _>(rustls::Error::General(
                        "no platform verifier here".to_string(),
                    ))
                },
            )
            .await;
            assert_eq!(built.get(), reads, "{policy:?}");
            if reads {
                let Err(TlsFailure::Handshake(reason)) = result else {
                    panic!("{policy:?}: {result:?}");
                };
                assert!(reason.contains("no platform verifier here"), "{reason}");
            } else {
                assert!(result.is_ok(), "{policy:?}: {result:?}");
            }
        }
        assert!(
            decider.0.lock().unwrap().is_empty(),
            "the decider is not asked without a verdict"
        );
    }

    #[tokio::test]
    async fn another_stacks_chain_is_refused_under_every_policy_when_it_is_empty() {
        let store: Arc<dyn PinStore> = Arc::new(MemoryPinStore::default());
        let decider = Arc::new(Recorder::default());
        for policy in [
            TrustPolicy::Chain,
            TrustPolicy::Tofu(store),
            TrustPolicy::DangerAcceptAny,
            TrustPolicy::Decider(decider.clone()),
        ] {
            let refused = evaluate_chain(&policy, &[], None).await;
            assert!(
                matches!(refused, Err(TlsFailure::Handshake(_))),
                "{policy:?}: {refused:?}"
            );
        }
        assert!(
            decider.0.lock().unwrap().is_empty(),
            "the decider is not asked"
        );
    }

    #[tokio::test]
    async fn danger_accept_any_accepts_another_stacks_chain_unread() {
        let accepted =
            evaluate_chain(&TrustPolicy::DangerAcceptAny, &[b"not DER".to_vec()], None).await;
        assert!(accepted.is_ok(), "{accepted:?}");
    }

    #[tokio::test]
    async fn chain_takes_the_platform_verifiers_verdict_on_another_stacks_chain() {
        let (root_der, leaf_der, _) = localhost_chain();
        let chain = [leaf_der.as_ref().to_vec()];
        let trusted = evaluate_chain(&TrustPolicy::Chain, &chain, Some(&root_der)).await;
        assert!(trusted.is_ok(), "{trusted:?}");
        let refused = evaluate_chain(&TrustPolicy::Chain, &chain, None).await;
        assert!(
            matches!(refused, Err(TlsFailure::Handshake(_))),
            "a chain refusal is not the host's: {refused:?}"
        );
    }

    #[tokio::test]
    async fn chain_checks_another_stacks_chain_for_the_server_name() {
        let (root_der, leaf_der, _) = localhost_chain();
        let refused = evaluate_tls_chain(
            &TrustPolicy::Chain,
            &ServerAddr::new("other.example.test", 3389),
            &[leaf_der.as_ref().to_vec()],
            tokio::time::Instant::now(),
            Duration::from_secs(60),
            || Ok(platform_verifier(Some(&root_der))),
        )
        .await;
        assert!(
            matches!(refused, Err(TlsFailure::Handshake(_))),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn tofu_pins_the_subject_public_key_of_another_stacks_leaf() {
        let (_, leaf_der, _) = localhost_chain();
        let (_, other_der, _) = localhost_chain();
        let store = Arc::new(MemoryPinStore::default());
        let tofu = TrustPolicy::Tofu(store.clone());
        let leaf = [leaf_der.as_ref().to_vec()];
        let pin = justrdp::tls::extract_subject_public_key(leaf_der.as_ref()).unwrap();

        let first = evaluate_chain(&tofu, &leaf, None).await;
        assert!(first.is_ok(), "first use pins: {first:?}");
        assert_eq!(store.lookup("localhost").unwrap(), Some(pin.clone()));
        let again = evaluate_chain(&tofu, &leaf, None).await;
        assert!(again.is_ok(), "unchanged: {again:?}");

        let changed = evaluate_chain(&tofu, &[other_der.as_ref().to_vec()], None).await;
        let Err(TlsFailure::Handshake(reason)) = changed else {
            panic!("a changed key is refused: {changed:?}");
        };
        let presented = justrdp::tls::extract_subject_public_key(other_der.as_ref()).unwrap();
        assert!(reason.contains(&pin_fingerprint(&pin)), "{reason}");
        assert!(reason.contains(&pin_fingerprint(&presented)), "{reason}");
        assert_eq!(
            store.lookup("localhost").unwrap(),
            Some(pin),
            "the pin stays"
        );
    }

    #[derive(Debug)]
    struct Refuser;

    impl TrustDecider for Refuser {
        fn decide(&self, _: PresentedCertificate) -> DecisionFuture<'_> {
            Box::pin(std::future::ready(TrustDecision::Refuse))
        }
    }

    #[tokio::test]
    async fn the_decider_is_handed_another_stacks_chain_with_the_platform_verdict() {
        let (root_der, leaf_der, _) = localhost_chain();
        let chain = vec![leaf_der.as_ref().to_vec(), root_der.as_ref().to_vec()];
        for trusted in [true, false] {
            let recorder = Arc::new(Recorder::default());
            let root = trusted.then_some(&root_der);
            let accepted = evaluate_tls_chain(
                &TrustPolicy::Decider(recorder.clone()),
                &ServerAddr::new("localhost", 3390),
                &chain,
                tokio::time::Instant::now(),
                Duration::from_secs(60),
                || Ok(platform_verifier(root)),
            )
            .await;
            assert!(accepted.is_ok(), "{accepted:?}");
            let seen = recorder.0.lock().unwrap().clone();
            assert_eq!(seen.len(), 1, "{seen:?}");
            assert_eq!((seen[0].host.as_str(), seen[0].port), ("localhost", 3390));
            let CertificateKind::Tls {
                chain: handed,
                verdict,
            } = &seen[0].kind
            else {
                panic!("a TLS certificate: {seen:?}");
            };
            assert_eq!(handed, &chain, "the whole chain, leaf first");
            assert_eq!(
                matches!(verdict, ChainVerdict::Trusted),
                trusted,
                "{verdict:?}"
            );
        }

        let refused = evaluate_chain(
            &TrustPolicy::Decider(Arc::new(Refuser)),
            &chain,
            Some(&root_der),
        )
        .await;
        assert!(
            matches!(refused, Err(TlsFailure::RefusedByHost)),
            "{refused:?}"
        );
    }

    #[derive(Debug, Clone, Default)]
    struct ScriptedVerifier {
        takes: Duration,
        refuses: bool,
        panics: bool,
        asked: Arc<Mutex<Vec<(String, Presented)>>>,
    }

    impl ScriptedVerifier {
        fn taking(takes: Duration) -> Self {
            Self {
                takes,
                ..Self::default()
            }
        }

        fn asked(&self) -> Vec<(String, Presented)> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl ServerCertVerifier for ScriptedVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let chain = std::iter::once(end_entity)
                .chain(intermediates)
                .map(|certificate| certificate.clone().into_owned())
                .collect();
            self.asked.lock().unwrap().push((
                server_name.to_str().into_owned(),
                Presented {
                    chain,
                    ocsp_response: ocsp_response.to_vec(),
                    at: now,
                },
            ));
            assert!(!self.panics, "a verifier that panics");
            std::thread::sleep(self.takes);
            if self.refuses {
                return Err(rustls::CertificateError::UnknownIssuer.into());
            }
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            unreachable!("the handshake's signatures are not the platform's to verify")
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            unreachable!("the handshake's signatures are not the platform's to verify")
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            unreachable!("the handshake offers the provider's schemes")
        }
    }

    async fn serve_tls(
        chain: Vec<CertificateDer<'static>>,
        key: &rcgen::KeyPair,
        ocsp_response: Vec<u8>,
        delay: Duration,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<Option<usize>>) {
        use tokio::io::AsyncReadExt;
        let provider = default_crypto_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                key.serialize_der().into(),
            ))
            .unwrap();
        let mut certified = rustls::sign::CertifiedKey::new(chain, signing_key);
        certified.ocsp = Some(ocsp_response).filter(|staple| !staple.is_empty());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(Arc::new(
                certified,
            ))));
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(delay).await;
            let mut tls = acceptor.accept(sock).await.ok()?;
            Some(tls.read(&mut [0u8; 1]).await.unwrap_or(0))
        });
        (addr, served)
    }

    async fn judged_by<V: ServerCertVerifier + 'static>(
        policy: &TrustPolicy,
        addr: std::net::SocketAddr,
        stage: Duration,
        verifier: V,
    ) -> Result<(), TlsFailure> {
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        handshake_then_judge(
            policy,
            &ServerAddr::new("localhost", addr.port()),
            &default_crypto_provider(),
            stream,
            stage,
            None,
            || Ok(verifier),
        )
        .await
        .map(|_| ())
    }

    async fn beside_a_ticking_task<T>(work: impl Future<Output = T>) -> (T, u32, Duration) {
        use std::sync::atomic::{AtomicU32, Ordering};
        let ticks = Arc::new(AtomicU32::new(0));
        let counted = ticks.clone();
        let ticking = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                counted.fetch_add(1, Ordering::Relaxed);
            }
        });
        let started = std::time::Instant::now();
        let result = work.await;
        let took = started.elapsed();
        ticking.abort();
        (result, ticks.load(Ordering::Relaxed), took)
    }

    fn eventually(condition: impl Fn() -> bool) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while std::time::Instant::now() < deadline {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    const STAGE: Duration = Duration::from_secs(1);
    const LONGER_THAN_STAGE: Duration = Duration::from_secs(5);

    fn assert_timed_out_beside_a_running_task(
        (result, ticks, took): (Result<(), TlsFailure>, u32, Duration),
        case: &str,
    ) {
        assert!(
            matches!(result, Err(TlsFailure::Timeout)),
            "{case}: {result:?}"
        );
        assert!(took < STAGE * 3, "{case}: timed out after {took:?}");
        assert!(ticks >= 5, "{case}: the other task ran {ticks} times");
    }

    #[tokio::test]
    async fn a_slow_platform_verifier_neither_outlasts_the_stage_nor_holds_the_thread() {
        let (_, leaf, key) = localhost_chain();
        let recorder = Arc::new(Recorder::default());
        for policy in [TrustPolicy::Chain, TrustPolicy::Decider(recorder.clone())] {
            let (addr, served) =
                serve_tls(vec![leaf.clone()], &key, Vec::new(), Duration::ZERO).await;
            let verifier = ScriptedVerifier::taking(LONGER_THAN_STAGE);
            let ended =
                beside_a_ticking_task(judged_by(&policy, addr, STAGE, verifier.clone())).await;
            assert_timed_out_beside_a_running_task(ended, &format!("{policy:?}"));
            assert!(eventually(|| verifier.asked().len() == 1), "{policy:?}");
            assert_eq!(served.await.unwrap(), Some(0), "nothing was sent over TLS");
        }
        assert!(
            recorder.0.lock().unwrap().is_empty(),
            "the decider is not asked without a verdict"
        );
    }

    #[tokio::test]
    async fn a_slow_platform_verifier_does_not_outlast_the_stage_on_another_stacks_chain() {
        let (_, leaf, _) = localhost_chain();
        let recorder = Arc::new(Recorder::default());
        for policy in [TrustPolicy::Chain, TrustPolicy::Decider(recorder.clone())] {
            let verifier = ScriptedVerifier::taking(LONGER_THAN_STAGE);
            let server = ServerAddr::new("localhost", 3389);
            let chain = [leaf.as_ref().to_vec()];
            let ended = beside_a_ticking_task(evaluate_tls_chain(
                &policy,
                &server,
                &chain,
                tokio::time::Instant::now(),
                STAGE,
                || Ok(verifier.clone()),
            ))
            .await;
            assert_timed_out_beside_a_running_task(ended, &format!("{policy:?}"));
            assert!(eventually(|| verifier.asked().len() == 1), "{policy:?}");
        }
        assert!(
            recorder.0.lock().unwrap().is_empty(),
            "the decider is not asked without a verdict"
        );
    }

    #[tokio::test]
    async fn the_handshake_and_the_verdict_share_one_stage() {
        let stage = Duration::from_millis(1500);
        let each = Duration::from_millis(1000);
        let (_, leaf, key) = localhost_chain();
        let (addr, _served) = serve_tls(vec![leaf.clone()], &key, Vec::new(), each).await;
        let verifier = ScriptedVerifier::taking(each);
        let result = judged_by(&TrustPolicy::Chain, addr, stage, verifier.clone()).await;
        assert!(matches!(result, Err(TlsFailure::Timeout)), "{result:?}");
        assert!(
            eventually(|| verifier.asked().len() == 1),
            "the handshake fitted the stage"
        );

        let verifier = ScriptedVerifier::taking(each);
        let result = evaluate_tls_chain(
            &TrustPolicy::Chain,
            &ServerAddr::new("localhost", 3389),
            &[leaf.as_ref().to_vec()],
            tokio::time::Instant::now() - each,
            stage,
            || Ok(verifier.clone()),
        )
        .await;
        assert!(matches!(result, Err(TlsFailure::Timeout)), "{result:?}");
        assert!(eventually(|| verifier.asked().len() == 1));
    }

    #[test]
    fn dropping_the_runtime_does_not_wait_for_a_verdict_that_timed_out() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let started = std::time::Instant::now();
        let verifier = ScriptedVerifier::taking(LONGER_THAN_STAGE);
        let result = runtime.block_on(async {
            let (_, leaf, key) = localhost_chain();
            let (addr, _served) = serve_tls(vec![leaf], &key, Vec::new(), Duration::ZERO).await;
            judged_by(&TrustPolicy::Chain, addr, STAGE, verifier.clone()).await
        });
        drop(runtime);
        let took = started.elapsed();
        assert!(matches!(result, Err(TlsFailure::Timeout)), "{result:?}");
        assert!(eventually(|| verifier.asked().len() == 1));
        assert!(took < STAGE * 3, "{took:?}");
    }

    #[tokio::test]
    async fn the_platform_verifier_is_handed_what_the_server_presented() {
        let (root, leaf, key) = localhost_chain();
        let chain = vec![leaf, root];
        let (addr, _served) =
            serve_tls(chain.clone(), &key, b"stapled".to_vec(), Duration::ZERO).await;
        let verifier = ScriptedVerifier::default();
        let before = UnixTime::now();
        judged_by(&TrustPolicy::Chain, addr, STAGE * 5, verifier.clone())
            .await
            .unwrap();
        let asked = verifier.asked();
        let [(name, presented)] = asked.as_slice() else {
            panic!("asked once: {asked:?}");
        };
        assert_eq!(name, "localhost");
        assert_eq!(presented.chain, chain);
        assert_eq!(presented.ocsp_response, b"stapled");
        assert!((before..=UnixTime::now()).contains(&presented.at));
    }

    #[tokio::test]
    async fn a_certificate_the_platform_refuses_fails_chain_with_the_platforms_reason() {
        let (_, leaf, key) = localhost_chain();
        let (addr, served) = serve_tls(vec![leaf], &key, Vec::new(), Duration::ZERO).await;
        let verifier = ScriptedVerifier {
            refuses: true,
            ..ScriptedVerifier::default()
        };
        let refused = judged_by(&TrustPolicy::Chain, addr, STAGE * 5, verifier).await;
        assert!(
            matches!(
                &refused,
                Err(TlsFailure::Handshake(reason))
                    if reason == "invalid peer certificate: UnknownIssuer"
            ),
            "{refused:?}"
        );
        assert_eq!(served.await.unwrap(), Some(0), "nothing was sent over TLS");
    }

    #[tokio::test]
    async fn a_platform_verifier_that_panics_refuses_the_certificate() {
        let (_, leaf, key) = localhost_chain();
        let (addr, served) = serve_tls(vec![leaf], &key, Vec::new(), Duration::ZERO).await;
        let verifier = ScriptedVerifier {
            panics: true,
            ..ScriptedVerifier::default()
        };
        let refused = judged_by(&TrustPolicy::Chain, addr, STAGE * 5, verifier).await;
        assert!(
            matches!(&refused, Err(TlsFailure::Handshake(reason)) if reason.contains("verdict")),
            "{refused:?}"
        );
        assert_eq!(served.await.unwrap(), Some(0), "nothing was sent over TLS");
    }

    #[tokio::test]
    async fn a_server_without_the_certificates_key_fails_before_the_platform_is_asked() {
        let (_, leaf, _) = localhost_chain();
        let other = rcgen::KeyPair::generate().unwrap();
        let (addr, _served) = serve_tls(vec![leaf], &other, Vec::new(), Duration::ZERO).await;
        let verifier = ScriptedVerifier::default();
        let refused = judged_by(&TrustPolicy::Chain, addr, STAGE * 5, verifier.clone()).await;
        assert!(
            matches!(&refused, Err(TlsFailure::Handshake(reason)) if reason.contains("BadSignature")),
            "{refused:?}"
        );
        assert!(verifier.asked().is_empty());
    }

    #[cfg(windows)]
    fn silent_crl_server() -> (String, Arc<std::sync::atomic::AtomicU32>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let url = format!("http://{}/{nanos}.crl", listener.local_addr().unwrap());
        let asked = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let count = asked.clone();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for connection in listener.incoming() {
                held.push(connection);
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        (url, asked)
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_crl_server_that_never_answers_does_not_outlast_the_stage() {
        use std::sync::atomic::Ordering;
        let issued = || {
            let (url, asked) = silent_crl_server();
            let (root, leaf, key) = localhost_chain_with(|leaf| {
                leaf.crl_distribution_points =
                    vec![rcgen::CrlDistributionPoint { uris: vec![url] }];
            });
            (root, leaf, key, asked)
        };

        let (root, leaf, key, asked) = issued();
        let (addr, served) = serve_tls(vec![leaf], &key, Vec::new(), Duration::ZERO).await;
        let ended = beside_a_ticking_task(judged_by(
            &TrustPolicy::Chain,
            addr,
            STAGE,
            platform_verifier(Some(&root)),
        ))
        .await;
        assert_timed_out_beside_a_running_task(ended, "the rustls handshake");
        assert!(
            eventually(|| asked.load(Ordering::Relaxed) > 0),
            "the CRL was asked for"
        );
        assert_eq!(served.await.unwrap(), Some(0), "nothing was sent over TLS");

        let (root, leaf, _, asked) = issued();
        let ended = beside_a_ticking_task(evaluate_tls_chain(
            &TrustPolicy::Chain,
            &ServerAddr::new("localhost", 3389),
            &[leaf.as_ref().to_vec()],
            tokio::time::Instant::now(),
            STAGE,
            || Ok(platform_verifier(Some(&root))),
        ))
        .await;
        assert_timed_out_beside_a_running_task(ended, "another stack's chain");
        assert!(
            eventually(|| asked.load(Ordering::Relaxed) > 0),
            "the CRL was asked for"
        );
    }

    #[test]
    fn pin_fingerprint_is_the_sha256_of_the_pin() {
        assert_eq!(
            pin_fingerprint(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// A unique temp path per test, pre-cleaned so reruns start fresh.
    fn temp_pin_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("justrdp-pins-{}-{tag}.tsv", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn file_pin_store_round_trips_a_pin_across_instances() {
        let path = temp_pin_path("roundtrip");
        let store = FilePinStore::new(&path);
        store.store("vm.example.test", &[0x01, 0x02, 0xFF]).unwrap();

        // A brand-new instance reading the same file sees the pin — that is the persistence
        // a process restart depends on.
        let reopened = FilePinStore::new(&path);
        assert_eq!(
            reopened.lookup("vm.example.test").unwrap(),
            Some(vec![0x01, 0x02, 0xFF])
        );
        assert_eq!(reopened.lookup("other.host").unwrap(), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn file_pin_store_keeps_hosts_independent() {
        let path = temp_pin_path("independent");
        let store = FilePinStore::new(&path);
        store.store("a.example.test", b"key-a").unwrap();
        store.store("b.example.test", b"key-b").unwrap();
        // Storing for one host must not clobber another (the store rewrites the whole file).
        store.store("a.example.test", b"key-a2").unwrap();

        assert_eq!(
            store.lookup("a.example.test").unwrap(),
            Some(b"key-a2".to_vec())
        );
        assert_eq!(
            store.lookup("b.example.test").unwrap(),
            Some(b"key-b".to_vec())
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn file_pin_store_treats_a_missing_file_as_first_use() {
        let path = temp_pin_path("missing");
        let store = FilePinStore::new(&path);
        assert_eq!(store.lookup("any.host").unwrap(), None);
    }

    #[test]
    fn file_pin_store_surfaces_a_corrupt_file_as_an_error() {
        // A corrupt pin file must fail closed (an error the verifier turns into a handshake
        // failure), never silently behave like first-use — that would re-pin an attacker's key.
        let path = temp_pin_path("corrupt");
        std::fs::write(&path, "vm.example.test\tnot-hex!!\n").unwrap();
        let store = FilePinStore::new(&path);
        assert!(store.lookup("vm.example.test").is_err());
        let _ = std::fs::remove_file(&path);
    }
}

/// A `ServerCertVerifier` that accepts every certificate and signature — the implementation
/// detail of [`TrustPolicy::DangerAcceptAny`], constructible only through that variant.
#[derive(Debug)]
struct AcceptAnyServerCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
