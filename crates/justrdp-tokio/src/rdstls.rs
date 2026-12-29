//! The RDSTLS sign-in of a redirected client (`[MS-RDPBCGR]` 5.4.5.3): what the adapter holds of a
//! Server Redirection so that it can sign in at the target with a password it cannot read. The PDUs are
//! [`justrdp_pdu::rdstls`]'s and their order is the connect state machine's.

use crate::{ConnectFailure, Credentials};
use justrdp::{RedirectionPassword, ServerRedirection};
use justrdp_pdu::nego::SecurityProtocol;
use justrdp_pdu::rdstls::PasswordRequest;
use zeroize::Zeroizing;

/// The RDSTLS sign-in at the target of a redirection, from [`Credentials::redirected_rdstls`]. A host
/// passes it to [`connect_with_options`](crate::connect_with_options), or behind an RD Gateway to
/// [`connect_over_gateway`](crate::connect_over_gateway), in place of [`Credentials`], with
/// `SSL` and `RDSTLS` in `ConnectConfig::requested`.
///
/// **It works once.** The target takes the password the server sent for one sign-in, so this value has
/// no `Clone` and the connect consumes it. A connection signed in this way has `RDSTLS` in
/// `outcome.mcs.selected`; a host that has to connect again starts from the first server, with its own
/// credentials and the configuration it had for that server.
///
/// ```compile_fail
/// fn again(sign_in: justrdp_tokio::RdstlsSignIn) -> [justrdp_tokio::SignIn; 2] {
///     [sign_in.into(), sign_in.into()]
/// }
/// ```
///
/// The password is zeroed when this value drops.
pub struct RdstlsSignIn {
    request: Zeroizing<Vec<u8>>,
    target_certificate: Vec<u8>,
}

impl RdstlsSignIn {
    pub(crate) fn request(&self) -> &[u8] {
        &self.request
    }
}

impl std::fmt::Debug for RdstlsSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RdstlsSignIn(<redacted>)")
    }
}

/// Why a redirection gives no RDSTLS sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdstlsUnavailable {
    /// It has no password that RDSTLS carries: the server sent none, or did not mark the one it sent
    /// `LB_PASSWORD_IS_PK_ENCRYPTED`. The target is signed in to with
    /// [`Credentials::redirected`].
    NoPassword,
    /// It does not hold the target's certificate, so the target could not be told from another server.
    NoTargetCertificate,
    /// It has no `RedirectionGuid`, by which the target knows the connection.
    NoRedirectionGuid,
    /// A field does not fit the RDSTLS message.
    Encode(justrdp_pdu::EncodeError),
}

impl std::fmt::Display for RdstlsUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no RDSTLS sign-in: ")?;
        match self {
            Self::NoPassword => f.write_str("the redirection has no encrypted password"),
            Self::NoTargetCertificate => {
                f.write_str("the redirection does not hold the target's certificate")
            }
            Self::NoRedirectionGuid => f.write_str("the redirection has no GUID"),
            Self::Encode(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RdstlsUnavailable {}

impl Credentials {
    /// The RDSTLS sign-in at the server `redirection` names, with the password the server sent,
    /// unchanged. The password in `self` is not in it. The user name and the domain are the server's as
    /// they came where it sent both, and otherwise the ones [`ServerRedirection::next_account`] gives.
    ///
    /// The connect it is given to ends before the password is sent where the target's certificate is
    /// not the one in `redirection` ([`ConnectFailure::NotTheRedirectedServer`]).
    pub fn redirected_rdstls(
        &self,
        redirection: &ServerRedirection,
    ) -> Result<RdstlsSignIn, RdstlsUnavailable> {
        let Some(RedirectionPassword::Rdstls(password)) = &redirection.password else {
            return Err(RdstlsUnavailable::NoPassword);
        };
        let target_certificate = redirection
            .target_certificate
            .as_deref()
            .filter(|certificate| !certificate.is_empty())
            .ok_or(RdstlsUnavailable::NoTargetCertificate)?;
        let redirection_guid = redirection
            .redirection_guid
            .as_deref()
            .filter(|guid| !guid.is_empty())
            .ok_or(RdstlsUnavailable::NoRedirectionGuid)?;
        let (user_name, domain) = match (&redirection.user_name, &redirection.domain) {
            (Some(user_name), Some(domain)) if !user_name.is_empty() && !domain.is_empty() => {
                (user_name.clone(), domain.clone())
            }
            _ => {
                redirection.next_account(&self.username, self.domain.as_deref().unwrap_or_default())
            }
        };
        let request = PasswordRequest {
            redirection_guid,
            user_name: &user_name,
            domain: &domain,
            password,
        }
        .encode()
        .map_err(RdstlsUnavailable::Encode)?;
        Ok(RdstlsSignIn {
            request,
            target_certificate: target_certificate.to_vec(),
        })
    }
}

/// How [`connect_with_options`](crate::connect_with_options) and
/// [`connect_over_gateway`](crate::connect_over_gateway) sign in.
#[derive(Debug)]
pub enum SignIn {
    /// With NLA, or, where the server selects TLS alone, on its own login screen.
    Credentials(Credentials),
    /// With RDSTLS, at the target of a redirection.
    Rdstls(RdstlsSignIn),
}

impl From<Credentials> for SignIn {
    fn from(credentials: Credentials) -> Self {
        Self::Credentials(credentials)
    }
}

impl From<RdstlsSignIn> for SignIn {
    fn from(sign_in: RdstlsSignIn) -> Self {
        Self::Rdstls(sign_in)
    }
}

impl SignIn {
    pub(crate) fn check(&self, requested: SecurityProtocol) -> Result<(), ConnectFailure> {
        let with_rdstls = matches!(self, Self::Rdstls(_));
        if with_rdstls == requested.contains(SecurityProtocol::RDSTLS) {
            Ok(())
        } else {
            Err(ConnectFailure::SignInMismatch)
        }
    }

    pub(crate) fn credentials(&self) -> Option<&Credentials> {
        match self {
            Self::Credentials(credentials) => Some(credentials),
            Self::Rdstls(_) => None,
        }
    }

    pub(crate) fn target_certificate(&self) -> Option<&[u8]> {
        match self {
            Self::Rdstls(sign_in) => Some(&sign_in.target_certificate),
            Self::Credentials(_) => None,
        }
    }

    pub(crate) fn rdstls(&self) -> Option<&RdstlsSignIn> {
        match self {
            Self::Rdstls(sign_in) => Some(sign_in),
            Self::Credentials(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;
    use crate::redirection_packet::utf16;
    use crate::server_redirection::tests::redirector;
    use crate::tests::{
        clear_wire, colour_count, confirm_frame, dump_ppm, open_tunnel, relay_gateway,
        server_config, session_active_script, session_config_from, test_config,
    };
    use crate::{
        CancellationToken, ConnectOptions, ConnectOutcome, DecisionFuture, MemoryPinStore,
        PinStore, PresentedCertificate, ServerAddr, SessionCommand, SessionEvent, TrustDecider,
        TrustDecision, TrustPolicy, connect_over_gateway, connect_with_options,
        run_session_with_commands,
    };
    use justrdp::server_redirection::targets;
    use justrdp::{ConnectConfig, ConnectError, RdstlsResultCode, RedirectionChain};
    use justrdp_pdu::{EncodeError, tpkt};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const BLOB: &[u8] = b"\x00\xD8 one sign-in at the target \x00";
    const GUID: &str = "FakeGuidInBase64==";
    const OWN_PASSWORD: &str = "the first server's";
    const CAPABILITIES: [u8; 8] = [1, 0, 1, 0, 1, 0, 1, 0];

    fn own() -> Credentials {
        Credentials {
            username: "rdptest".to_string(),
            password: Zeroizing::new(OWN_PASSWORD.to_string()),
            domain: Some("WORKGROUP".to_string()),
        }
    }

    fn redirection(target_certificate: &[u8]) -> ServerRedirection {
        ServerRedirection {
            user_name: Some("alice".to_string()),
            domain: Some("CORP".to_string()),
            password: Some(RedirectionPassword::Rdstls(Zeroizing::new(BLOB.to_vec()))),
            redirection_guid: Some(utf16(GUID)),
            target_certificate: Some(target_certificate.to_vec()),
            ..ServerRedirection::default()
        }
    }

    fn expected_request() -> Vec<u8> {
        request_for("alice", "CORP")
    }

    fn request_for(user_name: &str, domain: &str) -> Vec<u8> {
        let mut request = vec![1, 0, 2, 0, 1, 0];
        for field in [&utf16(GUID)[..], &utf16(user_name), &utf16(domain), BLOB] {
            request.extend_from_slice(&(field.len() as u16).to_le_bytes());
            request.extend_from_slice(field);
        }
        request
    }

    fn config() -> ConnectConfig {
        ConnectConfig {
            requested: SecurityProtocol::SSL | SecurityProtocol::RDSTLS,
            ..test_config()
        }
    }

    struct Identity {
        certificate: rustls::pki_types::CertificateDer<'static>,
        key: Vec<u8>,
    }

    fn identity() -> Identity {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        Identity {
            certificate: made.cert.der().clone(),
            key: made.signing_key.serialize_der(),
        }
    }

    #[derive(Debug, Default)]
    struct Seen {
        negotiation: Vec<u8>,
        after_tls: Vec<u8>,
    }

    async fn target(
        tls: rustls::ServerConfig,
        result: RdstlsResultCode,
    ) -> (u16, tokio::task::JoinHandle<Seen>) {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let script = session_active_script(&config(), &[0; 8], clear_wire);
        let served = tokio::spawn(async move {
            let mut seen = Seen::default();
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut frame = vec![0; 4];
            socket.read_exact(&mut frame).await.unwrap();
            frame.resize(tpkt::frame_len(&frame).unwrap(), 0);
            socket.read_exact(&mut frame[4..]).await.unwrap();
            seen.negotiation = frame[frame.len() - 8..].to_vec();
            let confirm = confirm_frame([0x02, 0x00, 0x08, 0x00, 0x04, 0x00, 0x00, 0x00]);
            socket.write_all(&confirm).await.unwrap();
            let Ok(mut tls) = acceptor.accept(socket).await else {
                return seen;
            };
            if tls.write_all(&CAPABILITIES).await.is_err() {
                return seen;
            }
            let mut buffer = [0; 4096];
            let mut answered = false;
            while let Ok(read @ 1..) = tls.read(&mut buffer).await {
                seen.after_tls.extend_from_slice(&buffer[..read]);
                if !answered && seen.after_tls.len() >= expected_request().len() {
                    answered = true;
                    let mut answer = vec![1, 0, 4, 0, 1, 0];
                    answer.extend_from_slice(&result.0.to_le_bytes());
                    tls.write_all(&answer).await.unwrap();
                    if result == RdstlsResultCode::SUCCESS {
                        tls.write_all(&script).await.unwrap();
                    }
                }
            }
            seen
        });
        (port, served)
    }

    async fn sign_in(
        port: u16,
        sign_in: impl Into<SignIn>,
        trust: TrustPolicy,
        stages: &mut Vec<String>,
    ) -> Result<ConnectOutcome, ConnectFailure> {
        connect_with_options(
            ServerAddr::new("localhost", port),
            config(),
            sign_in,
            |stage| stages.push(stage.to_string()),
            ConnectOptions {
                trust,
                dial_address: Some("127.0.0.1".to_string()),
                ..ConnectOptions::default()
            },
        )
        .await
    }

    async fn sign_in_over_gateway(
        port: u16,
        sign_in: impl Into<SignIn>,
    ) -> Result<ConnectOutcome, ConnectFailure> {
        let target = ([127, 0, 0, 1], port).into();
        connect_over_gateway(
            open_tunnel(relay_gateway().await, target).await,
            ServerAddr::new("localhost", port),
            config(),
            sign_in,
            |_| {},
            ConnectOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..ConnectOptions::default()
            },
        )
        .await
    }

    #[derive(Debug)]
    struct Decider(AtomicUsize, TrustDecision);

    impl TrustDecider for Decider {
        fn decide(&self, _: PresentedCertificate) -> DecisionFuture<'_> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::ready(self.1))
        }
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_redirected_client_signs_in_with_the_blob_and_logs_none_of_it() {
        let server = identity();
        let redirection = redirection(&server.certificate);
        let tls = server_config(server.certificate, server.key);
        let (port, served) = target(tls, RdstlsResultCode::SUCCESS).await;
        let made = own().redirected_rdstls(&redirection).unwrap();
        let printed = format!("{made:?}");
        let mut stages = Vec::new();
        let outcome = sign_in(port, made, TrustPolicy::DangerAcceptAny, &mut stages)
            .await
            .unwrap();
        assert_eq!(outcome.mcs.selected, SecurityProtocol::RDSTLS);
        drop(outcome);
        let seen = served.await.unwrap();
        assert_eq!(seen.negotiation, [1, 0, 8, 0, 5, 0, 0, 0]);
        let request = expected_request();
        assert_eq!(seen.after_tls[..request.len()], request);
        assert_eq!(
            tpkt::frame_len(&seen.after_tls[request.len()..]).map(|length| length > 100),
            Ok(true),
            "the MCS Connect-Initial follows"
        );
        assert_eq!(
            stages[..4],
            [
                "tcp-connect",
                "x224-negotiate",
                "tls-handshake",
                "nla-credssp"
            ]
        );

        assert!(logs_contain("rdp_rdstls"));
        logs_assert(|lines: &[&str]| {
            let decimal = |bytes: &[u8]| format!("{bytes:?}").trim_matches(['[', ']']).to_string();
            let hex: String = BLOB[2..10].iter().map(|b| format!("{b:02x}")).collect();
            let secrets = [
                "one sign-in".to_string(),
                decimal(&BLOB[2..10]),
                hex,
                GUID.to_string(),
                OWN_PASSWORD.to_string(),
            ];
            for line in lines.iter().copied().chain([printed.as_str()]) {
                if let Some(secret) = secrets.iter().find(|secret| line.contains(*secret)) {
                    return Err(format!("{secret:?} in {line:?}"));
                }
            }
            Ok(())
        });
    }

    #[tokio::test]
    async fn a_server_with_another_certificate_gets_nothing_and_leaves_no_trust() {
        let store = Arc::new(MemoryPinStore::default());
        let decider = Arc::new(Decider(AtomicUsize::new(0), TrustDecision::Accept));
        for trust in [
            TrustPolicy::DangerAcceptAny,
            TrustPolicy::Tofu(store.clone()),
            TrustPolicy::Decider(decider.clone()),
            TrustPolicy::Chain,
        ] {
            let server = identity();
            let mut named = server.certificate.to_vec();
            *named.last_mut().unwrap() ^= 1;
            let tls = server_config(server.certificate, server.key);
            let (port, served) = target(tls, RdstlsResultCode::SUCCESS).await;
            let made = own().redirected_rdstls(&redirection(&named)).unwrap();
            let failure = sign_in(port, made, trust.clone(), &mut Vec::new()).await;
            assert!(
                matches!(failure, Err(ConnectFailure::NotTheRedirectedServer)),
                "{trust:?}: {failure:?}"
            );
            assert_eq!(served.await.unwrap().after_tls, [], "{trust:?}");
        }
        assert_eq!(store.lookup("localhost").unwrap(), None);
        assert_eq!(decider.0.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_redirected_client_signs_in_through_an_rd_gateway() {
        let server = identity();
        let redirection = redirection(&server.certificate);
        let tls = server_config(server.certificate, server.key);
        let (port, served) = target(tls, RdstlsResultCode::SUCCESS).await;
        let made = own().redirected_rdstls(&redirection).unwrap();
        let outcome = sign_in_over_gateway(port, made).await.unwrap();
        assert_eq!(outcome.mcs.selected, SecurityProtocol::RDSTLS);
        drop(outcome);
        let request = expected_request();
        assert_eq!(
            served.await.unwrap().after_tls[..request.len()],
            request,
            "the target reads the server's blob"
        );
    }

    #[tokio::test]
    async fn a_server_with_another_certificate_gets_nothing_through_an_rd_gateway() {
        let server = identity();
        let tls = server_config(server.certificate, server.key);
        let (port, served) = target(tls, RdstlsResultCode::SUCCESS).await;
        let another = identity().certificate;
        let made = own().redirected_rdstls(&redirection(&another)).unwrap();
        let failure = sign_in_over_gateway(port, made).await;
        assert!(
            matches!(failure, Err(ConnectFailure::NotTheRedirectedServer)),
            "{failure:?}"
        );
        let seen = served.await.unwrap();
        assert_ne!(seen.negotiation, [], "the target was reached");
        assert_eq!(seen.after_tls, []);
    }

    #[tokio::test]
    async fn a_server_that_shows_the_certificate_without_its_key_gets_nothing() {
        #[derive(Debug)]
        struct Copied(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for Copied {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
        }
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let real = identity();
            let other_key = rustls::pki_types::PrivateKeyDer::Pkcs8(identity().key.into());
            let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&other_key).unwrap();
            let copied = rustls::sign::CertifiedKey::new(vec![real.certificate.clone()], key);
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let tls = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Copied(Arc::new(copied))));
            let (port, served) = target(tls, RdstlsResultCode::SUCCESS).await;
            let made = own()
                .redirected_rdstls(&redirection(&real.certificate))
                .unwrap();
            let failure = sign_in(port, made, TrustPolicy::DangerAcceptAny, &mut Vec::new()).await;
            assert!(
                matches!(failure, Err(ConnectFailure::TlsHandshake { .. })),
                "{version:?}: {failure:?}"
            );
            assert_eq!(served.await.unwrap().after_tls, [], "{version:?}");
        }
    }

    #[tokio::test]
    async fn the_hosts_trust_policy_still_decides_after_the_certificate_matched() {
        let server = identity();
        let redirection = redirection(&server.certificate);
        let tls = server_config(server.certificate, server.key);
        let (port, served) = target(tls, RdstlsResultCode::SUCCESS).await;
        let decider = Arc::new(Decider(AtomicUsize::new(0), TrustDecision::Refuse));
        let failure = sign_in(
            port,
            own().redirected_rdstls(&redirection).unwrap(),
            TrustPolicy::Decider(decider.clone()),
            &mut Vec::new(),
        )
        .await;
        assert!(
            matches!(
                failure,
                Err(ConnectFailure::TlsHandshake {
                    refused_by_host: true,
                    ..
                })
            ),
            "{failure:?}"
        );
        assert_eq!(decider.0.load(Ordering::Relaxed), 1);
        assert_eq!(served.await.unwrap().after_tls, []);
    }

    #[tokio::test]
    async fn a_refusal_reaches_the_host_with_the_servers_code() {
        let server = identity();
        let redirection = redirection(&server.certificate);
        let tls = server_config(server.certificate, server.key);
        let (port, served) = target(tls, RdstlsResultCode::LOGON_FAILURE).await;
        let failure = sign_in(
            port,
            own().redirected_rdstls(&redirection).unwrap(),
            TrustPolicy::DangerAcceptAny,
            &mut Vec::new(),
        )
        .await;
        assert!(
            matches!(
                failure,
                Err(ConnectFailure::Protocol(ConnectError::RdstlsRefused {
                    result: RdstlsResultCode::LOGON_FAILURE
                }))
            ),
            "{failure:?}"
        );
        assert_eq!(served.await.unwrap().after_tls, expected_request());
    }

    #[tokio::test]
    async fn a_sign_in_that_does_not_fit_what_is_requested_dials_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let rdstls = || own().redirected_rdstls(&redirection(b"DER")).unwrap();
        let with_nla = SecurityProtocol::SSL | SecurityProtocol::HYBRID;
        for (requested, sign_in) in [
            (config().requested, SignIn::from(own())),
            (SecurityProtocol::RDSTLS, own().into()),
            (SecurityProtocol::SSL, rdstls().into()),
            (with_nla, rdstls().into()),
        ] {
            let failure = connect_with_options(
                ServerAddr::new("localhost", port),
                ConnectConfig {
                    requested,
                    ..config()
                },
                sign_in,
                |stage| panic!("entered {stage}"),
                ConnectOptions::default(),
            )
            .await;
            assert!(
                matches!(failure, Err(ConnectFailure::SignInMismatch)),
                "{requested:?}: {failure:?}"
            );
        }
        let dialed = std::future::poll_fn(|cx| std::task::Poll::Ready(listener.poll_accept(cx)));
        assert!(dialed.await.is_pending());
    }

    #[tokio::test]
    #[ignore = "requires tests/fixtures/freerdp_redirector and JUSTRDP_REDIRECTOR"]
    async fn freerdp_signs_a_redirected_client_in_with_rdstls() {
        let (host, port) = redirector();
        let log = std::env::var("JUSTRDP_REDIRECTOR_LOG").expect("set JUSTRDP_REDIRECTOR_LOG");
        let lines = || std::fs::read_to_string(&log).expect("JUSTRDP_REDIRECTOR_LOG is target.log");
        let accept_any = || ConnectOptions {
            trust: TrustPolicy::DangerAcceptAny,
            ..ConnectOptions::default()
        };
        let redirected_by = async |port| {
            let first = ConnectConfig {
                requested: SecurityProtocol::SSL,
                ..test_config()
            };
            let server = ServerAddr::new(host.clone(), port);
            match connect_with_options(server, first, own(), |_| {}, accept_any()).await {
                Err(ConnectFailure::Redirected(redirection)) => redirection,
                other => panic!("not redirected: {:?}", other.err()),
            }
        };
        let sign_in = async |redirection: &ServerRedirection| {
            let next = RedirectionChain::new()
                .next_config(config(), redirection)
                .unwrap();
            let to = targets(redirection, &host, &host).remove(0);
            connect_with_options(
                ServerAddr::new(to.server_name, port + 5),
                next,
                own().redirected_rdstls(redirection).unwrap(),
                |_| {},
                ConnectOptions {
                    dial_address: Some(to.address),
                    ..accept_any()
                },
            )
            .await
        };

        let sent = redirected_by(port + 4).await;
        let blob = utf16("encrypted for the target");
        assert_eq!(
            sent.password,
            Some(RedirectionPassword::Rdstls(Zeroizing::new(blob)))
        );
        assert_eq!(sent.redirection_guid, Some(utf16("RmFrZUd1aWQ=")));
        let before = lines();
        let outcome = sign_in(&sent).await.unwrap();
        assert_eq!(outcome.mcs.selected, SecurityProtocol::RDSTLS);
        drop(outcome);
        let signed_in = lines();
        let line = signed_in.strip_prefix(&before).unwrap();
        assert!(
            line.starts_with("user=alice domain=CORP password_chars=0 "),
            "{line}"
        );

        let mut other_password = sent.clone();
        other_password.password = Some(RedirectionPassword::Rdstls(Zeroizing::new(utf16("spent"))));
        let mut other_guid = sent.clone();
        other_guid.redirection_guid = Some(utf16("T3RoZXI="));
        for (redirection, expected) in [
            (other_password, RdstlsResultCode::LOGON_FAILURE),
            (other_guid, RdstlsResultCode::ACCESS_DENIED),
        ] {
            let refused = sign_in(&redirection).await;
            assert!(
                matches!(
                    refused,
                    Err(ConnectFailure::Protocol(ConnectError::RdstlsRefused { result }))
                        if result == expected
                ),
                "{expected}: {refused:?}"
            );
        }

        let another_server = redirected_by(port + 6).await;
        assert_ne!(another_server.target_certificate, sent.target_certificate);
        let refused = sign_in(&another_server).await;
        assert!(
            matches!(refused, Err(ConnectFailure::NotTheRedirectedServer)),
            "{refused:?}"
        );
        assert_eq!(lines(), signed_in);
    }

    struct Keyboard {
        commands: tokio::sync::mpsc::Sender<SessionCommand>,
        frames: Arc<AtomicUsize>,
    }

    impl Keyboard {
        async fn once_still(&self) {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut seen = 0;
            loop {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let frames = self.frames.load(Ordering::Relaxed);
                if (frames > 0 && frames == seen) || Instant::now() > deadline {
                    return;
                }
                seen = frames;
            }
        }

        async fn chord(&self, virtual_keys: &[u16]) {
            let keys = virtual_keys
                .iter()
                .map(|&vk| justrdp::input::scancode_from_windows_vk(vk).unwrap());
            let pressed = keys.clone().map(|key| key.press());
            let released = keys.rev().map(|key| key.release());
            let events = pressed.chain(released).collect();
            let _ = self.commands.send(SessionCommand::Input(events)).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        async fn sign_in(self, password: Zeroizing<String>) {
            self.once_still().await;
            self.chord(&[ENTER]).await;
            self.once_still().await;
            for key in password.chars() {
                assert!(matches!(key, 'a'..='z' | '0'..='9'), "a key of its own");
                self.chord(&[key.to_ascii_uppercase() as u16]).await;
            }
            self.chord(&[ENTER]).await;
            std::future::pending().await
        }

        async fn sign_out(self) {
            const CONTROL_ALT_DELETE: [u16; 3] = [0x11, 0x12, 0x2E];
            const RIGHT: u16 = 0x27;
            self.once_still().await;
            self.chord(&CONTROL_ALT_DELETE).await;
            self.once_still().await;
            self.chord(&[RIGHT]).await;
            self.chord(&[ENTER]).await;
            std::future::pending().await
        }
    }

    const ENTER: u16 = 0x0D;

    /// Issue #821: from the first connection to GNOME's remote login, over its greeter, to the
    /// desktop of the account that signs in there, and out of it again.
    #[tokio::test]
    #[ignore = "requires GNOME remote login in system mode and JUSTRDP_GNOME_* env vars"]
    async fn gnome_remote_login_is_followed_from_the_first_connection_to_the_desktop() {
        let var = |name: &str| {
            Zeroizing::new(std::env::var(name).unwrap_or_else(|_| panic!("set {name}")))
        };
        let host = var("JUSTRDP_GNOME_SERVER").to_string();
        let first = || Credentials {
            username: var("JUSTRDP_GNOME_LOGIN_USER").to_string(),
            password: var("JUSTRDP_GNOME_LOGIN_PASSWORD"),
            domain: None,
        };
        let desktop_password = var("JUSTRDP_GNOME_PASSWORD");

        let mut chain = RedirectionChain::new();
        let mut config = test_config();
        let mut sign_in = SignIn::from(first());
        let mut dial = host.clone();
        let mut painted = Vec::new();
        loop {
            let hop = chain.followed();
            let mut options = ConnectOptions {
                trust: TrustPolicy::DangerAcceptAny,
                ..ConnectOptions::default()
            };
            options.dial_address = Some(dial);
            let server = ServerAddr::new(host.clone(), 3389);
            let outcome = connect_with_options(server, config.clone(), sign_in, |_| {}, options)
                .await
                .unwrap_or_else(|failure| panic!("connection {hop}: {failure}"));
            let selected = outcome.mcs.selected;

            let frames = Arc::new(AtomicUsize::new(0));
            let (commands_tx, mut commands) = tokio::sync::mpsc::channel(16);
            let keyboard = Keyboard {
                commands: commands_tx,
                frames: frames.clone(),
            };
            let password = desktop_password.clone();
            let person = async move {
                match hop {
                    0 => std::future::pending().await,
                    1 => keyboard.sign_in(password).await,
                    _ => keyboard.sign_out().await,
                }
            };
            let mut machine = justrdp::SessionStateMachine::new(
                session_config_from(&outcome, config.capabilities.clone()),
                outcome.activation.leftover.clone(),
            )
            .unwrap();
            let mut stream = outcome.stream;
            let mut redirected = None;
            let mut most_colours = 0;
            let cancel = CancellationToken::new();
            let session = run_session_with_commands(
                &mut stream,
                &mut machine,
                |_, framebuffer| {
                    frames.fetch_add(1, Ordering::Relaxed);
                    let colours = colour_count(framebuffer, 257);
                    if colours > most_colours {
                        most_colours = colours;
                        dump_ppm(framebuffer, &format!("justrdp-821-gnome-{hop}.ppm"));
                    }
                },
                |_| {},
                |event| {
                    if let SessionEvent::Redirected(redirection) = event {
                        redirected = Some(redirection);
                    }
                },
                &mut commands,
                &cancel,
            );
            let session = tokio::time::timeout(Duration::from_secs(120), session);
            let ended = tokio::select! {
                ended = session => ended,
                () = person => unreachable!("the person waits for the session to end"),
            };
            let frames = frames.load(Ordering::Relaxed);
            eprintln!(
                "connection {hop}: {selected:?}, {frames} frames, {most_colours} colours, {ended:?}"
            );
            assert!(matches!(ended, Ok(Ok(_))), "connection {hop}: {ended:?}");
            painted.push((selected, most_colours > 16));
            let Some(redirection) = redirected else {
                break;
            };
            config = chain.next_config(config, &redirection).unwrap();
            config.requested = SecurityProtocol::SSL | SecurityProtocol::RDSTLS;
            dial = targets(&redirection, &host, &host).remove(0).address;
            sign_in = first().redirected_rdstls(&redirection).unwrap().into();
        }
        assert_eq!(
            painted,
            [
                (SecurityProtocol::HYBRID_EX, false),
                (SecurityProtocol::RDSTLS, true),
                (SecurityProtocol::RDSTLS, true),
            ],
            "the remote login service, the greeter and the desktop"
        );
        assert_eq!(chain.followed(), 2);
    }

    #[test]
    fn a_redirection_without_all_that_rdstls_needs_gives_no_sign_in() {
        let whole = redirection(b"DER");
        assert!(own().redirected_rdstls(&whole).is_ok());
        let without = |change: fn(&mut ServerRedirection)| {
            let mut redirection = whole.clone();
            change(&mut redirection);
            own().redirected_rdstls(&redirection).unwrap_err()
        };
        use RdstlsUnavailable::*;
        assert_eq!(without(|r| r.password = None), NoPassword);
        assert_eq!(
            without(|r| r.password = Some(RedirectionPassword::Text("clear".to_string().into()))),
            NoPassword
        );
        assert_eq!(
            without(|r| r.password = Some(RedirectionPassword::Opaque(vec![1].into()))),
            NoPassword
        );
        assert_eq!(
            without(|r| r.target_certificate = None),
            NoTargetCertificate
        );
        assert_eq!(
            without(|r| r.target_certificate = Some(Vec::new())),
            NoTargetCertificate
        );
        assert_eq!(without(|r| r.redirection_guid = None), NoRedirectionGuid);
        assert_eq!(
            without(|r| r.redirection_guid = Some(Vec::new())),
            NoRedirectionGuid
        );
        assert_eq!(
            without(|r| r.redirection_guid = Some(vec![0; 0x1_0000])),
            Encode(EncodeError::TooLong {
                field: "RedirectionGuid",
                len: 0x1_0000,
                max: 0xFFFF
            })
        );
    }

    #[test]
    fn a_sign_in_names_the_account_as_the_server_sent_it() {
        for (sent_user_name, sent_domain, user_name, domain) in [
            ("alice", Some("CORP"), "alice", "CORP"),
            ("CORP\\alice", Some("CORP"), "CORP\\alice", "CORP"),
            (
                "alice@corp.example.com",
                Some("CORP"),
                "alice@corp.example.com",
                "CORP",
            ),
            ("a\\b", None, "a\\b", ""),
            ("a\\b", Some(""), "a\\b", ""),
            ("alice", None, "alice", "WORKGROUP"),
            ("alice", Some(""), "alice", "WORKGROUP"),
            ("", Some("CORP"), "rdptest", "CORP"),
        ] {
            let mut redirection = redirection(b"DER");
            redirection.user_name = Some(sent_user_name.to_string());
            redirection.domain = sent_domain.map(str::to_string);
            let sign_in = own().redirected_rdstls(&redirection).unwrap();
            assert_eq!(
                sign_in.request(),
                request_for(user_name, domain),
                "{sent_user_name:?} {sent_domain:?}"
            );
        }
    }

    #[test]
    fn a_sign_in_leaves_the_blob_in_no_freed_memory() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let server = identity();
        let redirection = redirection(&server.certificate);
        let tls = server_config(server.certificate, server.key);
        let (started, port) = std::sync::mpsc::channel();
        let serving = std::thread::spawn(move || {
            runtime().block_on(async move {
                let (port, served) = target(tls, RdstlsResultCode::ACCESS_DENIED).await;
                started.send(port).unwrap();
                served.await.unwrap()
            })
        });
        let port = port.recv().unwrap();
        let client = runtime();
        let freed = freed_holding(&[BLOB], || {
            let made = own().redirected_rdstls(&redirection).unwrap();
            let failure = client.block_on(Box::pin(sign_in(
                port,
                made,
                TrustPolicy::DangerAcceptAny,
                &mut Vec::new(),
            )));
            assert!(failure.is_err());
        });
        assert_eq!(serving.join().unwrap().after_tls, expected_request());
        assert_eq!(freed, 0);
    }
}
