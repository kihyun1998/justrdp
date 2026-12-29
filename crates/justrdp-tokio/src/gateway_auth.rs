//! Signing in to an RD Gateway: what the host hands over, and the HTTP NTLM exchange that carries
//! a password (MS-TSGU 3.3.5.1, `docs/map/territory/rd-gateway.md`).

use std::future::Ready;
use std::io;
use std::time::Duration;

use justrdp::gateway::PaaCookie;
use justrdp::tls::{EndPointHash, end_point_hash};
use sspi::{
    BufferType, ClientRequestFlags, CredentialUse, DataRepresentation, Negotiate, Ntlm,
    SecurityBuffer, Sspi, SspiImpl,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::client::TlsStream;

use crate::Credentials;
use crate::gateway::{GatewayFailure, GatewayFailureKind, in_stage};
use crate::websocket::{self, HttpCookies, Unauthorized, UpgradeAuth, UpgradeError};

/// How the host signs in to the RD Gateway, with the callback that gives what the gateway needs.
/// Each callback is asked once at most, only after the TLS handshake with the gateway succeeded.
///
/// A host that always uses one of the two builds it with [`GatewaySignIn::with_cookie`] or
/// [`GatewaySignIn::with_password`], which fill in the type of the callback it does not have. A
/// host that chooses while running names the variants, each with its callback.
#[derive(Debug, Clone)]
pub enum GatewaySignIn<C, P> {
    /// Pluggable authentication (PAA): the gateway checks a cookie it or its portal issued.
    ///
    /// The callback is asked in [`justrdp::gateway::STAGE_TUNNEL_CREATE`], right before the
    /// tunnel create that carries the cookie, once the gateway took the connection, or both of
    /// [`GatewayTransport::TwoConnections`](crate::GatewayTransport::TwoConnections), and its
    /// handshake response offered PAA. The cookie is written to the gateway and to nothing else.
    /// `None` gives no cookie: the tunnel create is not sent, the connection is closed and the
    /// failure is [`justrdp::gateway::GatewayErrorKind::CookieDeclined`] in that stage. A cookie
    /// too long to send fails the same way with [`justrdp::gateway::GatewayErrorKind::Cookie`].
    Cookie(C),
    /// An account name and password, checked by the gateway itself over HTTP NTLM. The password
    /// does not leave the process: the gateway gets an NTLM response made with it.
    ///
    /// The callback is asked in [`STAGE_WEBSOCKET_UPGRADE`](crate::STAGE_WEBSOCKET_UPGRADE),
    /// when the gateway answered HTTP 401 with a scheme that carries NTLM: `Negotiate`, or
    /// `NTLM` where that is not offered. A gateway that upgrades the connection without
    /// authentication never asks. Failures are [`GatewayFailureKind::SignIn`] in that stage.
    ///
    /// NTLM signs one connection in, so with
    /// [`GatewayTransport::TwoConnections`](crate::GatewayTransport::TwoConnections) the second is
    /// signed in the same way in [`STAGE_IN_CONNECTION`](crate::STAGE_IN_CONNECTION), without
    /// another question. Where the gateway wants the account on the second alone, the callback is asked in that stage. The password is kept in memory for that, and wiped once it is signed in or
    /// the attempt has failed.
    ///
    /// The response is bound to the gateway's certificate (RFC 5929 `tls-server-end-point`), so
    /// a gateway that checks the binding refuses it where something between the two ends TLS. It
    /// is sent with no binding for a certificate whose signature algorithm RFC 5929 defines none
    /// for, such as Ed25519. Windows Server 2019 answers a missing or wrong binding by ending the
    /// connection, which is a [`GatewayFailureKind::Io`].
    ///
    /// To sign in to the target with the same account, give the same [`Credentials`] to
    /// [`crate::connect_over_gateway`] as well.
    Password(P),
}

/// The callback type of the way of signing in a host does not use.
pub type NeverAsked<T> = fn() -> Ready<Option<T>>;

impl<C> GatewaySignIn<C, NeverAsked<Credentials>>
where
    C: AsyncFnMut() -> Option<PaaCookie>,
{
    /// [`GatewaySignIn::Cookie`] for a host that never signs in with a password.
    pub fn with_cookie(on_cookie: C) -> Self {
        Self::Cookie(on_cookie)
    }
}

impl<P> GatewaySignIn<NeverAsked<PaaCookie>, P>
where
    P: AsyncFnMut() -> Option<Credentials>,
{
    /// [`GatewaySignIn::Password`] for a host that never signs in with a cookie.
    pub fn with_password(on_password: P) -> Self {
        Self::Password(on_password)
    }
}

/// Why [`GatewaySignIn::Password`] did not sign in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewaySignInError {
    /// The gateway answered the finished exchange with HTTP 401: it refused the account or its
    /// password.
    Refused,
    /// The host gave no credentials.
    Declined,
    /// The gateway's HTTP 401 offers neither `Negotiate` nor `NTLM`.
    NtlmNotOffered,
    /// The gateway's HTTP 401 ends the connection, or has a body whose end this client does not
    /// read. NTLM authenticates one connection, so the exchange cannot go on.
    ConnectionNotKept,
    /// The NTLM exchange failed on this side: an account name that cannot be sent, or a challenge
    /// that is missing or malformed.
    Ntlm {
        /// A description of the failure, without the password.
        reason: String,
    },
}

impl std::fmt::Display for GatewaySignInError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused => f.write_str("the gateway refused the account or its password"),
            Self::Declined => f.write_str("the host gave no credentials for the gateway"),
            Self::NtlmNotOffered => {
                f.write_str("the gateway offers neither Negotiate nor NTLM authentication")
            }
            Self::ConnectionNotKept => f.write_str(
                "the gateway's HTTP 401 leaves no connection to continue the NTLM exchange on",
            ),
            Self::Ntlm { reason } => write!(f, "the NTLM exchange failed: {reason}"),
        }
    }
}

impl std::error::Error for GatewaySignInError {}

fn ntlm_failure(reason: impl std::fmt::Display) -> GatewayFailureKind {
    GatewayFailureKind::SignIn(GatewaySignInError::Ntlm {
        reason: reason.to_string(),
    })
}

/// The `tls-server-end-point` channel binding of the gateway's certificate (RFC 5929 section 4):
/// the application data of the binding NTLM hashes. `None` where RFC 5929 defines none.
pub(crate) fn channel_binding<IO>(tls: &TlsStream<IO>) -> Option<Vec<u8>> {
    let certificate = crate::peer_certificate(tls).ok()?;
    let algorithm = match end_point_hash(certificate).ok().flatten() {
        Some(EndPointHash::Sha224) => &aws_lc_rs::digest::SHA224,
        Some(EndPointHash::Sha256) => &aws_lc_rs::digest::SHA256,
        Some(EndPointHash::Sha384) => &aws_lc_rs::digest::SHA384,
        Some(EndPointHash::Sha512) => &aws_lc_rs::digest::SHA512,
        None => {
            tracing::debug!("the RD Gateway's certificate has no channel binding");
            return None;
        }
    };
    let mut binding = b"tls-server-end-point:".to_vec();
    binding.extend_from_slice(aws_lc_rs::digest::digest(algorithm, certificate).as_ref());
    Some(binding)
}

/// `application_data` as the `SEC_CHANNEL_BINDINGS` structure `sspi` reads: a 32-byte header
/// with no initiator and no acceptor address, then the data.
fn sec_channel_bindings(application_data: &[u8]) -> Vec<u8> {
    const HEADER_LEN: u32 = 32;
    let mut out = vec![0; 24];
    #[expect(
        clippy::cast_possible_truncation,
        reason = "channel_binding's prefix and a digest, at most 85 bytes"
    )]
    out.extend((application_data.len() as u32).to_le_bytes());
    out.extend(HEADER_LEN.to_le_bytes());
    out.extend_from_slice(application_data);
    out
}

pub(crate) struct Account<'a, P> {
    on_password: &'a mut P,
    given: Option<Credentials>,
}

impl<'a, P: AsyncFnMut() -> Option<Credentials>> Account<'a, P> {
    pub(crate) fn new(on_password: &'a mut P) -> Self {
        Self {
            on_password,
            given: None,
        }
    }

    async fn get(&mut self) -> Option<&Credentials> {
        if self.given.is_none() {
            tracing::debug!("asking the host for the RD Gateway credentials");
            self.given = (self.on_password)().await;
        }
        self.given.as_ref()
    }
}

pub(crate) struct Exchange<R, A> {
    pub(crate) request: R,
    pub(crate) accepted: A,
    pub(crate) stage: &'static str,
    pub(crate) timeout: Duration,
}

#[derive(Default)]
pub(crate) struct Received {
    pub(crate) buf: Vec<u8>,
    pub(crate) cookies: HttpCookies,
}

enum Answer<T> {
    Accepted(T),
    Unauthorized(Unauthorized),
}

impl<R, A, T> Exchange<R, A>
where
    R: Fn(UpgradeAuth<'_>) -> Vec<u8>,
    A: Fn(&[u8]) -> Result<Option<(usize, T)>, UpgradeError>,
{
    pub(crate) async fn sign_in<S, P>(
        &self,
        io: &mut S,
        channel_binding: Option<&[u8]>,
        account: Option<&mut Account<'_, P>>,
    ) -> Result<(T, Received), GatewayFailure>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        P: AsyncFnMut() -> Option<Credentials>,
    {
        let mut received = Received::default();
        let accepted = match account {
            None => self.for_cookie(io, &mut received).await?,
            Some(account) => {
                self.with_password(io, channel_binding, account, &mut received)
                    .await?
            }
        };
        Ok((accepted, received))
    }

    async fn for_cookie<S>(&self, io: &mut S, received: &mut Received) -> Result<T, GatewayFailure>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match self.send(io, UpgradeAuth::Paa, received).await? {
            Answer::Accepted(accepted) => Ok(accepted),
            Answer::Unauthorized(_) => {
                Err(self.failure(GatewayFailureKind::Upgrade(UpgradeError::Status(401))))
            }
        }
    }

    async fn with_password<S, P>(
        &self,
        io: &mut S,
        channel_binding: Option<&[u8]>,
        account: &mut Account<'_, P>,
        received: &mut Received,
    ) -> Result<T, GatewayFailure>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        P: AsyncFnMut() -> Option<Credentials>,
    {
        let unauthorized = match self
            .send(io, UpgradeAuth::Unauthenticated, received)
            .await?
        {
            Answer::Accepted(accepted) => return Ok(accepted),
            Answer::Unauthorized(unauthorized) => unauthorized,
        };
        let scheme = ["Negotiate", "NTLM"]
            .into_iter()
            .find(|scheme| unauthorized.challenge(scheme).is_some())
            .ok_or_else(|| self.sign_in_failure(GatewaySignInError::NtlmNotOffered))?;
        self.read_past(io, &unauthorized, received).await?;

        let ntlm = |kind| self.failure(kind);
        let credentials = account
            .get()
            .await
            .ok_or_else(|| self.sign_in_failure(GatewaySignInError::Declined))?;
        let identity = credentials.identity().map_err(ntlm_failure).map_err(ntlm)?;
        if scheme == "Negotiate" {
            let package = Negotiate::new_client(crate::ntlm_only_negotiate())
                .map_err(ntlm_failure)
                .map_err(ntlm)?;
            let identity = sspi::Credentials::AuthIdentity(identity);
            let client = NtlmClient::new(package, &identity, channel_binding).map_err(ntlm)?;
            self.converse(io, scheme, client, received).await
        } else {
            let client = NtlmClient::new(Ntlm::new(), &identity, channel_binding).map_err(ntlm)?;
            self.converse(io, scheme, client, received).await
        }
    }

    async fn converse<S, P>(
        &self,
        io: &mut S,
        scheme: &str,
        mut client: NtlmClient<P>,
        received: &mut Received,
    ) -> Result<T, GatewayFailure>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        P: Sspi + SspiImpl,
    {
        let ntlm = |kind| self.failure(kind);
        let value = |token: &[u8]| format!("{scheme} {}", websocket::base64(token));
        let negotiate = value(&client.negotiate().map_err(ntlm)?);
        let unauthorized = match self
            .send(io, UpgradeAuth::Authorization(&negotiate), received)
            .await?
        {
            Answer::Accepted(accepted) => return Ok(accepted),
            Answer::Unauthorized(unauthorized) => unauthorized,
        };
        let challenge = unauthorized
            .challenge(scheme)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| ntlm(ntlm_failure("the gateway sent no challenge")))?;
        let challenge = websocket::base64_decode(challenge)
            .ok_or_else(|| ntlm(ntlm_failure("the gateway's challenge is not base64")))?;
        self.read_past(io, &unauthorized, received).await?;

        let authenticate = value(&client.authenticate(challenge).map_err(ntlm)?);
        match self
            .send(io, UpgradeAuth::Authorization(&authenticate), received)
            .await?
        {
            Answer::Accepted(accepted) => Ok(accepted),
            Answer::Unauthorized(_) => Err(self.sign_in_failure(GatewaySignInError::Refused)),
        }
    }

    async fn send<S>(
        &self,
        io: &mut S,
        auth: UpgradeAuth<'_>,
        received: &mut Received,
    ) -> Result<Answer<T>, GatewayFailure>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let request = (self.request)(auth);
        in_stage(self.stage, self.timeout, async {
            io.write_all(&request).await?;
            io.flush().await?;
            loop {
                match (self.accepted)(&received.buf) {
                    Ok(Some((header_len, accepted))) => {
                        received.cookies.collect(&received.buf);
                        received.buf.drain(..header_len);
                        return Ok(Ok(Answer::Accepted(accepted)));
                    }
                    Ok(None) => read_more(io, &mut received.buf).await?,
                    Err(e) => {
                        return Ok(match websocket::parse_unauthorized(&received.buf) {
                            Some(unauthorized) => {
                                received.cookies.collect(&received.buf);
                                Ok(Answer::Unauthorized(unauthorized))
                            }
                            None => Err(e),
                        });
                    }
                }
            }
        })
        .await?
        .map_err(|e| self.failure(GatewayFailureKind::Upgrade(e)))
    }

    async fn read_past<S>(
        &self,
        io: &mut S,
        unauthorized: &Unauthorized,
        received: &mut Received,
    ) -> Result<(), GatewayFailure>
    where
        S: AsyncRead + Unpin,
    {
        let body_len = unauthorized
            .body_len
            .ok_or_else(|| self.sign_in_failure(GatewaySignInError::ConnectionNotKept))?;
        let len = unauthorized.header_len + body_len;
        in_stage(self.stage, self.timeout, async {
            while received.buf.len() < len {
                read_more(io, &mut received.buf).await?;
            }
            Ok(())
        })
        .await?;
        received.buf.drain(..len);
        Ok(())
    }

    fn failure(&self, kind: GatewayFailureKind) -> GatewayFailure {
        GatewayFailure {
            stage: self.stage,
            kind,
        }
    }

    fn sign_in_failure(&self, error: GatewaySignInError) -> GatewayFailure {
        self.failure(GatewayFailureKind::SignIn(error))
    }
}

async fn read_more(io: &mut (impl AsyncRead + Unpin), buf: &mut Vec<u8>) -> io::Result<()> {
    let mut chunk = [0u8; 1024];
    let n = io.read(&mut chunk).await?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the gateway ended the connection",
        ));
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

struct NtlmClient<P: SspiImpl> {
    package: P,
    credentials: P::CredentialsHandle,
    channel_binding: Option<Vec<u8>>,
}

impl<P: Sspi + SspiImpl> NtlmClient<P> {
    fn new(
        mut package: P,
        identity: &P::AuthenticationData,
        channel_binding: Option<&[u8]>,
    ) -> Result<Self, GatewayFailureKind> {
        let credentials = package
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(identity)
            .execute(&mut package)
            .map_err(ntlm_failure)?
            .credentials_handle;
        Ok(Self {
            package,
            credentials,
            channel_binding: channel_binding.map(sec_channel_bindings),
        })
    }

    fn negotiate(&mut self) -> Result<Vec<u8>, GatewayFailureKind> {
        self.step(Vec::new())
    }

    fn authenticate(&mut self, challenge: Vec<u8>) -> Result<Vec<u8>, GatewayFailureKind> {
        self.step(challenge)
    }

    fn step(&mut self, token: Vec<u8>) -> Result<Vec<u8>, GatewayFailureKind> {
        let mut input = vec![SecurityBuffer::new(token, BufferType::Token)];
        if let Some(binding) = &self.channel_binding {
            input.push(SecurityBuffer::new(
                binding.clone(),
                BufferType::ChannelBindings,
            ));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = self
            .package
            .initialize_security_context()
            .with_credentials_handle(&mut self.credentials)
            .with_context_requirements(ClientRequestFlags::empty())
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        self.package
            .initialize_security_context_impl(&mut builder)
            .map_err(ntlm_failure)?
            .resolve_to_result()
            .map_err(ntlm_failure)?;
        let [token] = output;
        Ok(token.buffer)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use sspi::builders::EmptyAcceptSecurityContext;
    use sspi::{AuthIdentity, SecurityStatus, ServerRequestFlags, SspiEx, Username};

    use super::*;
    use crate::STAGE_WEBSOCKET_UPGRADE;
    use crate::gateway::tests::{GatewayEnd, P256, StandIn, gives, open_with, within};
    use crate::{GatewayOptions, GatewayStream};

    const USER: &str = "gwuser";
    const PASSWORD: &str = "gateway-pass-744";

    fn credentials(password: &str) -> Credentials {
        Credentials {
            username: USER.to_string(),
            password: password.to_string().into(),
            domain: None,
        }
    }

    fn password_never_asked() -> GatewaySignIn<NeverAsked<PaaCookie>, NeverAsked<Credentials>> {
        GatewaySignIn::with_password(|| panic!("the host was asked for the credentials"))
    }

    struct NtlmServer<P: SspiImpl> {
        package: P,
        credentials: P::CredentialsHandle,
        identity: P::AuthenticationData,
        channel_binding: Vec<u8>,
    }

    impl<P: Sspi + SspiEx> NtlmServer<P>
    where
        P::AuthenticationData: Clone,
    {
        fn new(mut package: P, identity: P::AuthenticationData, channel_binding: &[u8]) -> Self {
            let credentials = package
                .acquire_credentials_handle()
                .with_credential_use(CredentialUse::Inbound)
                .with_auth_data(&identity)
                .execute(&mut package)
                .unwrap()
                .credentials_handle;
            Self {
                package,
                credentials,
                identity,
                channel_binding: sec_channel_bindings(channel_binding),
            }
        }

        fn accept(&mut self, token: Vec<u8>) -> sspi::Result<(SecurityStatus, Vec<u8>)> {
            let mut input = [
                SecurityBuffer::new(token, BufferType::Token),
                SecurityBuffer::new(self.channel_binding.clone(), BufferType::ChannelBindings),
            ];
            let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
            let builder: EmptyAcceptSecurityContext<'_, P::CredentialsHandle> =
                self.package.accept_security_context();
            let builder = builder
                .with_credentials_handle(&mut self.credentials)
                .with_context_requirements(ServerRequestFlags::empty())
                .with_target_data_representation(DataRepresentation::Native)
                .with_input(&mut input)
                .with_output(&mut output);
            let status = self
                .package
                .accept_security_context_impl(builder)?
                .resolve_to_result()?
                .status;
            let [token] = output;
            Ok((status, token.buffer))
        }

        fn challenge(&mut self, token: Vec<u8>) -> Vec<u8> {
            let (status, challenge) = self.accept(token).unwrap();
            assert_eq!(status, SecurityStatus::ContinueNeeded);
            challenge
        }

        fn authenticates(&mut self, token: Vec<u8>) -> sspi::Result<()> {
            let (status, _) = self.accept(token)?;
            assert_ne!(status, SecurityStatus::ContinueNeeded);
            self.package
                .custom_set_auth_identity(self.identity.clone())?;
            self.package.complete_auth_token(&mut [])?;
            Ok(())
        }
    }

    #[derive(Clone)]
    pub(crate) struct NtlmGateway {
        pub(crate) offers: &'static str,
        pub(crate) username: &'static str,
        pub(crate) password: &'static str,
        pub(crate) channel_binding: Vec<u8>,
        pub(crate) headers_of_the_401s: [&'static str; 2],
    }

    impl NtlmGateway {
        pub(crate) async fn upgrade<S>(&self, gateway: &mut StandIn<S>) -> (Vec<String>, bool)
        where
            S: AsyncRead + AsyncWrite + Unpin,
        {
            let (requests, admitted) = self.sign_in(gateway).await;
            if admitted {
                gateway.accept_upgrade(&requests[2]).await;
            }
            (requests, admitted)
        }

        /// The exchange without the answer to its last request, where that is not a refusal.
        pub(crate) async fn sign_in<S>(&self, gateway: &mut StandIn<S>) -> (Vec<String>, bool)
        where
            S: AsyncRead + AsyncWrite + Unpin,
        {
            let identity = AuthIdentity {
                username: Username::new(self.username, None).unwrap(),
                password: self.password.to_string().into(),
            };
            let first = gateway.read_request().await;
            let offers = format!(
                "{}WWW-Authenticate: {}\r\nContent-Length: 0",
                self.headers_of_the_401s[0], self.offers
            );
            unauthorized(gateway, &offers, b"").await;
            if self.offers.contains("Negotiate") {
                let config = crate::ntlm_only_negotiate();
                let package = Negotiate::new_server(config, vec![identity.clone()]).unwrap();
                let identity = sspi::Credentials::AuthIdentity(identity);
                let server = NtlmServer::new(package, identity, &self.channel_binding);
                self.converse(gateway, "Negotiate", server, first).await
            } else {
                let server = NtlmServer::new(Ntlm::new(), identity, &self.channel_binding);
                self.converse(gateway, "NTLM", server, first).await
            }
        }

        async fn converse<S, P>(
            &self,
            gateway: &mut StandIn<S>,
            scheme: &str,
            mut server: NtlmServer<P>,
            first: String,
        ) -> (Vec<String>, bool)
        where
            S: AsyncRead + AsyncWrite + Unpin,
            P: Sspi + SspiEx,
            P::AuthenticationData: Clone,
        {
            let second = gateway.read_request().await;
            let challenge = websocket::base64(&server.challenge(token(&second, scheme)));
            let header = format!(
                "{}WWW-Authenticate: {scheme} {challenge}\r\nContent-Length: 341",
                self.headers_of_the_401s[1]
            );
            unauthorized(gateway, &header, &[b'x'; 341]).await;

            let third = gateway.read_request().await;
            let outcome = server.authenticates(token(&third, scheme));
            let requests = vec![first, second, third];
            match outcome {
                Ok(()) => return (requests, true),
                Err(e) if e.error_type == sspi::ErrorKind::BadBindings => {}
                Err(_) => unauthorized(gateway, "Content-Length: 0", b"").await,
            }
            (requests, false)
        }
    }

    async fn unauthorized<S>(gateway: &mut StandIn<S>, headers: &str, body: &[u8])
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut response = format!("HTTP/1.1 401 Access Denied\r\n{headers}\r\n\r\n").into_bytes();
        response.extend_from_slice(body);
        gateway.io.write_all(&response).await.unwrap();
        gateway.io.flush().await.unwrap();
    }

    fn token(request: &str, scheme: &str) -> Vec<u8> {
        let token = request
            .lines()
            .find_map(|line| line.strip_prefix(&format!("Authorization: {scheme} ")))
            .unwrap_or_else(|| panic!("no {scheme} token in {request}"));
        websocket::base64_decode(token).unwrap()
    }

    /// RFC 5929 section 4 for a certificate signed over SHA-256.
    pub(crate) fn sha_256_binding(certificate: &[u8]) -> Vec<u8> {
        binding(&aws_lc_rs::digest::SHA256, certificate)
    }

    fn binding(algorithm: &'static aws_lc_rs::digest::Algorithm, certificate: &[u8]) -> Vec<u8> {
        let hash = aws_lc_rs::digest::digest(algorithm, certificate);
        [b"tls-server-end-point:", hash.as_ref()].concat()
    }

    fn ntlm_gateway(offers: &'static str, channel_binding: Vec<u8>) -> NtlmGateway {
        NtlmGateway {
            offers,
            username: USER,
            password: PASSWORD,
            channel_binding,
            headers_of_the_401s: ["", ""],
        }
    }

    async fn open_against<C, P, F, Fut, T>(
        algorithm: &'static rcgen::SignatureAlgorithm,
        sign_in: GatewaySignIn<C, P>,
        stage: Duration,
        serve: F,
    ) -> (Result<GatewayStream, GatewayFailure>, T)
    where
        C: AsyncFnMut() -> Option<PaaCookie>,
        P: AsyncFnMut() -> Option<Credentials>,
        F: FnOnce(GatewayEnd, Vec<u8>) -> Fut,
        Fut: Future<Output = T>,
    {
        let mut options = GatewayOptions::default();
        options.timeouts.stage = stage;
        open_with(algorithm, sign_in, options, serve).await
    }

    const STAGE: Duration = Duration::from_secs(5);

    fn error_of(opened: Result<GatewayStream, GatewayFailure>) -> GatewaySignInError {
        let failure = opened.expect_err("the tunnel must not open");
        assert_eq!(failure.stage, STAGE_WEBSOCKET_UPGRADE, "{failure}");
        assert!(!failure.to_string().contains(PASSWORD));
        assert!(!format!("{failure:?}").contains(PASSWORD));
        match failure.kind {
            GatewayFailureKind::SignIn(error) => error,
            kind => panic!("not a sign-in failure: {kind:?}"),
        }
    }

    #[tokio::test]
    async fn the_right_password_opens_the_tunnel_with_no_cookie() {
        for (offers, scheme) in [
            ("Negotiate, NTLM, Basic realm=\"\"", "Negotiate"),
            ("Basic realm=\"\", NTLM", "NTLM"),
        ] {
            let mut asked = 0;
            let sign_in = GatewaySignIn::with_password(async || {
                asked += 1;
                Some(credentials(PASSWORD))
            });
            let (opened, (requests, sequence)) =
                open_against(P256, sign_in, STAGE, async |mut gateway, certificate| {
                    let ntlm = ntlm_gateway(offers, sha_256_binding(&certificate));
                    let (requests, upgraded) = ntlm.upgrade(&mut gateway).await;
                    assert!(upgraded, "{scheme}");
                    (requests, gateway.open_channel().await)
                })
                .await;
            opened.unwrap();
            assert_eq!(asked, 1);

            assert!(!requests[0].contains("Authorization"), "{}", requests[0]);
            for request in &requests {
                assert!(!request.contains("RDG-Auth-Scheme"), "{request}");
                for header in ["Sec-WebSocket-Key: ", "RDG-Connection-Id: "] {
                    let of = |request: &str| {
                        let line = request.lines().find(|line| line.starts_with(header));
                        line.unwrap().to_string()
                    };
                    assert_eq!(of(request), of(&requests[0]));
                }
            }
            // MS-TSGU 2.2.10.10 and 2.2.10.18: ExtendedAuth 0, and no optional field.
            assert_eq!(sequence[0][12..], [0x00, 0x00]);
            assert_eq!(
                sequence[1],
                [4, 0, 0, 0, 16, 0, 0, 0, 0x0E, 0, 0, 0, 0, 0, 0, 0]
            );
        }
    }

    #[tokio::test]
    async fn the_name_the_host_gives_rides_every_upgrade_request() {
        for (user_id, header) in [
            (
                Some("justrdp-623"),
                Some("RDG-User-Id: agB1AHMAdAByAGQAcAAtADYAMgAzAA==\r\n"),
            ),
            (Some("\u{BC15}\u{1F600}"), Some("RDG-User-Id: Fbw92ADe\r\n")),
            (None, None),
        ] {
            let options = || GatewayOptions {
                user_id: user_id.map(str::to_string),
                ..GatewayOptions::default()
            };
            let by_password = GatewaySignIn::with_password(async || Some(credentials(PASSWORD)));
            let (opened, mut requests) = open_with(
                P256,
                by_password,
                options(),
                async |mut gateway, certificate| {
                    let ntlm = ntlm_gateway("Negotiate", sha_256_binding(&certificate));
                    let (requests, _) = ntlm.upgrade(&mut gateway).await;
                    gateway.open_channel().await;
                    requests
                },
            )
            .await;
            opened.unwrap();
            assert_eq!(requests.len(), 3);

            let (opened, request) =
                open_with(P256, gives("tok"), options(), async |mut gateway, _| {
                    let request = gateway.upgrade().await;
                    gateway.open_channel().await;
                    request
                })
                .await;
            opened.unwrap();
            requests.push(request);

            for request in requests {
                let names = request.to_ascii_lowercase().matches("rdg-user-id").count();
                assert_eq!(names, usize::from(header.is_some()), "{request}");
                if let Some(header) = header {
                    assert!(request.contains(header), "{request}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_wrong_password_is_refused_as_such() {
        for offers in ["Negotiate", "NTLM"] {
            let sign_in = GatewaySignIn::with_password(async || Some(credentials("wrong")));
            let (opened, after) =
                open_against(P256, sign_in, STAGE, async |mut gateway, certificate| {
                    let ntlm = ntlm_gateway(offers, sha_256_binding(&certificate));
                    let (_, upgraded) = ntlm.upgrade(&mut gateway).await;
                    assert!(!upgraded);
                    within(gateway.io.read_u8()).await.map_err(|e| e.kind())
                })
                .await;
            assert_eq!(error_of(opened), GatewaySignInError::Refused, "{offers}");
            assert_eq!(after, Err(io::ErrorKind::UnexpectedEof), "nothing follows");
        }
    }

    /// `sspi`'s acceptor admits a response that carries no binding, so only a refused one shows
    /// that a binding was sent.
    #[tokio::test]
    async fn the_response_is_bound_to_the_gateways_certificate() {
        let sha_384 = |certificate: &[u8]| binding(&aws_lc_rs::digest::SHA384, certificate);
        let p384 = &rcgen::PKCS_ECDSA_P384_SHA384;
        type Binding = fn(&[u8]) -> Vec<u8>;
        let cases: [(_, Binding, _); 4] = [
            (P256, sha_256_binding, true),
            (P256, |_| sha_256_binding(b"another certificate"), false),
            (p384, sha_384, true),
            (p384, sha_256_binding, false),
        ];
        for offers in ["Negotiate", "NTLM"] {
            for (at, (algorithm, admits, admitted)) in cases.iter().enumerate() {
                let sign_in = GatewaySignIn::with_password(async || Some(credentials(PASSWORD)));
                let serve = async |mut gateway: GatewayEnd, certificate: Vec<u8>| {
                    let ntlm = ntlm_gateway(offers, admits(&certificate));
                    let (_, upgraded) = ntlm.upgrade(&mut gateway).await;
                    if upgraded {
                        gateway.open_channel().await;
                    }
                    upgraded
                };
                let (opened, upgraded) = open_against(algorithm, sign_in, STAGE, serve).await;
                assert_eq!(upgraded, *admitted, "{offers} case {at}");
                match opened {
                    Ok(_) => assert!(admitted),
                    Err(failure) => {
                        assert!(!admitted);
                        assert_eq!(failure.stage, STAGE_WEBSOCKET_UPGRADE);
                        assert!(
                            matches!(failure.kind, GatewayFailureKind::Io(_)),
                            "{failure}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn no_credentials_ends_the_connection_with_nothing_more_sent() {
        let sign_in = GatewaySignIn::with_password(async || None);
        let (opened, after) = open_against(P256, sign_in, STAGE, async |mut gateway, _| {
            gateway.read_request().await;
            unauthorized(
                &mut gateway,
                "WWW-Authenticate: NTLM\r\nContent-Length: 0",
                b"",
            )
            .await;
            within(gateway.io.read_u8()).await.map_err(|e| e.kind())
        })
        .await;
        let error = error_of(opened);
        assert_eq!(error, GatewaySignInError::Declined);
        assert_eq!(after, Err(io::ErrorKind::UnexpectedEof));
        assert_eq!(
            error.to_string(),
            "the host gave no credentials for the gateway"
        );
    }

    #[tokio::test]
    async fn a_401_the_exchange_cannot_use_fails_before_the_host_is_asked() {
        use GatewaySignInError::{ConnectionNotKept, NtlmNotOffered};
        for (headers, expected) in [
            ("Content-Length: 0", NtlmNotOffered),
            (
                "WWW-Authenticate: Basic realm=\"NTLM\"\r\nContent-Length: 0",
                NtlmNotOffered,
            ),
            (
                "WWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: close",
                ConnectionNotKept,
            ),
            (
                "WWW-Authenticate: Negotiate\r\nTransfer-Encoding: chunked",
                ConnectionNotKept,
            ),
        ] {
            let (opened, ()) = open_against(
                P256,
                password_never_asked(),
                STAGE,
                async |mut gateway, _| {
                    gateway.read_request().await;
                    unauthorized(&mut gateway, headers, b"").await;
                },
            )
            .await;
            assert_eq!(error_of(opened), expected, "{headers}");
        }
    }

    #[tokio::test]
    async fn a_challenge_the_exchange_cannot_use_is_a_typed_failure() {
        let ntlm = |reason: &str| GatewaySignInError::Ntlm {
            reason: reason.to_string(),
        };
        let no_challenge = ntlm("the gateway sent no challenge");
        for (headers, expected) in [
            ("Content-Length: 0", Some(no_challenge.clone())),
            (
                "WWW-Authenticate: NTLM\r\nContent-Length: 0",
                Some(no_challenge),
            ),
            (
                "WWW-Authenticate: NTLM ?\r\nContent-Length: 0",
                Some(ntlm("the gateway's challenge is not base64")),
            ),
            (
                "WWW-Authenticate: NTLM TlRMTQ==\r\nContent-Length: 0\r\nConnection: close",
                Some(GatewaySignInError::ConnectionNotKept),
            ),
            ("WWW-Authenticate: NTLM TlRMTQ==\r\nContent-Length: 0", None),
        ] {
            let sign_in = GatewaySignIn::with_password(async || Some(credentials(PASSWORD)));
            let (opened, ()) = open_against(P256, sign_in, STAGE, async |mut gateway, _| {
                gateway.read_request().await;
                unauthorized(
                    &mut gateway,
                    "WWW-Authenticate: NTLM\r\nContent-Length: 0",
                    b"",
                )
                .await;
                gateway.read_request().await;
                unauthorized(&mut gateway, headers, b"").await;
            })
            .await;
            let error = error_of(opened);
            match expected {
                Some(expected) => assert_eq!(error, expected, "{headers}"),
                None => assert!(matches!(error, GatewaySignInError::Ntlm { .. }), "{error}"),
            }
        }
    }

    #[tokio::test]
    async fn an_account_name_that_cannot_be_sent_fails_the_exchange_not_nla() {
        let sign_in = GatewaySignIn::with_password(async || {
            Some(Credentials {
                username: "a\\b\\c".to_string(),
                ..credentials(PASSWORD)
            })
        });
        let (opened, ()) = open_against(P256, sign_in, STAGE, async |mut gateway, _| {
            gateway.read_request().await;
            unauthorized(
                &mut gateway,
                "WWW-Authenticate: NTLM\r\nContent-Length: 0",
                b"",
            )
            .await;
        })
        .await;
        let GatewaySignInError::Ntlm { reason } = error_of(opened) else {
            panic!("not an NTLM failure");
        };
        assert!(reason.starts_with("invalid username: "), "{reason}");
    }

    #[tokio::test]
    async fn a_gateway_that_asks_for_no_authentication_never_asks_the_host() {
        let (opened, _) = open_against(
            P256,
            password_never_asked(),
            STAGE,
            async |mut gateway, _| {
                gateway.upgrade().await;
                gateway.open_channel().await
            },
        )
        .await;
        opened.unwrap();
    }

    #[tokio::test]
    async fn a_status_other_than_401_is_the_upgrades_failure() {
        let (opened, ()) = open_against(
            P256,
            password_never_asked(),
            STAGE,
            async |mut gateway, _| {
                gateway.read_request().await;
                let response = b"HTTP/1.1 503 Service Unavailable\r\n\r\n";
                gateway.io.write_all(response).await.unwrap();
                gateway.io.flush().await.unwrap();
            },
        )
        .await;
        assert!(matches!(
            opened.unwrap_err().kind,
            GatewayFailureKind::Upgrade(UpgradeError::Status(503))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn the_stage_timeout_bounds_the_gateway_and_not_the_host() {
        let stage = Duration::from_secs(1);
        let sign_in = GatewaySignIn::with_password(async || {
            tokio::time::sleep(stage * 60).await;
            Some(credentials(PASSWORD))
        });
        let (opened, waited) = open_against(P256, sign_in, stage, async |mut gateway, _| {
            gateway.read_request().await;
            unauthorized(
                &mut gateway,
                "WWW-Authenticate: NTLM\r\nContent-Length: 5",
                b"12345",
            )
            .await;
            let asked = tokio::time::Instant::now();
            gateway.read_request().await;
            let waited = asked.elapsed();
            unauthorized(
                &mut gateway,
                "WWW-Authenticate: NTLM TlRMTQ==\r\nContent-Length: 9",
                b"",
            )
            .await;
            let _ = gateway.io.read_u8().await;
            waited
        })
        .await;
        assert!(waited >= stage * 60, "{waited:?}");
        let failure = opened.unwrap_err();
        assert_eq!(failure.stage, STAGE_WEBSOCKET_UPGRADE);
        assert!(
            matches!(failure.kind, GatewayFailureKind::Timeout),
            "{failure}"
        );
    }
}
