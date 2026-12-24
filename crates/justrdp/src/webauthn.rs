//! The WebAuthn channel (MS-RDPEWA) as a sans-IO helper the host drives over the dynamic channel
//! `WebAuthN_Channel` (ADR-0018). Through it an application in the session registers and signs in
//! with a security key or a platform authenticator of the client.
//!
//! **Nothing is sent unless the host opts in**, by registering
//! [`CHANNEL_NAME`](justrdp_pdu::webauthn::CHANNEL_NAME) in
//! [`SessionConfig::dynamic_channels`](crate::SessionConfig::dynamic_channels). Reaching an
//! authenticator, asking the user, and ending a ceremony after
//! [`Request::timeout_ms`](justrdp_pdu::webauthn::Request::timeout_ms) are the host's.
//!
//! The server opens the channel anew for each call of the Windows WebAuthn API, so several can be
//! open at once and one helper serves them all. The host feeds each message to
//! [`WebAuthnRedirection::process`] with the channel it came on, sends every
//! [`WebAuthnEvent::Send`] back on the channel it names, and answers each
//! [`WebAuthnEvent::Request`] through [`WebAuthnRedirection::respond`] when it is ready, however
//! much later. It tells [`WebAuthnRedirection::closed`] of every channel that closes.
//!
//! The application waits until its request is answered, a cancelled one too, and Windows keeps no
//! timeout of its own. So the host answers every request, at the latest once its timeout has
//! passed, and one that cannot be read, or whose command is unknown, is answered here with an
//! error. So is one that would make the requests that wait, each as it came and decoded, take more
//! than 16 MiB together. No site, account, credential or answer is ever logged.

use justrdp_pdu::EncodeError;
use justrdp_pdu::webauthn::{
    Command, CredentialDescriptor, GetAssertion, Guid, HRESULT_INVALID_ARGUMENT,
    HRESULT_NOT_IMPLEMENTED, MakeCredential, Outcome, Parameters, RelyingParty, Request, Response,
    User,
};
use zeroize::Zeroizing;

use crate::DynamicChannelHandle;

const MAX_WAITING_BYTES: usize = 16 << 20;
const BLOCK_OVERHEAD: usize = 16;
const HRESULT_NO_SYSTEM_RESOURCES: u32 = 0x8007_05AA;

/// What processing one WebAuthn message produced. `C` names a channel, as in
/// [`WebAuthnRedirection`].
#[derive(Clone, PartialEq, Eq)]
pub enum WebAuthnEvent<C = DynamicChannelHandle> {
    /// A message to send.
    Send {
        /// The channel to send it on.
        channel: C,
        /// The message.
        data: Vec<u8>,
    },
    /// An application asks for something, and waits until [`WebAuthnRedirection::respond`] is
    /// called for this channel.
    Request {
        /// The channel it came on.
        channel: C,
        /// What it asks for.
        request: Box<Request>,
        /// The message as it came.
        message: Zeroizing<Vec<u8>>,
    },
    /// The application gave up the ceremony that came on this channel. The host ends it and still
    /// answers it, with
    /// [`HRESULT_CANCELLED`](justrdp_pdu::webauthn::HRESULT_CANCELLED) where it has nothing
    /// else: Windows returns to the application only then.
    Cancelled {
        /// The channel the ceremony came on.
        channel: C,
    },
}

impl<C: core::fmt::Debug> core::fmt::Debug for WebAuthnEvent<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WebAuthnEvent::Send { channel, data } => f
                .debug_struct("Send")
                .field("channel", channel)
                .field("bytes", &data.len())
                .finish(),
            WebAuthnEvent::Request {
                channel, request, ..
            } => f
                .debug_struct("Request")
                .field("channel", channel)
                .field("request", request)
                .finish_non_exhaustive(),
            WebAuthnEvent::Cancelled { channel } => f
                .debug_struct("Cancelled")
                .field("channel", channel)
                .finish(),
        }
    }
}

/// Why [`WebAuthnRedirection::respond`] returned no message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebAuthnError {
    /// No request waits on this channel: none came, it was answered, or the channel closed.
    NoRequest,
    /// The request that waits asks for something else than this answers. It still waits.
    OtherCommand,
    /// The answer holds something the channel cannot carry. The request still waits. The error
    /// names the field and not its value.
    Answer(EncodeError),
}

impl core::fmt::Display for WebAuthnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WebAuthnError::NoRequest => write!(f, "no WebAuthn request waits on this channel"),
            WebAuthnError::OtherCommand => {
                write!(
                    f,
                    "the answer is not one to the WebAuthn request that waits"
                )
            }
            WebAuthnError::Answer(error) => {
                write!(f, "the WebAuthn answer cannot be sent: {error}")
            }
        }
    }
}

impl core::error::Error for WebAuthnError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    Registration,
    SignIn,
    IsUvpaa,
    ApiVersion,
    Credentials,
    Authenticators,
}

#[derive(Clone)]
struct Waiting<C> {
    channel: C,
    asked: Asked,
    cancellation_id: Option<Guid>,
    bytes: usize,
}

/// The WebAuthn protocol state: the requests that wait for an answer. It belongs to one session: a
/// new session takes a new one.
///
/// `C` is how the host names a channel. A [`DynamicChannelHandle`] is never reused within a
/// session, so an answer to a channel that has closed is refused.
#[derive(Clone)]
pub struct WebAuthnRedirection<C = DynamicChannelHandle> {
    waiting: Vec<Waiting<C>>,
}

impl<C> Default for WebAuthnRedirection<C> {
    fn default() -> Self {
        Self {
            waiting: Vec::new(),
        }
    }
}

impl<C> core::fmt::Debug for WebAuthnRedirection<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WebAuthnRedirection")
            .field("waiting", &self.waiting.len())
            .finish()
    }
}

impl Asked {
    fn takes(self, response: &Response) -> bool {
        match response {
            Response::Failed(_) => true,
            Response::CancelTaken => false,
            Response::Ceremony(ceremony) => match ceremony.outcome {
                Outcome::Attestation(_) => self == Asked::Registration,
                Outcome::Assertion(_) => self == Asked::SignIn,
                Outcome::Ctap(_) => matches!(self, Asked::Registration | Asked::SignIn),
            },
            Response::IsUserVerifyingPlatformAuthenticatorAvailable(_) => self == Asked::IsUvpaa,
            Response::ApiVersion(_) => self == Asked::ApiVersion,
            Response::Credentials(_) => self == Asked::Credentials,
            Response::Authenticators(_) => self == Asked::Authenticators,
        }
    }
}

fn block(bytes: usize) -> usize {
    if bytes == 0 {
        0
    } else {
        bytes + BLOCK_OVERHEAD
    }
}

fn list_bytes<T>(list: &Vec<T>) -> usize {
    block(list.capacity() * size_of::<T>())
}

fn text_bytes(text: &String) -> usize {
    block(text.capacity())
}

fn credentials_bytes(credentials: &Vec<CredentialDescriptor>) -> usize {
    let ids = credentials
        .iter()
        .map(|CredentialDescriptor { id, transports: _ }| list_bytes(id));
    list_bytes(credentials) + ids.sum::<usize>()
}

fn request_bytes(request: &Request) -> usize {
    let Request {
        command,
        flags: _,
        timeout_ms: _,
        transaction_id: _,
        parameters,
        client_data_json,
        hmac_secret_salt_values,
        logo_type: _,
        third_party_payment: _,
        remote_web_authn: _,
        filter_hybrid_transport: _,
    } = request;
    block(size_of::<Request>())
        + command_bytes(command)
        + parameters.as_ref().map_or(0, parameters_bytes)
        + client_data_json.as_ref().map_or(0, list_bytes)
        + hmac_secret_salt_values
            .as_ref()
            .map_or(0, |salts| list_bytes(salts))
}

fn command_bytes(command: &Command) -> usize {
    match command {
        Command::MakeCredential(make) => {
            let MakeCredential {
                client_data_hash,
                relying_party: RelyingParty { id: site, name },
                user:
                    User {
                        id: handle,
                        name: account,
                        display_name,
                    },
                algorithms,
                exclude,
                extensions,
                options: _,
                ctap,
            } = &**make;
            block(size_of::<MakeCredential>())
                + list_bytes(client_data_hash)
                + text_bytes(site)
                + name.as_ref().map_or(0, text_bytes)
                + list_bytes(handle)
                + account.as_ref().map_or(0, text_bytes)
                + display_name.as_ref().map_or(0, text_bytes)
                + list_bytes(algorithms)
                + credentials_bytes(exclude)
                + extensions.as_ref().map_or(0, |item| list_bytes(item))
                + list_bytes(ctap)
        }
        Command::GetAssertion(get) => {
            let GetAssertion {
                relying_party_id,
                client_data_hash,
                allow,
                extensions,
                options: _,
                ctap,
            } = &**get;
            block(size_of::<GetAssertion>())
                + text_bytes(relying_party_id)
                + list_bytes(client_data_hash)
                + credentials_bytes(allow)
                + extensions.as_ref().map_or(0, |item| list_bytes(item))
                + list_bytes(ctap)
        }
        Command::GetCredentials(site) => site.as_ref().map_or(0, text_bytes),
        Command::IsUserVerifyingPlatformAuthenticatorAvailable
        | Command::Cancel(_)
        | Command::ApiVersion
        | Command::GetAuthenticatorList
        | Command::Other(_) => 0,
    }
}

fn parameters_bytes(parameters: &Parameters) -> usize {
    let Parameters {
        window: _,
        attachment: _,
        require_resident: _,
        prefer_resident: _,
        user_verification: _,
        attestation_preference: _,
        enterprise_attestation: _,
        cancellation_id: _,
        large_blob_operation: _,
        large_blob,
        large_blob_support: _,
        transport_hint,
    } = parameters;
    large_blob.as_ref().map_or(0, list_bytes) + transport_hint.as_ref().map_or(0, text_bytes)
}

impl<C: Copy + PartialEq> WebAuthnRedirection<C> {
    /// A helper with no request waiting.
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume one whole message from `channel`.
    ///
    /// An answer names no request, so a message on a channel whose request still waits is
    /// ignored. A request that would make what waits take more than 16 MiB is answered here with an
    /// error; a cancel is always taken.
    pub fn process(&mut self, channel: C, message: Vec<u8>) -> Vec<WebAuthnEvent<C>> {
        let message = Zeroizing::new(message);
        if self.position(channel).is_some() {
            tracing::warn!(
                target: "rdp_webauthn",
                "WebAuthn message ignored: the channel's request still waits"
            );
            return Vec::new();
        }
        let answer = |response: Response| WebAuthnEvent::Send {
            channel,
            data: response.encode().expect("a bare HRESULT encodes").to_vec(),
        };
        let request = match Request::decode(&message) {
            Ok(request) => request,
            Err(error) => {
                tracing::warn!(target: "rdp_webauthn", %error, "malformed WebAuthn request refused");
                return vec![answer(Response::Failed(HRESULT_INVALID_ARGUMENT))];
            }
        };
        tracing::debug!(target: "rdp_webauthn", ?request, "WebAuthn request");
        let asked = match request.command {
            Command::MakeCredential(_) => Asked::Registration,
            Command::GetAssertion(_) => Asked::SignIn,
            Command::IsUserVerifyingPlatformAuthenticatorAvailable => Asked::IsUvpaa,
            Command::ApiVersion => Asked::ApiVersion,
            Command::GetCredentials(_) => Asked::Credentials,
            Command::GetAuthenticatorList => Asked::Authenticators,
            Command::Cancel(id) => {
                let cancelled = self
                    .waiting
                    .iter()
                    .filter(|waiting| waiting.cancellation_id == Some(id))
                    .map(|waiting| WebAuthnEvent::Cancelled {
                        channel: waiting.channel,
                    });
                return core::iter::once(answer(Response::CancelTaken))
                    .chain(cancelled)
                    .collect();
            }
            Command::Other(_) => {
                return vec![answer(Response::Failed(HRESULT_NOT_IMPLEMENTED))];
            }
        };
        let bytes = block(message.len()) + request_bytes(&request);
        let waiting: usize = self.waiting.iter().map(|waiting| waiting.bytes).sum();
        if waiting + bytes > MAX_WAITING_BYTES {
            tracing::warn!(target: "rdp_webauthn", "WebAuthn request refused: too much waits");
            return vec![answer(Response::Failed(HRESULT_NO_SYSTEM_RESOURCES))];
        }
        self.waiting.push(Waiting {
            channel,
            asked,
            cancellation_id: request
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.cancellation_id),
            bytes,
        });
        vec![WebAuthnEvent::Request {
            channel,
            request: Box::new(request),
            message: Zeroizing::new(message.to_vec()),
        }]
    }

    /// The message that answers the request waiting on `channel`, to be sent there. The request
    /// no longer waits once this returns it.
    ///
    /// The returned bytes can hold a credential: a host that logs them logs it.
    pub fn respond(
        &mut self,
        channel: C,
        response: &Response,
    ) -> Result<Zeroizing<Vec<u8>>, WebAuthnError> {
        let at = self.position(channel).ok_or(WebAuthnError::NoRequest)?;
        if !self.waiting[at].asked.takes(response) {
            return Err(WebAuthnError::OtherCommand);
        }
        let message = response.encode().map_err(WebAuthnError::Answer)?;
        self.waiting.swap_remove(at);
        tracing::debug!(target: "rdp_webauthn", ?response, "WebAuthn request answered");
        Ok(message)
    }

    /// Forget `channel`, which closed. Returns whether a request still waited there: nobody
    /// waits for its answer any more, and the host ends what it was doing for it.
    pub fn closed(&mut self, channel: C) -> bool {
        let at = self.position(channel);
        if let Some(at) = at {
            self.waiting.swap_remove(at);
        }
        at.is_some()
    }

    fn position(&self, channel: C) -> Option<usize> {
        self.waiting
            .iter()
            .position(|waiting| waiting.channel == channel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;
    use justrdp_pdu::webauthn::{Assertion, Attestation, Ceremony, DeviceInfo, HRESULT_CANCELLED};

    macro_rules! win11 {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../justrdp-pdu/tests/fixtures/webauthn/win11-",
                $name,
                "-request.bin"
            ))
            .to_vec()
        };
    }

    const NOT_IMPLEMENTED: [u8; 4] = [0x01, 0x40, 0x00, 0x80];
    const INVALID_ARGUMENT: [u8; 4] = [0x57, 0x00, 0x07, 0x80];

    fn ceremony(outcome: Outcome) -> Response {
        Response::Ceremony(Box::new(Ceremony {
            device: DeviceInfo::default(),
            outcome,
        }))
    }

    fn attestation() -> Response {
        ceremony(Outcome::Attestation(Attestation {
            format: "none".into(),
            authenticator_data: Zeroizing::new(vec![0; 37]),
            statement: vec![0xA0],
            large_blob_key: None,
        }))
    }

    fn assertion() -> Response {
        ceremony(Outcome::Assertion(Assertion {
            credential_id: vec![1; 16],
            authenticator_data: Zeroizing::new(vec![0; 37]),
            signature: vec![2; 70],
            user: None,
        }))
    }

    fn sent(channel: u32, data: &[u8]) -> WebAuthnEvent<u32> {
        WebAuthnEvent::Send {
            channel,
            data: data.to_vec(),
        }
    }

    #[test]
    fn every_request_reaches_the_host_decoded_and_as_it_came() {
        let mut webauthn = WebAuthnRedirection::new();
        for (channel, message) in [
            win11!("api-version"),
            win11!("is-uvpaa"),
            win11!("get-credentials"),
            win11!("get-authenticator-list"),
            win11!("make-credential"),
            win11!("get-assertion"),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                webauthn.process(channel, message.clone()),
                [WebAuthnEvent::Request {
                    channel,
                    request: Box::new(Request::decode(&message).unwrap()),
                    message: Zeroizing::new(message),
                }]
            );
        }
    }

    #[test]
    fn an_answer_goes_to_a_request_of_its_kind_once_and_in_any_order() {
        let answers = [
            (win11!("make-credential"), attestation()),
            (win11!("get-assertion"), assertion()),
            (win11!("api-version"), Response::ApiVersion(9)),
            (
                win11!("is-uvpaa"),
                Response::IsUserVerifyingPlatformAuthenticatorAvailable(true),
            ),
            (win11!("get-credentials"), Response::Credentials(Vec::new())),
            (
                win11!("get-authenticator-list"),
                Response::Authenticators(Vec::new()),
            ),
        ];
        let mut webauthn = WebAuthnRedirection::new();
        for (channel, (message, _)) in answers.iter().enumerate() {
            assert_eq!(
                webauthn.respond(channel, &Response::Failed(HRESULT_CANCELLED)),
                Err(WebAuthnError::NoRequest)
            );
            webauthn.process(channel, message.clone());
        }
        for (channel, (_, right)) in answers.iter().enumerate().rev() {
            for (other, (_, wrong)) in answers.iter().enumerate() {
                if other != channel {
                    assert_eq!(
                        webauthn.respond(channel, wrong),
                        Err(WebAuthnError::OtherCommand),
                        "{wrong:?}"
                    );
                }
            }
            assert_eq!(
                webauthn.respond(channel, &Response::CancelTaken),
                Err(WebAuthnError::OtherCommand)
            );
            if channel >= 2 {
                assert_eq!(
                    webauthn.respond(
                        channel,
                        &ceremony(Outcome::Ctap(Zeroizing::new(vec![0, 0xA0])))
                    ),
                    Err(WebAuthnError::OtherCommand)
                );
            }
            assert_eq!(
                webauthn.respond(channel, right),
                Ok(right.encode().unwrap()),
                "{right:?}"
            );
            assert_eq!(
                webauthn.respond(channel, right),
                Err(WebAuthnError::NoRequest),
                "{right:?}"
            );
        }
    }

    #[test]
    fn a_failure_answers_any_request_and_an_authenticators_answer_either_ceremony() {
        for message in [
            win11!("api-version"),
            win11!("is-uvpaa"),
            win11!("get-credentials"),
            win11!("get-authenticator-list"),
            win11!("make-credential"),
            win11!("get-assertion"),
        ] {
            let mut webauthn = WebAuthnRedirection::new();
            webauthn.process(1, message);
            assert_eq!(
                webauthn
                    .respond(1, &Response::Failed(HRESULT_CANCELLED))
                    .map(|data| data.to_vec()),
                Ok(vec![0xC7, 0x04, 0x07, 0x80])
            );
        }
        for message in [win11!("make-credential"), win11!("get-assertion")] {
            for outcome in [
                Outcome::Ctap(Zeroizing::new(vec![0x27])),
                Outcome::Ctap(Zeroizing::new(vec![0, 0xA0])),
            ] {
                let mut webauthn = WebAuthnRedirection::new();
                webauthn.process(1, message.clone());
                assert!(webauthn.respond(1, &ceremony(outcome)).is_ok());
            }
        }
    }

    #[test]
    fn a_request_still_waits_after_an_answer_that_cannot_be_sent() {
        let mut webauthn = WebAuthnRedirection::new();
        webauthn.process(1, win11!("make-credential"));
        assert!(matches!(
            webauthn.respond(1, &ceremony(Outcome::Ctap(Zeroizing::default()))),
            Err(WebAuthnError::Answer(_))
        ));
        assert!(webauthn.respond(1, &attestation()).is_ok());
    }

    #[test]
    fn a_cancel_on_another_channel_names_the_ceremony_that_still_waits() {
        let mut webauthn = WebAuthnRedirection::new();
        webauthn.process(1, win11!("get-assertion"));
        webauthn.process(2, win11!("make-credential"));
        assert_eq!(
            webauthn.process(3, win11!("cancel")),
            [sent(3, &[0; 4]), WebAuthnEvent::Cancelled { channel: 2 },]
        );
        assert!(webauthn.respond(2, &attestation()).is_ok());
        assert_eq!(
            webauthn.process(4, win11!("cancel")),
            [sent(4, &[0; 4])],
            "the ceremony is over"
        );
        assert!(webauthn.respond(1, &assertion()).is_ok());
    }

    #[test]
    fn what_cannot_be_asked_of_the_host_is_answered_here() {
        let mut webauthn = WebAuthnRedirection::new();
        assert_eq!(
            webauthn.process(1, b"\xA1\x67command\x0A".to_vec()),
            [sent(1, &NOT_IMPLEMENTED)]
        );
        for malformed in [&b""[..], b"\xA0", b"\xA1\x67command\x05"] {
            assert_eq!(
                webauthn.process(1, malformed.to_vec()),
                [sent(1, &INVALID_ARGUMENT)]
            );
        }
        assert_eq!(
            webauthn.respond(1, &Response::ApiVersion(9)),
            Err(WebAuthnError::NoRequest)
        );
    }

    #[test]
    fn a_second_request_on_a_waiting_channel_is_ignored() {
        let mut webauthn = WebAuthnRedirection::new();
        webauthn.process(1, win11!("make-credential"));
        for second in [
            win11!("api-version"),
            win11!("cancel"),
            b"\xA0".to_vec(),
            b"\xA1\x67command\x0A".to_vec(),
        ] {
            assert_eq!(webauthn.process(1, second), []);
        }
        assert!(webauthn.respond(1, &attestation()).is_ok());
        assert_eq!(webauthn.process(1, win11!("api-version")).len(), 1);
    }

    #[test]
    fn a_channel_that_closes_takes_its_request_with_it() {
        let mut webauthn = WebAuthnRedirection::new();
        webauthn.process(1, win11!("make-credential"));
        webauthn.process(2, win11!("get-assertion"));
        assert!(webauthn.closed(1));
        assert!(!webauthn.closed(1));
        assert_eq!(
            webauthn.respond(1, &attestation()),
            Err(WebAuthnError::NoRequest)
        );
        assert_eq!(webauthn.process(3, win11!("cancel")), [sent(3, &[0; 4])]);
        assert!(webauthn.respond(2, &assertion()).is_ok());
        assert!(!webauthn.closed(2));
    }

    const NO_SYSTEM_RESOURCES: [u8; 4] = [0xAA, 0x05, 0x07, 0x80];
    const MIB: usize = 1 << 20;

    fn cbor(major: u8, argument: usize, body: &[u8]) -> Vec<u8> {
        let argument = u32::try_from(argument).unwrap().to_be_bytes();
        [&[major << 5 | 26], &argument[..], body].concat()
    }

    fn number(value: u8) -> Vec<u8> {
        cbor(0, value.into(), &[])
    }

    fn bytes(value: &[u8]) -> Vec<u8> {
        cbor(2, value.len(), value)
    }

    fn text(value: &str) -> Vec<u8> {
        cbor(3, value.len(), value.as_bytes())
    }

    fn list(item: &[u8], count: usize) -> Vec<u8> {
        cbor(4, count, &item.repeat(count))
    }

    fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let body: Vec<u8> = entries
            .iter()
            .flat_map(|(key, value)| [key.as_slice(), value].concat())
            .collect();
        cbor(5, entries.len(), &body)
    }

    fn request(command: u8, key: &str, value: Vec<u8>) -> Vec<u8> {
        map(&[(text("command"), number(command)), (text(key), value)])
    }

    fn ceremony_request(kind: u8, required: &[(u8, Vec<u8>)], field: (u8, Vec<u8>)) -> Vec<u8> {
        let entries: Vec<_> = required
            .iter()
            .filter(|(key, _)| *key != field.0)
            .chain([&field])
            .map(|(key, value)| (number(*key), value.clone()))
            .collect();
        request(5, "request", bytes(&[&[kind], &map(&entries)[..]].concat()))
    }

    fn sign_in(field: (u8, Vec<u8>)) -> Vec<u8> {
        ceremony_request(2, &[(1, text("a")), (2, bytes(b"a"))], field)
    }

    fn registration(field: (u8, Vec<u8>)) -> Vec<u8> {
        let required = [
            (1, bytes(b"a")),
            (2, map(&[(text("id"), text("a"))])),
            (3, map(&[(text("id"), bytes(b"a"))])),
            (4, list(b"", 0)),
        ];
        ceremony_request(1, &required, field)
    }

    fn reached_the_host(events: &[WebAuthnEvent<u32>]) -> bool {
        match events {
            [WebAuthnEvent::Request { .. }] => true,
            [WebAuthnEvent::Send { data, .. }] if *data == NO_SYSTEM_RESOURCES => false,
            other => panic!("{other:?}"),
        }
    }

    fn with_room(room: usize) -> WebAuthnRedirection<u32> {
        let mut webauthn = WebAuthnRedirection::new();
        let three_copies = sign_in((4, bytes(&vec![0; (16 * MIB - room) / 3])));
        assert!(reached_the_host(&webauthn.process(u32::MAX, three_copies)));
        webauthn
    }

    fn fill(webauthn: &mut WebAuthnRedirection<u32>, message: &[u8]) -> usize {
        (1000..5000)
            .take_while(|&channel| reached_the_host(&webauthn.process(channel, message.to_vec())))
            .count()
    }

    #[test]
    fn a_request_past_what_may_wait_is_answered_with_an_error() {
        let six_mib = || sign_in((4, bytes(&vec![0; 2 * MIB])));
        let mut webauthn = WebAuthnRedirection::new();
        assert!(reached_the_host(&webauthn.process(1, six_mib())));
        assert!(reached_the_host(&webauthn.process(2, six_mib())));
        assert_eq!(
            webauthn.process(3, six_mib()),
            [sent(3, &NO_SYSTEM_RESOURCES)]
        );
        assert_eq!(
            webauthn.respond(3, &assertion()),
            Err(WebAuthnError::NoRequest)
        );
        assert!(reached_the_host(
            &webauthn.process(3, win11!("get-assertion"))
        ));
    }

    #[test]
    fn an_answer_or_a_close_makes_room_and_a_refused_answer_does_not() {
        let twelve_mib = || sign_in((4, bytes(&vec![0; 4 * MIB])));
        let mut webauthn = WebAuthnRedirection::new();
        assert!(reached_the_host(&webauthn.process(1, twelve_mib())));
        assert!(webauthn.respond(1, &attestation()).is_err());
        assert!(!reached_the_host(&webauthn.process(2, twelve_mib())));
        assert!(webauthn.respond(1, &assertion()).is_ok());
        assert!(reached_the_host(&webauthn.process(2, twelve_mib())));
        assert!(!reached_the_host(&webauthn.process(3, twelve_mib())));
        assert!(webauthn.closed(2));
        assert!(reached_the_host(&webauthn.process(3, twelve_mib())));
    }

    #[test]
    fn a_cancel_is_taken_at_the_bound() {
        let mut webauthn = with_room(20_000);
        assert!(reached_the_host(
            &webauthn.process(1, win11!("make-credential"))
        ));
        fill(&mut webauthn, &win11!("api-version"));
        assert_eq!(
            webauthn.process(2, win11!("cancel")),
            [sent(2, &[0; 4]), WebAuthnEvent::Cancelled { channel: 1 }]
        );
        assert!(
            !reached_the_host(&webauthn.process(3, win11!("api-version"))),
            "a cancelled request waits until it is answered"
        );
    }

    #[test]
    fn every_copy_the_host_gets_counts() {
        type Build = fn(Vec<u8>) -> Vec<u8>;
        let fields: [(&str, usize, Build); 18] = [
            ("client data", 2, |v| {
                request(8, "clientDataJSON", bytes(&v))
            }),
            ("salts", 2, |v| {
                request(8, "hmacSecretSaltValues", bytes(&v))
            }),
            ("listed site", 2, |v| {
                request(9, "rpId", cbor(3, v.len(), &v))
            }),
            ("large blob", 2, |v| {
                request(
                    8,
                    "webAuthNPara",
                    map(&[(text("credLargeBlob"), bytes(&v))]),
                )
            }),
            ("transport hint", 2, |v| {
                let hint = (text("transportHint"), cbor(3, v.len(), &v));
                request(8, "webAuthNPara", map(&[hint]))
            }),
            ("sign-in site", 3, |v| sign_in((1, cbor(3, v.len(), &v)))),
            ("sign-in hash", 3, |v| sign_in((2, bytes(&v)))),
            ("sign-in credential", 3, |v| {
                sign_in((3, list(&map(&[(text("id"), bytes(&v))]), 1)))
            }),
            ("sign-in extensions", 3, |v| sign_in((4, bytes(&v)))),
            ("sign-in unknown key", 2, |v| sign_in((9, bytes(&v)))),
            ("registration hash", 3, |v| registration((1, bytes(&v)))),
            ("site", 3, |v| {
                registration((2, map(&[(text("id"), cbor(3, v.len(), &v))])))
            }),
            ("site name", 3, |v| {
                let name = (text("name"), cbor(3, v.len(), &v));
                registration((2, map(&[(text("id"), text("a")), name])))
            }),
            ("user handle", 3, |v| {
                registration((3, map(&[(text("id"), bytes(&v))])))
            }),
            ("account", 3, |v| {
                let name = (text("name"), cbor(3, v.len(), &v));
                registration((3, map(&[(text("id"), bytes(b"a")), name])))
            }),
            ("person", 3, |v| {
                let name = (text("displayName"), cbor(3, v.len(), &v));
                registration((3, map(&[(text("id"), bytes(b"a")), name])))
            }),
            ("excluded credential", 3, |v| {
                registration((5, list(&map(&[(text("id"), bytes(&v))]), 1)))
            }),
            ("registration extensions", 3, |v| {
                registration((6, bytes(&v)))
            }),
        ];
        let almost_full = with_room(1_000_000);
        for (field, copies, build) in fields {
            for (len, fits) in [(980_000 / copies, true), (1_020_000 / copies, false)] {
                assert_eq!(
                    reached_the_host(&almost_full.clone().process(1, build(vec![b'a'; len]))),
                    fits,
                    "{field}, {len}"
                );
            }
        }
    }

    #[test]
    fn a_list_counts_with_its_spare_room_and_its_blocks() {
        let empty_ids = |count| sign_in((3, list(b"\xA1\x62id\x40", count)));
        let one_byte_ids = |count| sign_in((3, list(b"\xA1\x62id\x41\x00", count)));
        let algorithms = |count| registration((4, list(b"\xA1\x63alg\x00", count)));
        let extensions = |len| sign_in((4, bytes(&vec![0; len])));
        let alone = |message| reached_the_host(&WebAuthnRedirection::new().process(1, message));

        let full = (8 * MIB / size_of::<CredentialDescriptor>()).next_power_of_two();
        assert!(alone(empty_ids(full)));
        assert!(!alone(empty_ids(full + 1)), "the list doubles");

        let mut webauthn = WebAuthnRedirection::new();
        assert!(reached_the_host(
            &webauthn.process(1, one_byte_ids(1 << 18))
        ));
        assert!(
            !reached_the_host(&webauthn.process(2, extensions(3 * MIB / 2))),
            "262144 blocks of one byte"
        );

        let mut webauthn = WebAuthnRedirection::new();
        assert!(reached_the_host(
            &webauthn.process(1, algorithms((1 << 19) + 1))
        ));
        assert!(
            !reached_the_host(&webauthn.process(2, extensions(MIB))),
            "the list doubles"
        );
    }

    #[test]
    fn a_small_request_counts_with_its_structures() {
        let registration = registration((9, bytes(b"a")));
        let sign_in = sign_in((9, bytes(b"a")));
        const AROUND_CTAP: usize = 39;
        for (message, structures) in [
            (win11!("api-version"), size_of::<Request>()),
            (
                registration.clone(),
                size_of::<Request>() + size_of::<MakeCredential>() + registration.len()
                    - AROUND_CTAP,
            ),
            (
                sign_in.clone(),
                size_of::<Request>() + size_of::<GetAssertion>() + sign_in.len() - AROUND_CTAP,
            ),
        ] {
            let least = message.len() + structures;
            let fitted = fill(&mut with_room(100_000), &message);
            assert!(
                fitted > 50 && fitted <= 100_000 / least,
                "{fitted}, {least}"
            );
        }
    }

    #[test]
    fn the_largest_message_with_real_credentials_reaches_the_host() {
        let credential = [&b"\xA2\x62id\x50"[..], &[1; 16], b"\x64type\x6Apublic-key"].concat();
        let largest = 4 * MIB;
        for count in [(1 << 16) + 1, (largest - 200) / credential.len()] {
            let rest = largest - 200 - count * credential.len();
            let entries = [
                (number(1), text("a")),
                (number(2), bytes(&[0; 32])),
                (number(3), list(&credential, count)),
                (number(4), bytes(&vec![0; rest])),
            ];
            let ctap = [&[2], &map(&entries)[..]].concat();
            let mut message = request(5, "request", bytes(&ctap));
            assert!((largest - 200..=largest).contains(&message.len()));
            message.reserve_exact(3 * MIB);
            let events = WebAuthnRedirection::new().process(1, message);
            assert!(reached_the_host(&events), "{count}");
            let [WebAuthnEvent::Request { message, .. }] = events.as_slice() else {
                unreachable!()
            };
            assert_eq!(message.capacity(), message.len());
        }
    }

    #[tracing_test::traced_test]
    #[test]
    fn debug_output_and_the_log_name_no_site_account_or_credential() {
        let mut webauthn = WebAuthnRedirection::new();
        let mut events = webauthn.process(1, win11!("make-credential"));
        events.extend(webauthn.process(2, win11!("get-credentials")));
        events.extend(webauthn.process(3, b"\xA1\x67command\x67private".to_vec()));
        events.extend(webauthn.process(4, win11!("cancel")));
        webauthn.respond(1, &attestation()).unwrap();
        let printed = format!("{events:?} {webauthn:?}");
        assert!(printed.contains("MakeCredential"));
        assert!(logs_contain("MakeCredential") && logs_contain("malformed"));
        for private in ["justrdp.example", "someone", "Some One", "private", "[1"] {
            assert!(!printed.contains(private), "{private}: {printed}");
            assert!(!logs_contain(private), "{private}");
        }
    }

    #[test]
    fn a_message_with_a_salt_is_cleared_when_it_is_freed() {
        let salt = *b"a salt a site gave its PRF input";
        let mut message = include_bytes!(
            "../../justrdp-pdu/tests/fixtures/webauthn/spec-get-assertion-request.bin"
        )
        .to_vec();
        let first = b"\x65first\x58\x20";
        let at = message
            .windows(first.len())
            .position(|window| window == first)
            .unwrap()
            + first.len();
        message[at..at + salt.len()].copy_from_slice(&salt);
        let mut malformed = message.clone();
        malformed.pop();
        assert_eq!(
            freed_holding(&[&salt], || {
                let mut webauthn = WebAuthnRedirection::new();
                assert_eq!(webauthn.process(1, message).len(), 1);
                webauthn.process(1, malformed);
            }),
            0
        );
    }
}
