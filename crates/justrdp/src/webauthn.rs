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
//! The session keeps at most four openings of one channel name at a time, and refuses the next:
//! while four requests wait, neither another request nor a cancel arrives. So the host answers
//! every request, at the latest once its timeout has passed.
//!
//! The application waits until its request is answered, a cancelled one too. So a request that
//! cannot be read, or whose command is unknown, is answered here with an error. No site, account,
//! credential or answer is ever logged.

use justrdp_pdu::EncodeError;
use justrdp_pdu::webauthn::{
    Command, Guid, HRESULT_INVALID_ARGUMENT, HRESULT_NOT_IMPLEMENTED, Outcome, Request, Response,
};
use zeroize::Zeroizing;

use crate::DynamicChannelHandle;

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

impl<C: Copy + PartialEq> WebAuthnRedirection<C> {
    /// A helper with no request waiting.
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume one whole message from `channel`.
    ///
    /// An answer names no request, so a message on a channel whose request still waits is
    /// ignored.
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
        self.waiting.push(Waiting {
            channel,
            asked,
            cancellation_id: request
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.cancellation_id),
        });
        vec![WebAuthnEvent::Request {
            channel,
            request: Box::new(request),
            message,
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
