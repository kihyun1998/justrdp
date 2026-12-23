//! The WebAuthn channel (`[MS-RDPEWA]`): the requests a server passes on for an application in its
//! session that calls the Windows WebAuthn API, and the answers to them.
//!
//! A request is one CBOR map and an answer an `HRESULT` followed by what the command asks for.
//! They name sites and accounts and hold credentials: no `Debug` output here prints them, and
//! what can hold a PRF salt or its output is cleared when it is dropped.

use crate::cbor::{Reader, Writer, is_one_map};
use crate::error::{DecodeError, EncodeError};
use std::borrow::Cow;
use zeroize::Zeroizing;

/// The dynamic channel's name (`[MS-RDPEWA]` 2.1).
pub const CHANNEL_NAME: &str = "WebAuthN_Channel";

/// The `HRESULT` for a command that is not implemented (`E_NOTIMPL`).
pub const HRESULT_NOT_IMPLEMENTED: u32 = 0x8000_4001;
/// The `HRESULT` for a request that cannot be read (`E_INVALIDARG`).
pub const HRESULT_INVALID_ARGUMENT: u32 = 0x8007_0057;
/// The `HRESULT` for a ceremony that was cancelled (`ERROR_CANCELLED`).
pub const HRESULT_CANCELLED: u32 = 0x8007_04C7;

const HRESULT_OK: u32 = 0;
const HRESULT_SEVERITY_ERROR: u32 = 0x8000_0000;

const COMMAND_WEB_AUTHN: u64 = 5;
const COMMAND_IS_UVPAA: u64 = 6;
const COMMAND_CANCEL: u64 = 7;
const COMMAND_API_VERSION: u64 = 8;
const COMMAND_GET_CREDENTIALS: u64 = 9;
const COMMAND_GET_AUTHENTICATOR_LIST: u64 = 12;

const CTAP_MAKE_CREDENTIAL: u8 = 1;
const CTAP_GET_ASSERTION: u8 = 2;
const CTAP_OK: u8 = 0;

const CREDENTIAL_DETAILS_VERSION: u8 = 4;
const AUTHENTICATOR_DETAILS_VERSION: u8 = 1;

const PUBLIC_KEY: &str = "public-key";

/// A GUID as the bytes that came.
pub type Guid = [u8; 16];

/// A request (2.2.1).
///
/// A field the server left out is `None`, zero or `false`. Keys this module does not know are
/// skipped.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    /// What is asked for.
    pub command: Command,
    /// The `CTAPCLT_*` bits.
    pub flags: u32,
    /// How long the application gives the operation, in milliseconds; zero where it says nothing.
    /// Windows 11 does not end a request itself when this has passed.
    pub timeout_ms: u32,
    /// The transaction's identifier.
    pub transaction_id: Option<Guid>,
    /// The parameters of a ceremony (2.2.1.1).
    pub parameters: Option<Parameters>,
    /// The client data the user agent made, whose hash a ceremony's request holds.
    pub client_data_json: Option<Vec<u8>>,
    /// The salts for the hmac-secret (PRF) extension, a CBOR map as it came.
    pub hmac_secret_salt_values: Option<Zeroizing<Vec<u8>>>,
    /// Which logo is asked for: 0 none, 1 light, 2 dark, 3 all.
    pub logo_type: u32,
    /// Whether the credential is for a third party's payment.
    pub third_party_payment: bool,
    /// Whether the request came to the server from a remote session of its own.
    pub remote_web_authn: bool,
    /// Whether the hybrid transport (a phone) is to be left out.
    pub filter_hybrid_transport: bool,
}

/// What a [`Request`] asks for. Its `Debug` output is the command's name.
#[derive(Clone, PartialEq, Eq)]
pub enum Command {
    /// Register a new credential (command 5, `CTAPCBOR_CMD_MAKE_CREDENTIAL`).
    MakeCredential(Box<MakeCredential>),
    /// Sign in with a credential (command 5, `CTAPCBOR_CMD_GET_ASSERTION`).
    GetAssertion(Box<GetAssertion>),
    /// Whether the client has a platform authenticator that verifies its user (command 6).
    IsUserVerifyingPlatformAuthenticatorAvailable,
    /// End the ceremony whose [`Parameters::cancellation_id`] this is (command 7).
    Cancel(Guid),
    /// The version of the client's WebAuthn API (command 8).
    ApiVersion,
    /// The credentials the client's platform authenticator holds (command 9), for this relying
    /// party where one is named.
    GetCredentials(Option<String>),
    /// The authenticators the client knows (command 12).
    GetAuthenticatorList,
    /// A command this module does not know.
    Other(u64),
}

/// A registration (2.2.1.2).
#[derive(Clone, PartialEq, Eq)]
pub struct MakeCredential {
    /// The hash of the client data.
    pub client_data_hash: Vec<u8>,
    /// The site.
    pub relying_party: RelyingParty,
    /// The account.
    pub user: User,
    /// The COSE algorithms the site takes, most preferred first.
    pub algorithms: Vec<i64>,
    /// Credentials whose authenticator must not make another.
    pub exclude: Vec<CredentialDescriptor>,
    /// The CTAP extensions, a CBOR item as it came.
    pub extensions: Option<Zeroizing<Vec<u8>>>,
    /// The CTAP options.
    pub options: Options,
    /// The CTAP request as it came: its command byte and its CBOR map.
    pub ctap: Zeroizing<Vec<u8>>,
}

/// A sign-in (2.2.1.3).
#[derive(Clone, PartialEq, Eq)]
pub struct GetAssertion {
    /// The site's relying party ID.
    pub relying_party_id: String,
    /// The hash of the client data.
    pub client_data_hash: Vec<u8>,
    /// The credentials the site accepts; empty where any the authenticator holds for the site
    /// will do.
    pub allow: Vec<CredentialDescriptor>,
    /// The CTAP extensions, a CBOR item as it came.
    pub extensions: Option<Zeroizing<Vec<u8>>>,
    /// The CTAP options.
    pub options: Options,
    /// The CTAP request as it came: its command byte and its CBOR map.
    pub ctap: Zeroizing<Vec<u8>>,
}

/// A site.
#[derive(Clone, PartialEq, Eq)]
pub struct RelyingParty {
    /// Its relying party ID, a domain.
    pub id: String,
    /// Its name.
    pub name: Option<String>,
}

/// An account at a site.
#[derive(Clone, PartialEq, Eq)]
pub struct User {
    /// The user handle.
    pub id: Vec<u8>,
    /// The account's name.
    pub name: Option<String>,
    /// The person's name.
    pub display_name: Option<String>,
}

/// A credential a request names.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialDescriptor {
    /// The credential ID.
    pub id: Vec<u8>,
    /// The `WEBAUTHN_CTAP_TRANSPORT_*` bits it is reached by.
    pub transports: Option<u32>,
}

/// The CTAP options of a ceremony; `None` is an option that was not given.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// `rk`: make a resident (discoverable) credential.
    pub resident_key: Option<bool>,
    /// `up`: ask for the user's presence.
    pub user_presence: Option<bool>,
    /// `uv`: verify the user.
    pub user_verification: Option<bool>,
}

/// The parameters of a ceremony (2.2.1.1), the numbers as they came.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Parameters {
    /// The caller's window on the server.
    pub window: u64,
    /// Which authenticator: 0 any, 1 the platform's, 2 a roaming one.
    pub attachment: u32,
    /// Whether the credential must be resident.
    pub require_resident: bool,
    /// Whether a resident credential is preferred.
    pub prefer_resident: bool,
    /// User verification: 0 any, 1 required, 2 preferred, 3 discouraged.
    pub user_verification: u32,
    /// Attestation: 0 any, 1 none, 2 indirect, 3 direct.
    pub attestation_preference: u32,
    /// Enterprise attestation: 0 none, 1 facilitated by the vendor, 2 managed by the platform.
    pub enterprise_attestation: u32,
    /// What a [`Command::Cancel`] names this ceremony by.
    pub cancellation_id: Option<Guid>,
    /// What to do with the credential's large blob: 0 nothing, 1 read, 2 write, 3 delete.
    pub large_blob_operation: u32,
    /// The large blob to write.
    pub large_blob: Option<Vec<u8>>,
    /// Large blob support: 0 none, 1 required, 2 preferred.
    pub large_blob_support: u32,
    /// The transport the site would have the client offer first.
    pub transport_hint: Option<String>,
}

/// An answer (2.2.2).
#[derive(Clone, PartialEq, Eq)]
pub enum Response {
    /// Any command failed with this `HRESULT`, which must be an error and is what the application
    /// gets.
    Failed(u32),
    /// A ceremony's authenticator answered.
    Ceremony(Box<Ceremony>),
    /// Whether the client has a platform authenticator that verifies its user.
    IsUserVerifyingPlatformAuthenticatorAvailable(bool),
    /// A cancel was taken.
    CancelTaken,
    /// The version of the client's WebAuthn API.
    ApiVersion(u32),
    /// The credentials the client's platform authenticator holds.
    Credentials(Vec<CredentialDetails>),
    /// The authenticators the client knows.
    Authenticators(Vec<AuthenticatorDetails>),
}

/// How a ceremony ended (2.2.2.1).
#[derive(Clone, PartialEq, Eq)]
pub struct Ceremony {
    /// The authenticator that answered.
    pub device: DeviceInfo,
    /// What it answered.
    pub outcome: Outcome,
}

/// What an authenticator answered.
#[derive(Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It made a credential.
    Attestation(Attestation),
    /// It signed.
    Assertion(Assertion),
    /// Its CTAP response as it came: the status byte, and after a zero one a CBOR map. For each
    /// error status measured, Windows 11 gives the application `ERROR_INVALID_DATA` and not the
    /// status, so a failure whose reason is to reach it goes in [`Response::Failed`].
    Ctap(Zeroizing<Vec<u8>>),
}

/// The authenticator that answered a ceremony. What is `None` is left out of the answer.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The largest message it processes.
    pub max_message_size: Option<u32>,
    /// The largest serialized large blob array it processes.
    pub max_serialized_large_blob_array: Option<u32>,
    /// How it is reached.
    pub provider_type: Option<ProviderType>,
    /// The provider's name. Windows 11 refuses an answer without one.
    pub provider_name: String,
    /// The device's path.
    pub device_path: Option<String>,
    /// Its manufacturer.
    pub manufacturer: Option<String>,
    /// Its product name.
    pub product: Option<String>,
    /// Its AAGUID.
    pub aaguid: Option<Guid>,
    /// Whether it made a resident credential.
    pub resident_key: Option<bool>,
    /// The place of the credential used in the request's list, counted from one.
    pub credential_list_index_plus_one: Option<i32>,
    /// The verification of the user: 0 any, 1 required, 2 preferred, 3 discouraged.
    pub user_verification_status: Option<u32>,
    /// The verification attempts left.
    pub user_verification_retries: Option<u32>,
    /// The hmac-secret (PRF) extension's output.
    pub hmac_secret: Option<Zeroizing<Vec<u8>>>,
    /// Whether the credential made is for a third party's payment.
    pub third_party_payment: Option<bool>,
    /// The `WEBAUTHN_CTAP_TRANSPORT_*` bits of the credential.
    pub transports: Option<u32>,
}

/// How an authenticator is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderType {
    /// USB HID.
    Hid,
    /// NFC.
    Nfc,
    /// Bluetooth Low Energy.
    Ble,
    /// It is part of the platform.
    Platform,
}

/// A credential an authenticator made (2.2.2.1.1).
#[derive(Clone, PartialEq, Eq)]
pub struct Attestation {
    /// The attestation statement's format.
    pub format: String,
    /// The authenticator data.
    pub authenticator_data: Zeroizing<Vec<u8>>,
    /// The attestation statement, one CBOR map; `a0` is the empty one of the format `none`.
    pub statement: Vec<u8>,
    /// The credential's large blob key.
    pub large_blob_key: Option<Zeroizing<Vec<u8>>>,
}

/// A signature an authenticator made (2.2.2.1.2).
#[derive(Clone, PartialEq, Eq)]
pub struct Assertion {
    /// The credential it used.
    pub credential_id: Vec<u8>,
    /// The authenticator data.
    pub authenticator_data: Zeroizing<Vec<u8>>,
    /// The signature over the authenticator data and the hash of the client data.
    pub signature: Vec<u8>,
    /// The account, which a resident credential names.
    pub user: Option<User>,
}

/// A credential a platform authenticator holds (2.2.2.2).
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialDetails {
    /// The credential ID.
    pub id: Vec<u8>,
    /// The site.
    pub relying_party: RelyingParty,
    /// The account.
    pub user: User,
    /// Whether it can be removed from the authenticator.
    pub removable: bool,
    /// Whether it is backed up.
    pub backed_up: bool,
    /// The authenticator's name.
    pub authenticator_name: Option<String>,
    /// The authenticator's logo.
    pub logo: Option<Vec<u8>>,
    /// Whether it is for a third party's payment.
    pub third_party_payment: bool,
    /// The `WEBAUTHN_CTAP_TRANSPORT_*` bits it is reached by.
    pub transports: u32,
}

/// An authenticator the client knows (2.2.2.3).
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatorDetails {
    /// Its ID.
    pub id: Vec<u8>,
    /// Its name.
    pub name: String,
    /// Its logo.
    pub logo: Option<Vec<u8>>,
    /// Whether it is locked.
    pub locked: bool,
}

impl core::fmt::Debug for Request {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Request")
            .field("command", &self.command)
            .field("flags", &self.flags)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for Command {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Command::MakeCredential(_) => "MakeCredential",
            Command::GetAssertion(_) => "GetAssertion",
            Command::IsUserVerifyingPlatformAuthenticatorAvailable => {
                "IsUserVerifyingPlatformAuthenticatorAvailable"
            }
            Command::Cancel(_) => "Cancel",
            Command::ApiVersion => "ApiVersion",
            Command::GetCredentials(_) => "GetCredentials",
            Command::GetAuthenticatorList => "GetAuthenticatorList",
            Command::Other(command) => return write!(f, "Other({command})"),
        })
    }
}

impl core::fmt::Debug for Response {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Response::Failed(hresult) => write!(f, "Failed({hresult:#010x})"),
            Response::Ceremony(ceremony) => ceremony.fmt(f),
            Response::IsUserVerifyingPlatformAuthenticatorAvailable(_) => {
                f.write_str("IsUserVerifyingPlatformAuthenticatorAvailable")
            }
            Response::CancelTaken => f.write_str("CancelTaken"),
            Response::ApiVersion(version) => write!(f, "ApiVersion({version})"),
            Response::Credentials(_) => f.write_str("Credentials"),
            Response::Authenticators(_) => f.write_str("Authenticators"),
        }
    }
}

impl core::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Outcome::Attestation(_) => f.write_str("Attestation"),
            Outcome::Assertion(_) => f.write_str("Assertion"),
            Outcome::Ctap(_) => f.write_str("Ctap"),
        }
    }
}

impl core::fmt::Debug for Ceremony {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Ceremony({:?})", self.outcome)
    }
}

macro_rules! debug_prints_no_value {
    ($($name:ident),+ $(,)?) => {$(
        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+};
}

debug_prints_no_value!(
    MakeCredential,
    GetAssertion,
    RelyingParty,
    User,
    CredentialDescriptor,
    Parameters,
    DeviceInfo,
    Attestation,
    Assertion,
    CredentialDetails,
    AuthenticatorDetails,
);

fn once<'a, T>(
    slot: &mut Option<T>,
    reader: &mut Reader<'a>,
    field: &'static str,
    read: impl FnOnce(&mut Reader<'a>, &'static str) -> Result<T, DecodeError>,
) -> Result<(), DecodeError> {
    match slot.replace(read(reader, field)?) {
        None => Ok(()),
        Some(_) => Err(DecodeError::InvalidField {
            field,
            reason: "given twice",
        }),
    }
}

fn required<T>(slot: Option<T>, field: &'static str) -> Result<T, DecodeError> {
    slot.ok_or(DecodeError::InvalidField {
        field,
        reason: "missing",
    })
}

fn guid_from(field: &'static str, bytes: &[u8]) -> Result<Guid, DecodeError> {
    bytes.try_into().map_err(|_| DecodeError::InvalidField {
        field,
        reason: "not the 16 bytes of a GUID",
    })
}

fn guid(reader: &mut Reader<'_>, field: &'static str) -> Result<Guid, DecodeError> {
    guid_from(field, reader.bytes(field)?)
}

fn text(reader: &mut Reader<'_>, field: &'static str) -> Result<String, DecodeError> {
    reader.text(field).map(str::to_owned)
}

fn bytes(reader: &mut Reader<'_>, field: &'static str) -> Result<Vec<u8>, DecodeError> {
    reader.bytes(field).map(<[u8]>::to_vec)
}

fn secret(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes.to_vec())
}

fn secret_bytes(
    reader: &mut Reader<'_>,
    field: &'static str,
) -> Result<Zeroizing<Vec<u8>>, DecodeError> {
    reader.bytes(field).map(secret)
}

fn secret_item(
    reader: &mut Reader<'_>,
    field: &'static str,
) -> Result<Zeroizing<Vec<u8>>, DecodeError> {
    reader.item(field).map(secret)
}

impl Request {
    /// Decode one request message.
    pub fn decode(message: &[u8]) -> Result<Self, DecodeError> {
        const MESSAGE: &str = "WebAuthn request";
        let mut reader = Reader::new(message);
        let mut command = None;
        let mut body = None;
        let mut flags = None;
        let mut timeout_ms = None;
        let mut transaction_id = None;
        let mut parameters = None;
        let mut rp_id = None;
        let mut client_data_json = None;
        let mut hmac_secret_salt_values = None;
        let mut logo_type = None;
        let mut third_party_payment = None;
        let mut remote_web_authn = None;
        let mut filter_hybrid_transport = None;
        for _ in 0..reader.map(MESSAGE)? {
            match reader.text_key(MESSAGE)? {
                Some("command") => once(&mut command, &mut reader, "command", Reader::unsigned)?,
                Some("request") => once(&mut body, &mut reader, "request", Reader::bytes)?,
                Some("flags") => once(&mut flags, &mut reader, "flags", Reader::unsigned32)?,
                Some("timeout") => {
                    once(&mut timeout_ms, &mut reader, "timeout", Reader::unsigned32)?
                }
                Some("transactionId") => {
                    once(&mut transaction_id, &mut reader, "transactionId", guid)?
                }
                Some("webAuthNPara") => {
                    once(&mut parameters, &mut reader, "webAuthNPara", |reader, _| {
                        Parameters::read(reader)
                    })?
                }
                Some("rpId") => once(&mut rp_id, &mut reader, "rpId", text)?,
                Some("clientDataJSON") => {
                    once(&mut client_data_json, &mut reader, "clientDataJSON", bytes)?
                }
                Some("hmacSecretSaltValues") => once(
                    &mut hmac_secret_salt_values,
                    &mut reader,
                    "hmacSecretSaltValues",
                    secret_bytes,
                )?,
                Some("authenticatorInfoLogoRequestType") => once(
                    &mut logo_type,
                    &mut reader,
                    "authenticatorInfoLogoRequestType",
                    Reader::unsigned32,
                )?,
                Some("thirdPartyPayment") => once(
                    &mut third_party_payment,
                    &mut reader,
                    "thirdPartyPayment",
                    Reader::bool,
                )?,
                Some("remoteWebAuthn") => once(
                    &mut remote_web_authn,
                    &mut reader,
                    "remoteWebAuthn",
                    Reader::bool,
                )?,
                Some("filterHybridTransport") => once(
                    &mut filter_hybrid_transport,
                    &mut reader,
                    "filterHybridTransport",
                    Reader::bool,
                )?,
                _ => reader.skip(MESSAGE)?,
            }
        }
        reader.end(MESSAGE)?;
        let command = match required(command, "command")? {
            COMMAND_WEB_AUTHN => Command::ceremony(required(body, "request")?)?,
            COMMAND_IS_UVPAA => Command::IsUserVerifyingPlatformAuthenticatorAvailable,
            COMMAND_CANCEL => {
                let named = match body {
                    Some(body) => Some(guid_from("request", body)?),
                    None => parameters
                        .as_ref()
                        .and_then(|parameters: &Parameters| parameters.cancellation_id),
                };
                Command::Cancel(required(named, "request")?)
            }
            COMMAND_API_VERSION => Command::ApiVersion,
            COMMAND_GET_CREDENTIALS => Command::GetCredentials(rp_id),
            COMMAND_GET_AUTHENTICATOR_LIST => Command::GetAuthenticatorList,
            other => Command::Other(other),
        };
        Ok(Self {
            command,
            flags: flags.unwrap_or_default(),
            timeout_ms: timeout_ms.unwrap_or_default(),
            transaction_id,
            parameters,
            client_data_json,
            hmac_secret_salt_values,
            logo_type: logo_type.unwrap_or_default(),
            third_party_payment: third_party_payment.unwrap_or_default(),
            remote_web_authn: remote_web_authn.unwrap_or_default(),
            filter_hybrid_transport: filter_hybrid_transport.unwrap_or_default(),
        })
    }
}

impl Command {
    fn ceremony(ctap: &[u8]) -> Result<Self, DecodeError> {
        match ctap {
            [CTAP_MAKE_CREDENTIAL, map @ ..] => MakeCredential::decode(ctap, map)
                .map(|make| Command::MakeCredential(Box::new(make))),
            [CTAP_GET_ASSERTION, map @ ..] => {
                GetAssertion::decode(ctap, map).map(|get| Command::GetAssertion(Box::new(get)))
            }
            _ => Err(DecodeError::InvalidField {
                field: "request",
                reason: "neither a registration nor a sign-in",
            }),
        }
    }
}

impl MakeCredential {
    fn decode(ctap: &[u8], map: &[u8]) -> Result<Self, DecodeError> {
        const MAP: &str = "make credential request";
        let mut reader = Reader::new(map);
        let mut client_data_hash = None;
        let mut relying_party = None;
        let mut user = None;
        let mut algorithms = None;
        let mut exclude = None;
        let mut extensions = None;
        let mut options = None;
        for _ in 0..reader.map(MAP)? {
            match reader.unsigned_key(MAP)? {
                Some(1) => once(
                    &mut client_data_hash,
                    &mut reader,
                    "client data hash",
                    bytes,
                )?,
                Some(2) => once(
                    &mut relying_party,
                    &mut reader,
                    "relying party",
                    |reader, _| RelyingParty::read(reader),
                )?,
                Some(3) => once(&mut user, &mut reader, "user", |reader, _| {
                    User::read(reader)
                })?,
                Some(4) => once(&mut algorithms, &mut reader, "algorithms", |reader, _| {
                    read_algorithms(reader)
                })?,
                Some(5) => once(
                    &mut exclude,
                    &mut reader,
                    "exclude list",
                    CredentialDescriptor::read_list,
                )?,
                Some(6) => once(&mut extensions, &mut reader, "extensions", secret_item)?,
                Some(7) => once(&mut options, &mut reader, "options", |reader, _| {
                    Options::read(reader)
                })?,
                _ => reader.skip(MAP)?,
            }
        }
        reader.end(MAP)?;
        Ok(Self {
            client_data_hash: required(client_data_hash, "client data hash")?,
            relying_party: required(relying_party, "relying party")?,
            user: required(user, "user")?,
            algorithms: required(algorithms, "algorithms")?,
            exclude: exclude.unwrap_or_default(),
            extensions,
            options: options.unwrap_or_default(),
            ctap: secret(ctap),
        })
    }
}

impl GetAssertion {
    fn decode(ctap: &[u8], map: &[u8]) -> Result<Self, DecodeError> {
        const MAP: &str = "get assertion request";
        let mut reader = Reader::new(map);
        let mut relying_party_id = None;
        let mut client_data_hash = None;
        let mut allow = None;
        let mut extensions = None;
        let mut options = None;
        for _ in 0..reader.map(MAP)? {
            match reader.unsigned_key(MAP)? {
                Some(1) => once(&mut relying_party_id, &mut reader, "relying party ID", text)?,
                Some(2) => once(
                    &mut client_data_hash,
                    &mut reader,
                    "client data hash",
                    bytes,
                )?,
                Some(3) => once(
                    &mut allow,
                    &mut reader,
                    "allow list",
                    CredentialDescriptor::read_list,
                )?,
                Some(4) => once(&mut extensions, &mut reader, "extensions", secret_item)?,
                Some(5) => once(&mut options, &mut reader, "options", |reader, _| {
                    Options::read(reader)
                })?,
                _ => reader.skip(MAP)?,
            }
        }
        reader.end(MAP)?;
        Ok(Self {
            relying_party_id: required(relying_party_id, "relying party ID")?,
            client_data_hash: required(client_data_hash, "client data hash")?,
            allow: allow.unwrap_or_default(),
            extensions,
            options: options.unwrap_or_default(),
            ctap: secret(ctap),
        })
    }
}

impl RelyingParty {
    fn read(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        const MAP: &str = "relying party";
        let mut id = None;
        let mut name = None;
        for _ in 0..reader.map(MAP)? {
            match reader.text_key(MAP)? {
                Some("id") => once(&mut id, reader, MAP, text)?,
                Some("name") => once(&mut name, reader, MAP, text)?,
                _ => reader.skip(MAP)?,
            }
        }
        Ok(Self {
            id: required(id, "relying party ID")?,
            name,
        })
    }

    fn write(&self, writer: &mut Writer) {
        writer.map(|map| {
            map.text("id").text(&self.id);
            if let Some(name) = &self.name {
                map.text("name").text(name);
            }
        });
    }
}

impl User {
    fn read(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        const MAP: &str = "user";
        let mut id = None;
        let mut name = None;
        let mut display_name = None;
        for _ in 0..reader.map(MAP)? {
            match reader.text_key(MAP)? {
                Some("id") => once(&mut id, reader, MAP, bytes)?,
                Some("name") => once(&mut name, reader, MAP, text)?,
                Some("displayName") => once(&mut display_name, reader, MAP, text)?,
                _ => reader.skip(MAP)?,
            }
        }
        Ok(Self {
            id: required(id, "user handle")?,
            name,
            display_name,
        })
    }

    fn write(&self, writer: &mut Writer) {
        writer.map(|map| {
            map.text("id").bytes(&self.id);
            if let Some(name) = &self.name {
                map.text("name").text(name);
            }
            if let Some(name) = &self.display_name {
                map.text("displayName").text(name);
            }
        });
    }
}

fn read_algorithms(reader: &mut Reader<'_>) -> Result<Vec<i64>, DecodeError> {
    const LIST: &str = "algorithms";
    let mut algorithms = Vec::new();
    for _ in 0..reader.array(LIST)? {
        let mut algorithm = None;
        for _ in 0..reader.map(LIST)? {
            match reader.text_key(LIST)? {
                Some("alg") => once(&mut algorithm, reader, LIST, Reader::integer)?,
                _ => reader.skip(LIST)?,
            }
        }
        algorithms.push(required(algorithm, LIST)?);
    }
    Ok(algorithms)
}

impl CredentialDescriptor {
    fn read_list(reader: &mut Reader<'_>, list: &'static str) -> Result<Vec<Self>, DecodeError> {
        let mut credentials = Vec::new();
        for _ in 0..reader.array(list)? {
            let mut id = None;
            let mut transports = None;
            for _ in 0..reader.map(list)? {
                match reader.text_key(list)? {
                    Some("id") => once(&mut id, reader, list, bytes)?,
                    Some("transports") if reader.at_unsigned() => {
                        once(&mut transports, reader, list, Reader::unsigned32)?
                    }
                    _ => reader.skip(list)?,
                }
            }
            credentials.push(Self {
                id: required(id, list)?,
                transports,
            });
        }
        Ok(credentials)
    }
}

impl Options {
    fn read(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        const MAP: &str = "options";
        let mut options = Self::default();
        for _ in 0..reader.map(MAP)? {
            match reader.text_key(MAP)? {
                Some("rk") => once(&mut options.resident_key, reader, MAP, Reader::bool)?,
                Some("up") => once(&mut options.user_presence, reader, MAP, Reader::bool)?,
                Some("uv") => once(&mut options.user_verification, reader, MAP, Reader::bool)?,
                _ => reader.skip(MAP)?,
            }
        }
        Ok(options)
    }
}

impl Parameters {
    fn read(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        const MAP: &str = "webAuthNPara";
        let mut window = None;
        let mut attachment = None;
        let mut require_resident = None;
        let mut prefer_resident = None;
        let mut user_verification = None;
        let mut attestation_preference = None;
        let mut enterprise_attestation = None;
        let mut cancellation_id = None;
        let mut large_blob_operation = None;
        let mut large_blob = None;
        let mut large_blob_support = None;
        let mut transport_hint = None;
        for _ in 0..reader.map(MAP)? {
            match reader.text_key(MAP)? {
                Some("wnd") => once(&mut window, reader, "wnd", Reader::unsigned)?,
                Some("attachment") => {
                    once(&mut attachment, reader, "attachment", Reader::unsigned32)?
                }
                Some("requireResident") => once(
                    &mut require_resident,
                    reader,
                    "requireResident",
                    Reader::bool,
                )?,
                Some("preferResident") => {
                    once(&mut prefer_resident, reader, "preferResident", Reader::bool)?
                }
                Some("userVerification") => once(
                    &mut user_verification,
                    reader,
                    "userVerification",
                    Reader::unsigned32,
                )?,
                Some("attestationPreference") => once(
                    &mut attestation_preference,
                    reader,
                    "attestationPreference",
                    Reader::unsigned32,
                )?,
                Some("enterpriseAttestation") => once(
                    &mut enterprise_attestation,
                    reader,
                    "enterpriseAttestation",
                    Reader::unsigned32,
                )?,
                Some("cancellationId") => {
                    once(&mut cancellation_id, reader, "cancellationId", guid)?
                }
                Some("credLargeBlobOperation") => once(
                    &mut large_blob_operation,
                    reader,
                    "credLargeBlobOperation",
                    Reader::unsigned32,
                )?,
                Some("credLargeBlob") => once(&mut large_blob, reader, "credLargeBlob", bytes)?,
                Some("largeBlobSupport") => once(
                    &mut large_blob_support,
                    reader,
                    "largeBlobSupport",
                    Reader::unsigned32,
                )?,
                Some("transportHint") => once(&mut transport_hint, reader, "transportHint", text)?,
                _ => reader.skip(MAP)?,
            }
        }
        Ok(Self {
            window: window.unwrap_or_default(),
            attachment: attachment.unwrap_or_default(),
            require_resident: require_resident.unwrap_or_default(),
            prefer_resident: prefer_resident.unwrap_or_default(),
            user_verification: user_verification.unwrap_or_default(),
            attestation_preference: attestation_preference.unwrap_or_default(),
            enterprise_attestation: enterprise_attestation.unwrap_or_default(),
            cancellation_id,
            large_blob_operation: large_blob_operation.unwrap_or_default(),
            large_blob,
            large_blob_support: large_blob_support.unwrap_or_default(),
            transport_hint,
        })
    }
}

impl Response {
    /// Encode one response message.
    ///
    /// The bytes can hold credentials and a PRF's output, so they are cleared when dropped.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, EncodeError> {
        let mut writer = Writer::default();
        let hresult = match self {
            Response::Failed(hresult) if hresult & HRESULT_SEVERITY_ERROR == 0 => {
                return Err(EncodeError::InvalidField {
                    field: "HRESULT",
                    reason: "a failure whose severity bit says success",
                });
            }
            Response::Failed(hresult) => *hresult,
            _ => HRESULT_OK,
        };
        writer.raw(&hresult.to_le_bytes());
        match self {
            Response::Failed(_) | Response::CancelTaken => {}
            Response::IsUserVerifyingPlatformAuthenticatorAvailable(available) => {
                writer.raw(&u32::from(*available).to_le_bytes());
            }
            Response::ApiVersion(version) => writer.raw(&version.to_le_bytes()),
            Response::Ceremony(ceremony) => {
                let ctap = ceremony.outcome.ctap()?;
                writer.map(|map| {
                    ceremony.device.write(map.text("deviceInfo"));
                    map.text("status").unsigned(ctap[0]);
                    map.text("response").bytes(&ctap);
                });
            }
            Response::Credentials(credentials) => {
                writer.array(credentials.len());
                for credential in credentials {
                    credential.write(&mut writer);
                }
            }
            Response::Authenticators(authenticators) => {
                writer.array(authenticators.len());
                for authenticator in authenticators {
                    authenticator.write(&mut writer);
                }
            }
        }
        Ok(writer.finish())
    }
}

impl Outcome {
    fn ctap(&self) -> Result<Cow<'_, Zeroizing<Vec<u8>>>, EncodeError> {
        match self {
            Outcome::Ctap(ctap) => match ctap.as_slice() {
                [CTAP_OK, map @ ..] if is_one_map(map) => Ok(Cow::Borrowed(ctap)),
                [CTAP_OK, ..] | [] | [_, _, ..] => Err(EncodeError::InvalidField {
                    field: "CTAP response",
                    reason: "neither an error's status nor a zero status and one map",
                }),
                [_] => Ok(Cow::Borrowed(ctap)),
            },
            Outcome::Attestation(attestation) => {
                if !is_one_map(&attestation.statement) {
                    return Err(EncodeError::InvalidField {
                        field: "attestation statement",
                        reason: "not one CBOR map",
                    });
                }
                let mut writer = Writer::default();
                writer.raw(&[CTAP_OK]);
                writer.map(|map| {
                    map.unsigned(1).text(&attestation.format);
                    map.unsigned(2).bytes(&attestation.authenticator_data);
                    map.unsigned(3).raw(&attestation.statement);
                    if let Some(key) = &attestation.large_blob_key {
                        map.unsigned(5).bytes(key);
                    }
                });
                Ok(Cow::Owned(writer.finish()))
            }
            Outcome::Assertion(assertion) => {
                let mut writer = Writer::default();
                writer.raw(&[CTAP_OK]);
                writer.map(|map| {
                    map.unsigned(1).map(|credential| {
                        credential.text("id").bytes(&assertion.credential_id);
                        credential.text("type").text(PUBLIC_KEY);
                    });
                    map.unsigned(2).bytes(&assertion.authenticator_data);
                    map.unsigned(3).bytes(&assertion.signature);
                    if let Some(user) = &assertion.user {
                        user.write(map.unsigned(4));
                    }
                });
                Ok(Cow::Owned(writer.finish()))
            }
        }
    }
}

impl ProviderType {
    fn name(self) -> &'static str {
        match self {
            ProviderType::Hid => "Hid",
            ProviderType::Nfc => "Nfc",
            ProviderType::Ble => "Ble",
            ProviderType::Platform => "Platform",
        }
    }
}

impl DeviceInfo {
    fn write(&self, writer: &mut Writer) {
        writer.map(|map| {
            if let Some(size) = self.max_message_size {
                map.text("maxMsgSize").unsigned(size);
            }
            if let Some(size) = self.max_serialized_large_blob_array {
                map.text("maxSerializedLargeBlobArray").unsigned(size);
            }
            for (key, value) in [
                ("providerType", self.provider_type.map(ProviderType::name)),
                ("providerName", Some(self.provider_name.as_str())),
                ("devicePath", self.device_path.as_deref()),
                ("manufacturer", self.manufacturer.as_deref()),
                ("product", self.product.as_deref()),
            ] {
                if let Some(value) = value {
                    map.text(key).text(value);
                }
            }
            if let Some(aaguid) = &self.aaguid {
                map.text("aaGuid").bytes(aaguid);
            }
            if let Some(resident) = self.resident_key {
                map.text("residentKey").bool(resident);
            }
            if let Some(index) = self.credential_list_index_plus_one {
                map.text("credentialListIndexPlusOne").integer(index.into());
            }
            if let Some(status) = self.user_verification_status {
                map.text("uvStatus").unsigned(status);
            }
            if let Some(retries) = self.user_verification_retries {
                map.text("uvRetries").unsigned(retries);
            }
            if let Some(output) = &self.hmac_secret {
                map.text("credWithHmacSecretArray").bytes(output);
            }
            if let Some(payment) = self.third_party_payment {
                map.text("thirdPartyPayment").bool(payment);
            }
            if let Some(transports) = self.transports {
                map.text("transports").unsigned(transports);
            }
        });
    }
}

impl CredentialDetails {
    fn write(&self, writer: &mut Writer) {
        writer.map(|map| {
            map.unsigned(0).unsigned(CREDENTIAL_DETAILS_VERSION);
            map.unsigned(1).bytes(&self.id);
            self.relying_party.write(map.unsigned(2));
            self.user.write(map.unsigned(3));
            map.unsigned(4).bool(self.removable);
            map.unsigned(5).bool(self.backed_up);
            if let Some(name) = &self.authenticator_name {
                map.unsigned(6).text(name);
            }
            if let Some(logo) = &self.logo {
                map.unsigned(7).bytes(logo);
            }
            map.unsigned(8).bool(self.third_party_payment);
            map.unsigned(9).unsigned(self.transports);
        });
    }
}

impl AuthenticatorDetails {
    fn write(&self, writer: &mut Writer) {
        writer.map(|map| {
            map.unsigned(1).unsigned(AUTHENTICATOR_DETAILS_VERSION);
            map.unsigned(2).bytes(&self.id);
            map.unsigned(3).text(&self.name);
            if let Some(logo) = &self.logo {
                map.unsigned(4).bytes(logo);
            }
            map.unsigned(5).bool(self.locked);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;
    use proptest::prelude::*;

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!("../tests/fixtures/webauthn/", $name, ".bin")).as_slice()
        };
    }

    const REQUESTS: &[&[u8]] = &[
        fixture!("spec-cancel-request"),
        fixture!("spec-get-assertion-request"),
        fixture!("spec-get-authenticator-list-request"),
        fixture!("spec-get-credentials-request"),
        fixture!("spec-is-uvpaa-request"),
        fixture!("spec-make-credential-request"),
        fixture!("win11-api-version-request"),
        fixture!("win11-cancel-request"),
        fixture!("win11-get-assertion-request"),
        fixture!("win11-get-authenticator-list-request"),
        fixture!("win11-get-credentials-request"),
        fixture!("win11-is-uvpaa-request"),
        fixture!("win11-make-credential-request"),
    ];

    fn guid(hex: u128) -> Guid {
        hex.to_be_bytes()
    }

    fn command(message: &[u8]) -> Command {
        Request::decode(message).unwrap().command
    }

    fn find(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("the needle is there")
    }

    #[test]
    fn the_requests_without_a_body_decode() {
        for (message, expected) in [
            (
                fixture!("spec-is-uvpaa-request"),
                Command::IsUserVerifyingPlatformAuthenticatorAvailable,
            ),
            (
                fixture!("win11-is-uvpaa-request"),
                Command::IsUserVerifyingPlatformAuthenticatorAvailable,
            ),
            (fixture!("win11-api-version-request"), Command::ApiVersion),
            (
                fixture!("win11-get-authenticator-list-request"),
                Command::GetAuthenticatorList,
            ),
        ] {
            let request = Request::decode(message).unwrap();
            assert!(request.command == expected, "{request:?}");
            assert_eq!((request.flags, request.timeout_ms), (0, 0));
            assert_eq!(request.transaction_id, Some([0; 16]));
            assert_eq!(request.logo_type, 0);
            assert!(request.parameters.is_none());
        }
        let request = Request::decode(fixture!("spec-get-authenticator-list-request")).unwrap();
        assert_eq!(request.command, Command::GetAuthenticatorList);
        assert_eq!(request.logo_type, 1);
    }

    #[test]
    fn a_request_for_credentials_names_its_site() {
        for (message, site, transaction) in [
            (
                fixture!("spec-get-credentials-request"),
                "ctap.dev",
                0xD68633AC1123364E9709E201FD05693C,
            ),
            (
                fixture!("win11-get-credentials-request"),
                "justrdp.example",
                0xA7B589576B0FBA48AFCF77C059BFFC6D,
            ),
        ] {
            let request = Request::decode(message).unwrap();
            assert!(request.command == Command::GetCredentials(Some(site.into())));
            assert_eq!(request.transaction_id, Some(guid(transaction)));
        }
    }

    #[test]
    fn a_registration_decodes_with_everything_the_spec_example_holds() {
        let message = fixture!("spec-make-credential-request");
        let request = Request::decode(message).unwrap();
        assert_eq!(request.flags, 339_738_624);
        assert_eq!(request.timeout_ms, 300_000);
        assert_eq!(
            request.transaction_id,
            Some(guid(0x26C98F33FCD61D4DBA5B27570F8293DF))
        );
        assert!(!request.filter_hybrid_transport);
        assert!(!request.third_party_payment);
        assert!(!request.remote_web_authn);
        assert!(request.hmac_secret_salt_values.is_none());
        assert!(
            request
                .client_data_json
                .unwrap()
                .starts_with(br#"{"type":"webauthn.create","challenge":"aXwLfp95"#)
        );
        let parameters = Parameters {
            window: 197_430,
            attachment: 2,
            require_resident: true,
            prefer_resident: false,
            user_verification: 1,
            attestation_preference: 3,
            enterprise_attestation: 0,
            cancellation_id: Some(guid(0xDAED4B74 << 96)),
            large_blob_support: 2,
            ..Parameters::default()
        };
        assert!(request.parameters == Some(parameters));
        let Command::MakeCredential(make) = request.command else {
            panic!("a registration");
        };
        assert_eq!(make.client_data_hash.len(), 32);
        assert_eq!(make.client_data_hash[..4], [0x19, 0xEE, 0xDF, 0x1F]);
        assert_eq!(make.relying_party.id, "ctap.dev");
        assert_eq!(
            make.relying_party.name.as_deref(),
            Some("WebAuthn Test Server")
        );
        assert_eq!(make.user.id, b"mike@example.com");
        assert_eq!(make.user.name.as_deref(), Some("mike@example.com"));
        assert_eq!(make.user.display_name.as_deref(), Some("Mike Marlowe"));
        assert_eq!(make.algorithms, [-7, -257]);
        assert!(
            make.exclude
                == [
                    0x1CA0E7AAAB613DA3FAC3C76366A6046E,
                    0x2180DA5815A4443A91050803E93EF39A
                ]
                .map(|id| CredentialDescriptor {
                    id: guid(id).to_vec(),
                    transports: Some(1),
                })
        );
        let extensions = make.extensions.unwrap();
        assert!(extensions.starts_with(b"\xA5\x68credBlob\x44\x31\x32\x31\x32"));
        assert!(extensions.ends_with(b"\x6CminPinLength\xF5"));
        assert_eq!(
            make.options,
            Options {
                resident_key: Some(true),
                ..Options::default()
            }
        );
        let start = find(message, &[0x01, 0xA7, 0x01, 0x58, 0x20]);
        assert_eq!(message[start - 3..start], [0x59, 0x01, 0x84]);
        assert_eq!(make.ctap[..], message[start..start + 0x184]);
    }

    #[test]
    fn a_sign_in_decodes_with_everything_the_spec_example_holds() {
        let message = fixture!("spec-get-assertion-request");
        let request = Request::decode(message).unwrap();
        assert_eq!(request.flags, 0x0040_0000);
        assert!(request.filter_hybrid_transport);
        let salts = request.hmac_secret_salt_values.unwrap();
        assert_eq!(salts.len(), 257);
        assert_eq!(salts[..4], [0xA1, 0x02, 0x82, 0xA2]);
        let Command::GetAssertion(get) = request.command else {
            panic!("a sign-in");
        };
        assert_eq!(get.relying_party_id, "ctap.dev");
        assert_eq!(get.client_data_hash[..4], [0x6F, 0x43, 0xBB, 0x64]);
        assert_eq!(get.allow.len(), 2);
        assert_eq!(get.allow[0].id.len(), 48);
        assert_eq!(get.allow[1].id[..4], [0xBC, 0x36, 0x5B, 0x69]);
        assert_eq!(get.allow[1].transports, None);
        assert_eq!(
            get.extensions.unwrap()[..],
            *b"\xA1\x68credBlob\xF5".as_slice()
        );
        assert_eq!(
            get.options,
            Options {
                user_presence: Some(true),
                ..Options::default()
            }
        );
        assert_eq!(get.ctap.len(), 0xBF);
        assert_eq!(get.ctap[..2], [0x02, 0xA5]);
    }

    #[test]
    fn what_windows_11_sends_for_a_ceremony_decodes() {
        let request = Request::decode(fixture!("win11-make-credential-request")).unwrap();
        assert_eq!((request.flags, request.timeout_ms), (0x0004_0000, 20_000));
        assert_eq!(
            request.parameters.unwrap().cancellation_id,
            Some(guid(0x35D355D566E1E341AFECFE9EDD00A86C))
        );
        let Command::MakeCredential(make) = request.command else {
            panic!("a registration");
        };
        assert_eq!(make.relying_party.id, "justrdp.example");
        assert_eq!(make.user.id, [1, 2, 3, 4]);
        assert_eq!(make.algorithms, [-7]);
        assert!(make.exclude.is_empty());
        assert!(make.extensions.is_none());
        assert_eq!(make.options, Options::default());

        let request = Request::decode(fixture!("win11-get-assertion-request")).unwrap();
        assert_eq!((request.flags, request.timeout_ms), (0, 8_000));
        let Command::GetAssertion(get) = request.command else {
            panic!("a sign-in");
        };
        assert_eq!(get.relying_party_id, "justrdp.example");
        assert!(get.allow.is_empty());
        assert!(get.extensions.is_none());
    }

    #[test]
    fn a_cancel_names_the_ceremony_it_ends() {
        assert!(
            command(fixture!("spec-cancel-request")) == Command::Cancel(guid(0x7FDFBDDF << 96))
        );
        let ceremony = Request::decode(fixture!("win11-make-credential-request")).unwrap();
        assert!(
            command(fixture!("win11-cancel-request"))
                == Command::Cancel(ceremony.parameters.unwrap().cancellation_id.unwrap())
        );
        assert!(
            command(
                b"\xA2\x67command\x07\x6CwebAuthNPara\xA1\x6EcancellationId\x500123456789ABCDEF"
            ) == Command::Cancel(*b"0123456789ABCDEF"),
            "from the parameters where the request holds none"
        );
        assert!(Request::decode(b"\xA1\x67command\x07").is_err());
        assert!(Request::decode(b"\xA2\x67command\x07\x67request\x4F0123456789ABCDE").is_err());
    }

    #[test]
    fn an_unknown_command_is_reported_and_an_unknown_key_is_skipped() {
        assert_eq!(command(b"\xA1\x67command\x0A"), Command::Other(10));
        assert_eq!(
            command(b"\xA4\x65later\x82\x01\xF6\x07\xA0\x67command\x08\x63new\xFB\0\0\0\0\0\0\0\0"),
            Command::ApiVersion
        );
    }

    #[test]
    fn a_request_that_is_not_whole_or_not_right_is_refused() {
        let twice = b"\xA2\x67command\x08\x67command\x08";
        for (message, why) in [
            (&b""[..], "nothing"),
            (b"\xA0", "no command"),
            (b"\x81\x08", "not a map"),
            (b"\xA1\x67command\x61\x38", "a command that is text"),
            (twice, "a key given twice"),
            (b"\xA1\x67command\x08\x00", "bytes after the map"),
            (b"\xA1\x67command\x05", "a ceremony without its request"),
            (b"\xA2\x67command\x05\x67request\x40", "an empty ceremony"),
            (
                b"\xA2\x67command\x05\x67request\x42\x03\xA0",
                "an unknown one",
            ),
            (
                b"\xA2\x67command\x05\x67request\x42\x01\xA0",
                "a bare registration",
            ),
            (
                b"\xA2\x67command\x05\x67request\x42\x02\xA0",
                "a bare sign-in",
            ),
            (
                b"\xA2\x67command\x08\x6DtransactionId\x41\x00",
                "a short GUID",
            ),
        ] {
            assert!(Request::decode(message).is_err(), "{why}");
        }
        for message in REQUESTS {
            for end in 0..message.len() {
                assert!(Request::decode(&message[..end]).is_err(), "{end}");
            }
        }
    }

    fn ceremony_request(ctap: &[u8]) -> Vec<u8> {
        let mut message = b"\xA2\x67command\x05\x67request\x58".to_vec();
        message.push(ctap.len() as u8);
        message.extend_from_slice(ctap);
        message
    }

    const REGISTRATION: &[u8] =
        b"\x01\xA4\x01\x41\x0A\x02\xA1\x62id\x61s\x03\xA1\x62id\x41\x01\x04\x80";
    const SIGN_IN: &[u8] = b"\x02\xA2\x01\x61s\x02\x41\x0A";

    #[test]
    fn bytes_after_a_ceremonys_map_are_refused() {
        for ctap in [REGISTRATION, SIGN_IN] {
            assert!(Request::decode(&ceremony_request(ctap)).is_ok());
            assert!(Request::decode(&ceremony_request(&[ctap, &[0]].concat())).is_err());
        }
    }

    #[test]
    fn a_key_of_another_type_and_transports_listed_by_name_are_skipped() {
        let ctap = b"\x02\xA4\x01\x61s\x02\x41\x0A\x63new\x01\x03\x81\xA3\
            \x62id\x41\x07\x6Atransports\x81\x63usb\x01\x02";
        let Command::GetAssertion(get) = command(&ceremony_request(ctap)) else {
            panic!("a sign-in");
        };
        assert_eq!(get.relying_party_id, "s");
        assert!(
            get.allow
                == [CredentialDescriptor {
                    id: vec![7],
                    transports: None,
                }]
        );
        assert_eq!(command(b"\xA2\x01\x02\x67command\x08"), Command::ApiVersion);
    }

    fn device() -> DeviceInfo {
        DeviceInfo {
            max_message_size: Some(1200),
            max_serialized_large_blob_array: Some(1024),
            provider_type: Some(ProviderType::Hid),
            provider_name: "MicrosoftCtapHidProvider".into(),
            manufacturer: Some("Yubico".into()),
            product: Some("YubiKey FIDO".into()),
            aaguid: Some(guid(0x9F2D52D85B57664888A9BA99FA02F35B)),
            user_verification_status: Some(1),
            user_verification_retries: Some(3),
            ..DeviceInfo::default()
        }
    }

    fn cut(message: &[u8], after: &[u8], len: usize) -> Vec<u8> {
        let start = find(message, after) + after.len();
        message[start..start + len].to_vec()
    }

    #[test]
    fn a_registrations_answer_encodes_to_the_spec_example() {
        let example = fixture!("spec-make-credential-response");
        let statement = find(example, b"\x03\xA3\x63alg") + 1;
        let answer = Response::Ceremony(Box::new(Ceremony {
            device: DeviceInfo {
                device_path: Some(
                    r"\\?\hid#vid_1050&pid_0402#8&93c42f&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}"
                        .into(),
                ),
                resident_key: Some(true),
                credential_list_index_plus_one: Some(-1),
                third_party_payment: Some(false),
                transports: Some(1),
                ..device()
            },
            outcome: Outcome::Attestation(Attestation {
                format: "packed".into(),
                authenticator_data: Zeroizing::new(cut(example, b"\x66packed\x02\x58\xD9", 0xD9)),
                statement: example[statement..example.len() - 35].to_vec(),
                large_blob_key: Some(Zeroizing::new(example[example.len() - 32..].to_vec())),
            }),
        }));
        assert_eq!(*answer.encode().unwrap(), example);
    }

    #[test]
    fn a_sign_ins_answer_encodes_to_the_spec_example() {
        let example = fixture!("spec-get-assertion-response");
        let device = DeviceInfo {
            device_path: Some(
                r"\\?\hid#vid_1050&pid_0402#7&31130694&1&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}"
                    .into(),
            ),
            credential_list_index_plus_one: Some(2),
            ..device()
        };
        let data_at = find(example, b"\x6Apublic-key\x02\x58") + 13;
        let data_len = usize::from(example[data_at]);
        let signature_at = data_at + 1 + data_len + 2;
        let signature_len = usize::from(example[signature_at]);
        let typed = Outcome::Assertion(Assertion {
            credential_id: cut(example, b"\x62id\x58\x30", 0x30),
            authenticator_data: Zeroizing::new(
                example[data_at + 1..data_at + 1 + data_len].to_vec(),
            ),
            signature: example[signature_at + 1..signature_at + 1 + signature_len].to_vec(),
            user: Some(User {
                id: b"bob@example.com".to_vec(),
                name: None,
                display_name: None,
            }),
        });
        let as_it_came = Outcome::Ctap(Zeroizing::new(cut(example, b"\x68response\x58\xD1", 0xD1)));
        for outcome in [typed, as_it_came] {
            let answer = Response::Ceremony(Box::new(Ceremony {
                device: device.clone(),
                outcome,
            }));
            assert_eq!(*answer.encode().unwrap(), example, "{answer:?}");
        }
    }

    #[test]
    fn the_lists_encode_to_the_spec_examples() {
        let example = fixture!("spec-get-credentials-response");
        let logo = find(example, b"<svg");
        let credentials = Response::Credentials(vec![CredentialDetails {
            id: cut(example, b"\x01\x58\x20", 32),
            relying_party: RelyingParty {
                id: "ctap.dev".into(),
                name: Some("WebAuthn Test Server".into()),
            },
            user: User {
                id: b"bob@example.com".to_vec(),
                name: Some("bob@example.com".into()),
                display_name: Some("Bob Smith".into()),
            },
            removable: true,
            backed_up: false,
            authenticator_name: Some("Windows Hello".into()),
            logo: Some(example[logo..example.len() - 4].to_vec()),
            third_party_payment: false,
            transports: 16,
        }]);
        assert_eq!(*credentials.encode().unwrap(), example);

        let example = fixture!("spec-get-authenticator-list-response");
        let logo = find(example, b"<svg");
        let authenticators = Response::Authenticators(vec![AuthenticatorDetails {
            id: guid(0x08987058CADC4B81B6E130DE50DCBE96).to_vec(),
            name: "Windows Hello".into(),
            logo: Some(example[logo..example.len() - 2].to_vec()),
            locked: false,
        }]);
        assert_eq!(*authenticators.encode().unwrap(), example);
        assert_eq!(
            *Response::Credentials(Vec::new()).encode().unwrap(),
            [0, 0, 0, 0, 0x80]
        );
    }

    #[test]
    fn the_short_answers_are_an_hresult_and_a_number() {
        for (answer, bytes) in [
            (Response::ApiVersion(9), &[0, 0, 0, 0, 9, 0, 0, 0][..]),
            (
                Response::IsUserVerifyingPlatformAuthenticatorAvailable(true),
                &[0, 0, 0, 0, 1, 0, 0, 0],
            ),
            (
                Response::IsUserVerifyingPlatformAuthenticatorAvailable(false),
                &[0; 8],
            ),
            (Response::CancelTaken, &[0; 4]),
            (
                Response::Failed(HRESULT_CANCELLED),
                &[0xC7, 0x04, 0x07, 0x80],
            ),
        ] {
            assert_eq!(*answer.encode().unwrap(), bytes, "{answer:?}");
        }
    }

    #[test]
    fn an_authenticators_error_is_its_status_beside_the_least_a_device_says() {
        let answer = Response::Ceremony(Box::new(Ceremony {
            device: DeviceInfo::default(),
            outcome: Outcome::Ctap(Zeroizing::new(vec![0x27])),
        }));
        assert_eq!(
            *answer.encode().unwrap(),
            b"\0\0\0\0\xA3\x6AdeviceInfo\xA1\x6CproviderName\x60\x66status\x18\x27\x68response\x41\x27"
        );
    }

    #[test]
    fn an_answer_the_server_would_misread_is_refused() {
        let ceremony = |outcome| {
            Response::Ceremony(Box::new(Ceremony {
                device: DeviceInfo::default(),
                outcome,
            }))
        };
        let attestation = |statement: &[u8]| {
            ceremony(Outcome::Attestation(Attestation {
                format: "none".into(),
                authenticator_data: Zeroizing::default(),
                statement: statement.to_vec(),
                large_blob_key: None,
            }))
        };
        let ctap = |bytes: &[u8]| ceremony(Outcome::Ctap(Zeroizing::new(bytes.to_vec())));
        for answer in [
            Response::Failed(0),
            Response::Failed(0x7FFF_FFFF),
            ctap(&[]),
            ctap(&[0]),
            ctap(&[0, 0x80]),
            ctap(&[0x27, 0xA0]),
            attestation(&[]),
            attestation(&[0x80]),
            attestation(&[0xA0, 0xA0]),
        ] {
            assert!(
                matches!(answer.encode(), Err(EncodeError::InvalidField { .. })),
                "{answer:?}"
            );
        }
        assert!(attestation(&[0xA0]).encode().is_ok());
        assert!(ctap(&[0, 0xA0]).encode().is_ok());
        assert!(Response::Failed(0x8000_0000).encode().is_ok());
    }

    #[test]
    fn debug_output_names_no_site_account_or_credential() {
        let user = User {
            id: b"handle".to_vec(),
            name: Some("someone@site.example".into()),
            display_name: Some("Some One".into()),
        };
        let party = RelyingParty {
            id: "site.example".into(),
            name: Some("Example Site".into()),
        };
        let details = CredentialDetails {
            id: vec![0x77; 4],
            relying_party: party.clone(),
            user: user.clone(),
            removable: true,
            backed_up: true,
            authenticator_name: Some("Key Someone".into()),
            logo: None,
            third_party_payment: false,
            transports: 1,
        };
        let device = DeviceInfo {
            device_path: Some("Key Someone".into()),
            hmac_secret: Some(Zeroizing::new(vec![0x77; 4])),
            ..DeviceInfo::default()
        };
        let mut printed = format!("{user:?} {party:?} {details:?} {device:?}");
        for message in REQUESTS {
            let request = Request::decode(message).unwrap();
            printed += &format!(
                "{request:?} {:?}",
                request.parameters.clone().unwrap_or_default()
            );
            match request.command {
                Command::MakeCredential(make) => {
                    printed += &format!("{make:?} {:?} {:?}", make.exclude, make.relying_party);
                }
                Command::GetAssertion(get) => printed += &format!("{get:?} {:?}", get.allow),
                _ => {}
            }
        }
        for outcome in [
            Outcome::Assertion(Assertion {
                credential_id: vec![0x77; 4],
                authenticator_data: Zeroizing::new(vec![0x77; 4]),
                signature: vec![0x77; 4],
                user: Some(user),
            }),
            Outcome::Ctap(Zeroizing::new(vec![0x77; 4])),
        ] {
            if let Outcome::Assertion(assertion) = &outcome {
                printed += &format!("{assertion:?}");
            }
            printed += &format!(
                "{:?}",
                Response::Ceremony(Box::new(Ceremony {
                    device: device.clone(),
                    outcome
                }))
            );
        }
        printed += &format!("{:?}", Response::Credentials(vec![details]));
        for private in [
            "example", "Example", "ctap.dev", "mike", "Mike", "Some", "119", "handle",
        ] {
            assert!(!printed.contains(private), "{private}: {printed}");
        }
        assert!(printed.contains("MakeCredential") && printed.contains("Assertion"));
    }

    #[test]
    fn a_salt_and_its_output_are_cleared_when_they_are_freed() {
        let mut message = fixture!("spec-get-assertion-request").to_vec();
        let salt = *b"a salt a site gave its PRF input";
        let at = find(&message, b"\x65first\x58\x20") + 8;
        message[at..at + 32].copy_from_slice(&salt);
        let extension = find(&message, b"\x68credBlob");
        message[extension + 1..extension + 9].copy_from_slice(b"hmac-sec");
        assert_eq!(
            freed_holding(&[&salt], || drop(Request::decode(&message).unwrap())),
            0
        );

        let output = *b"what the PRF of the key gave out";
        let answer = Response::Ceremony(Box::new(Ceremony {
            device: DeviceInfo {
                hmac_secret: Some(Zeroizing::new(output.to_vec())),
                ..DeviceInfo::default()
            },
            outcome: Outcome::Assertion(Assertion {
                credential_id: vec![1; 300],
                authenticator_data: Zeroizing::new(output.to_vec()),
                signature: vec![2; 72],
                user: None,
            }),
        }));
        assert_eq!(
            freed_holding(&[&output], || {
                let encoded = answer.encode().unwrap();
                find(&encoded, &output);
                drop((encoded, answer));
            }),
            0
        );
    }

    proptest! {
        #[test]
        fn decode_never_panics(message in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = Request::decode(&message);
        }

        #[test]
        fn decode_never_panics_on_a_request_with_changed_bytes(
            which in 0..REQUESTS.len(),
            changes in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 1..8),
        ) {
            let mut message = REQUESTS[which].to_vec();
            for (at, byte) in changes {
                let at = at.index(message.len());
                message[at] = byte;
            }
            let _ = Request::decode(&message);
        }
    }
}
