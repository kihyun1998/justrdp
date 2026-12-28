//! NLA through the operating system's `CREDSSP` security package (secur32), on Windows, when
//! the host chooses [`NlaPath::OsCredSsp`](crate::NlaPath::OsCredSsp) (ADR-0023). The package
//! runs TLS (Schannel) and CredSSP; the adapter carries its records and applies the host's
//! [`TrustPolicy`](crate::TrustPolicy) to the certificate between the two.

use std::ffi::c_void;
use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::ptr;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;
use windows_sys::Win32::Foundation::{
    SEC_E_INCOMPLETE_MESSAGE, SEC_E_INTERNAL_ERROR, SEC_E_OK, SEC_E_UNKNOWN_CREDENTIALS,
    SEC_I_CONTEXT_EXPIRED, SEC_I_CONTINUE_NEEDED, SEC_I_RENEGOTIATE,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, ApplyControlToken, DecryptMessage, DeleteSecurityContext,
    EncryptMessage, FreeContextBuffer, FreeCredentialsHandle, ISC_REQ_ALLOCATE_MEMORY,
    ISC_REQ_CONFIDENTIALITY, ISC_REQ_DELEGATE, ISC_REQ_MANUAL_CRED_VALIDATION, ISC_REQ_STREAM,
    InitializeSecurityContextW, QueryContextAttributesW, SCH_CRED_MANUAL_CRED_VALIDATION,
    SCH_CRED_NO_DEFAULT_CREDS, SCH_CREDENTIALS, SCH_CREDENTIALS_VERSION, SCHANNEL_CRED,
    SCHANNEL_CRED_VERSION, SCHANNEL_SHUTDOWN, SECBUFFER_DATA, SECBUFFER_EMPTY, SECBUFFER_EXTRA,
    SECBUFFER_STREAM_HEADER, SECBUFFER_STREAM_TRAILER, SECBUFFER_TOKEN, SECBUFFER_VERSION,
    SECPKG_ATTR_REMOTE_CERT_CONTEXT, SECPKG_ATTR_STREAM_SIZES, SECPKG_CRED_OUTBOUND,
    SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_3_CLIENT, SecBuffer, SecBufferDesc,
    SecPkgContext_StreamSizes, TLS_PARAMETERS,
};
use windows_sys::Win32::Security::Credentials::{
    CRED_TYPE_DOMAIN_PASSWORD, CREDENTIAL_TARGET_INFORMATIONW, CREDENTIALW, CREDSSP_CRED, CredFree,
    CredReadDomainCredentialsW, CredsspSubmitBufferBoth, SecHandle,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CertEnumCertificatesInStore, CertFreeCertificateContext,
};
use windows_sys::Win32::System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W};
use windows_sys::core::HRESULT;
use zeroize::Zeroizing;

use crate::gateway::waking_all;
use crate::secret_bytes::SecretBytes;
use crate::{ConnectFailure, Credentials, OsCredential, credssp_spn, with_stage_timeout};

/// What the package's records travel over.
pub(crate) trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

/// `ISC_REQ_MUTUAL_AUTH` is left out: against the WS2019 VM it fails the exchange with
/// `SEC_E_MUTUAL_AUTH_FAILED` after the server's `pubKeyAuth` (ADR-0023).
const REQUEST: u32 = ISC_REQ_CONFIDENTIALITY
    | ISC_REQ_ALLOCATE_MEMORY
    | ISC_REQ_STREAM
    | ISC_REQ_MANUAL_CRED_VALIDATION;

/// The most bytes one read from the wire takes.
const READ_CHUNK: usize = 16 * 1024;

const APPLICATION_DATA: u8 = 23;

const MAX_OPENED: usize = 16 * 1024 * 1024;

/// The stream a connect on [`NlaPath::OsCredSsp`](crate::NlaPath::OsCredSsp) runs over once
/// NLA is done: TLS records the OS `CREDSSP` package seals (`EncryptMessage`) and opens
/// (`DecryptMessage`), on the socket to the server.
///
/// When the server renegotiates TLS or updates its keys, the stream answers it from whichever of
/// its reads and writes is polled, and carries data again afterwards. No timeout applies to
/// that. The connection ends if the server then presents another certificate than the one the
/// host's trust policy judged. Shutting the stream down sends a TLS `close_notify` before it shuts
/// the socket down.
pub struct OsCredSspStream {
    state: State,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    closing: bool,
}

enum State {
    Ready(Channel),
    Exchanging(Exchange),
    Ended(Ended),
}

struct Channel {
    io: Box<dyn Wire>,
    /// `None` only while a call runs on a blocking-pool thread, or after one was abandoned.
    handles: Option<Handles>,
    target: Vec<u16>,
    certificate: Vec<u8>,
    /// Bytes read from `io` that the package has not consumed.
    received: SessionBytes,
    /// The first CredSSP message, held from the end of the TLS part until NLA starts.
    held: Option<Vec<u8>>,
    /// The record sizes, read once NLA completes.
    sizes: Option<SecPkgContext_StreamSizes>,
    unread: Unread,
    /// A sealed record not yet written, and how much of it was written.
    sealed: Sealed,
    /// The server closed the TLS session or the connection.
    closed: bool,
}

struct Exchange {
    run: Pin<Box<dyn Future<Output = Result<Channel, Ended>> + Send>>,
    abandon: Arc<Notify>,
}

struct Ended {
    unread: Unread,
    kind: io::ErrorKind,
    reason: String,
}

impl Ended {
    fn new(unread: Unread, error: &io::Error) -> Self {
        Self {
            unread,
            kind: error.kind(),
            reason: error.to_string(),
        }
    }

    fn error(&self) -> io::Error {
        io::Error::new(self.kind, self.reason.clone())
    }
}

#[derive(Default)]
struct SessionBytes(SecretBytes);

impl SessionBytes {
    fn reserve(&mut self, additional: usize) {
        let needed = self.0.len() + additional;
        if needed > self.0.capacity() {
            let mut grown =
                SecretBytes::from(Vec::with_capacity(needed.max(2 * self.0.capacity())));
            grown.extend_from_slice(&self.0);
            self.0 = grown;
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len());
        self.0.extend_from_slice(bytes);
    }

    fn poll_read_from(
        &mut self,
        io: &mut dyn Wire,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        let start = self.0.len();
        self.reserve(READ_CHUNK);
        self.0.resize(start + READ_CHUNK, 0);
        let mut read = ReadBuf::new(&mut self.0[start..]);
        let polled = Pin::new(io).poll_read(cx, &mut read);
        let n = read.filled().len();
        self.0.truncate(start + n);
        polled.map_ok(|()| n)
    }

    fn discard_front(&mut self, len: usize) {
        self.0.drain(..len);
    }
}

impl Deref for SessionBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for SessionBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

#[derive(Default)]
struct Unread {
    data: SessionBytes,
    at: usize,
}

impl Unread {
    fn is_empty(&self) -> bool {
        self.at == self.data.len()
    }

    fn append(&mut self, data: &[u8]) {
        self.data.discard_front(self.at);
        self.at = 0;
        self.data.append(data);
    }

    fn read_into(&mut self, buf: &mut ReadBuf<'_>) {
        let unread = &self.data[self.at..];
        let n = buf.remaining().min(unread.len());
        buf.put_slice(&unread[..n]);
        self.at += n;
    }
}

#[derive(Default)]
struct Sealed {
    record: Vec<u8>,
    at: usize,
}

impl Sealed {
    fn new(record: Vec<u8>) -> Self {
        Self { record, at: 0 }
    }

    fn unwritten(&self) -> &[u8] {
        &self.record[self.at..]
    }
}

enum Direction {
    Read,
    Write,
}

impl std::fmt::Debug for OsCredSspStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let channel = match &self.state {
            State::Ready(channel) => Some(channel),
            State::Exchanging(_) | State::Ended(_) => None,
        };
        f.debug_struct("OsCredSspStream")
            .field("carries_data", &channel.is_some_and(|c| c.sizes.is_some()))
            .field("in_exchange", &matches!(self.state, State::Exchanging(_)))
            .field("closed", &channel.is_some_and(|c| c.closed))
            .field("ended", &matches!(self.state, State::Ended(_)))
            .finish_non_exhaustive()
    }
}

impl OsCredSspStream {
    /// Run the package's TLS part over `io`, from the ClientHello up to the server's
    /// Finished, and return the server's certificate chain, DER, leaf first. The first CredSSP
    /// message the package produced with it is held, unwritten, until [`Self::complete_nla`].
    /// No timeout applies; the caller bounds the future.
    pub(crate) async fn handshake_tls(
        io: Box<dyn Wire>,
        host: &str,
        credentials: &Credentials,
        credential: OsCredential,
        restricted_admin: bool,
    ) -> Result<(Self, Vec<Vec<u8>>), ConnectFailure> {
        let mut channel = Channel {
            io,
            handles: Some(Handles::acquire(
                host,
                credentials,
                credential,
                restricted_admin,
            )?),
            target: wide(&credssp_spn(host)),
            certificate: Vec::new(),
            received: SessionBytes::default(),
            held: None,
            sizes: None,
            unread: Unread::default(),
            sealed: Sealed::default(),
            closed: false,
        };
        loop {
            let step = channel.initialize().await?;
            match step.status {
                SEC_E_INCOMPLETE_MESSAGE => channel.receive().await?,
                SEC_I_CONTINUE_NEEDED => {
                    if let Some(chain) = channel.handles()?.remote_chain() {
                        channel.held = Some(step.token);
                        channel.certificate.clone_from(&chain[0]);
                        let stream = Self {
                            state: State::Ready(channel),
                            read_waker: None,
                            write_waker: None,
                            closing: false,
                        };
                        return Ok((stream, chain));
                    }
                    channel.send(&step.token).await?;
                    if channel.received.is_empty() {
                        channel.receive().await?;
                    }
                }
                SEC_E_OK => {
                    return Err(ConnectFailure::TlsHandshake {
                        reason: "the OS CredSSP package finished before the server presented a \
                                 certificate"
                            .to_string(),
                        refused_by_host: false,
                    });
                }
                status => {
                    return Err(ConnectFailure::TlsHandshake {
                        reason: format!(
                            "the OS CredSSP package's TLS handshake failed: {}",
                            hresult(status)
                        ),
                        refused_by_host: false,
                    });
                }
            }
        }
    }

    /// Write the held CredSSP message and run the rest of the CredSSP exchange, each read that
    /// waits for the server bounded by `stage` on its own. A refusal is
    /// [`ConnectFailure::Nla`] with `status: None`: the package keeps the server's `errorCode`
    /// and returns only its own status, which `reason` carries.
    pub(crate) async fn complete_nla(&mut self, stage: Duration) -> Result<(), ConnectFailure> {
        match &mut self.state {
            State::Ready(channel) => channel.complete_nla(stage).await,
            State::Exchanging(_) | State::Ended(_) => Err(Channel::not_ready().into()),
        }
    }

    fn start<F>(&mut self, run: impl FnOnce(Channel, Arc<Notify>) -> F)
    where
        F: Future<Output = Result<Channel, Ended>> + Send + 'static,
    {
        let taken = State::Ended(Ended::new(Unread::default(), &Channel::not_ready()));
        self.state = match std::mem::replace(&mut self.state, taken) {
            State::Ready(channel) => {
                let abandon = Arc::new(Notify::new());
                State::Exchanging(Exchange {
                    run: Box::pin(run(channel, abandon.clone())),
                    abandon,
                })
            }
            state => state,
        };
    }

    fn poll_channel(
        &mut self,
        direction: Direction,
        cx: &mut Context<'_>,
    ) -> Poll<Result<&mut Channel, &mut Ended>> {
        let (own, other) = match direction {
            Direction::Read => (&mut self.read_waker, &self.write_waker),
            Direction::Write => (&mut self.write_waker, &self.read_waker),
        };
        match own {
            Some(waker) => waker.clone_from(cx.waker()),
            None => *own = Some(cx.waker().clone()),
        }
        if let State::Exchanging(exchange) = &mut self.state {
            let both = waking_all(cx.waker(), [other.clone()]);
            let run = exchange.run.as_mut();
            self.state = match ready!(run.poll(&mut Context::from_waker(&both))) {
                Ok(channel) => State::Ready(channel),
                Err(ended) => State::Ended(ended),
            };
            if let Some(other) = other {
                other.wake_by_ref();
            }
        }
        match &mut self.state {
            State::Ready(channel) => Poll::Ready(Ok(channel)),
            State::Ended(ended) => Poll::Ready(Err(ended)),
            State::Exchanging(_) => unreachable!("the exchange above ran to its end"),
        }
    }
}

impl Channel {
    async fn complete_nla(&mut self, stage: Duration) -> Result<(), ConnectFailure> {
        let Some(first) = self.held.take() else {
            return Err(ConnectFailure::Io(io::Error::new(
                io::ErrorKind::NotConnected,
                "NLA requested before the TLS part, or twice",
            )));
        };
        self.send(&first).await?;
        loop {
            if self.received.is_empty() {
                with_stage_timeout("nla-credssp", stage, self.receive()).await?;
            }
            let step = self.initialize().await?;
            match step.status {
                SEC_E_INCOMPLETE_MESSAGE => {
                    with_stage_timeout("nla-credssp", stage, self.receive()).await?;
                }
                SEC_I_CONTINUE_NEEDED => self.send(&step.token).await?,
                SEC_E_OK => {
                    self.send(&step.token).await?;
                    self.sizes = Some(self.handles()?.stream_sizes()?);
                    return Ok(());
                }
                status => {
                    return Err(ConnectFailure::Nla {
                        reason: format!("the OS CredSSP package refused: {}", hresult(status)),
                        status: None,
                    });
                }
            }
        }
    }

    async fn renegotiate(mut self, abandon: Arc<Notify>) -> Result<Self, Ended> {
        match self.answer_renegotiation(&abandon).await {
            Ok(()) => Ok(self),
            Err(e) => Err(Ended::new(self.unread, &e)),
        }
    }

    /// Data the server sent before it took the renegotiation up is opened here, since
    /// `InitializeSecurityContextW` drops it.
    async fn answer_renegotiation(&mut self, abandon: &Notify) -> io::Result<()> {
        self.sizes = None;
        let mut progress = self.continue_handshake().await?;
        loop {
            match progress {
                Progress::Ended => return Ok(()),
                Progress::Made if !self.received.is_empty() => {}
                Progress::Made | Progress::Stalled => {
                    if !self.receive_unless(abandon).await? {
                        return Ok(());
                    }
                }
            }
            progress = if self.received.first() == Some(&APPLICATION_DATA) {
                self.open_during_renegotiation()?
            } else {
                self.continue_handshake().await?
            };
        }
    }

    async fn continue_handshake(&mut self) -> io::Result<Progress> {
        let handshake = before_application_data(&self.received);
        let step = self
            .on_blocking_pool(move |handles, target, received| {
                handles.initialize(target, &mut received[..handshake])
            })
            .await??;
        self.received.discard_front(step.consumed);
        match step.status {
            SEC_E_INCOMPLETE_MESSAGE if handshake == self.received.len() => Ok(Progress::Stalled),
            SEC_I_CONTINUE_NEEDED => {
                self.send(&step.token).await?;
                Ok(Progress::Made)
            }
            SEC_E_OK => {
                self.require_judged_certificate()?;
                self.send(&step.token).await?;
                self.sizes = Some(self.handles()?.stream_sizes()?);
                Ok(Progress::Ended)
            }
            SEC_I_CONTEXT_EXPIRED => {
                self.closed = true;
                Ok(Progress::Ended)
            }
            status => Err(io::Error::other(format!(
                "TLS renegotiation failed: {}",
                hresult(status)
            ))),
        }
    }

    fn open_during_renegotiation(&mut self) -> io::Result<Progress> {
        let progress = match self.open()? {
            Opened::Data | Opened::Renegotiate => Progress::Made,
            Opened::Incomplete => Progress::Stalled,
            Opened::Closed => {
                self.closed = true;
                Progress::Ended
            }
        };
        if self.unread.data.len() > MAX_OPENED {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the server kept sending data instead of renegotiating TLS",
            ));
        }
        Ok(progress)
    }

    fn require_judged_certificate(&self) -> io::Result<()> {
        let chain = self.handles()?.remote_chain().unwrap_or_default();
        if chain.first() == Some(&self.certificate) {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the server renegotiated TLS with another certificate than the one the trust policy \
             judged",
        ))
    }

    async fn receive_unless(&mut self, abandon: &Notify) -> io::Result<bool> {
        let read = tokio::select! {
            read = self.read_more() => read?,
            () = abandon.notified() => return Ok(false),
        };
        if read == 0 {
            self.end_of_connection()?;
        }
        Ok(read != 0)
    }

    fn end_of_connection(&mut self) -> io::Result<()> {
        if !self.received.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the connection closed inside a TLS record",
            ));
        }
        self.closed = true;
        Ok(())
    }

    async fn close(mut self) -> Result<Self, Ended> {
        match self.send_close_notify().await {
            Ok(()) => Ok(self),
            Err(e) => Err(Ended::new(self.unread, &e)),
        }
    }

    async fn send_close_notify(&mut self) -> io::Result<()> {
        self.write_sealed().await?;
        let token = self
            .on_blocking_pool(|handles, target, _| handles.close(target))
            .await??;
        self.send(&token).await
    }

    async fn write_sealed(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_write_sealed(cx)).await
    }

    async fn initialize(&mut self) -> io::Result<Step> {
        let step = self.on_blocking_pool(Handles::initialize).await??;
        self.received.discard_front(step.consumed);
        Ok(step)
    }

    /// The package's call blocks, and in CredSSP it needs more stack than the thread polling a
    /// host's future may have left. Abandoned, it still ends on the blocking-pool thread, which
    /// then releases the handles.
    async fn on_blocking_pool<T: Send + 'static>(
        &mut self,
        call: impl FnOnce(&mut Handles, &[u16], &mut [u8]) -> T + Send + 'static,
    ) -> io::Result<T> {
        let handles = self.handles.take().ok_or_else(Self::not_ready)?;
        let target = self.target.clone();
        let input = std::mem::take(&mut self.received);
        let (handles, input, returned) = tokio::task::spawn_blocking(move || {
            let (mut handles, mut input) = (handles, input);
            let returned = call(&mut handles, &target, &mut input);
            (handles, input, returned)
        })
        .await
        .map_err(io::Error::other)?;
        self.handles = Some(handles);
        self.received = input;
        Ok(returned)
    }

    fn handles(&self) -> io::Result<&Handles> {
        self.handles.as_ref().ok_or_else(Self::not_ready)
    }

    async fn send(&mut self, token: &[u8]) -> io::Result<()> {
        if token.is_empty() {
            return Ok(());
        }
        self.write_sealed().await?;
        self.io.write_all(token).await?;
        self.io.flush().await
    }

    async fn read_more(&mut self) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.received.poll_read_from(&mut *self.io, cx)).await
    }

    async fn receive(&mut self) -> io::Result<()> {
        if self.read_more().await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the server closed the connection during a TLS or CredSSP exchange",
            ));
        }
        Ok(())
    }

    fn not_ready() -> io::Error {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "the OS CredSSP stream carries data only once NLA completed, and none after a \
             renegotiation that did not finish",
        )
    }

    /// One record a call: given a TLS 1.2 HelloRequest with a record behind it, the package opens
    /// nothing after it (`SEC_E_DECRYPT_FAILURE`). A handshake record the package wants back in its
    /// handshake call stays at the front of `received`, as the call modified it.
    fn open(&mut self) -> io::Result<Opened> {
        let context = self.handles()?.context.ok_or_else(Self::not_ready)?;
        let Some(record) = first_record(&self.received) else {
            return Ok(Opened::Incomplete);
        };
        let mut buffers = [
            SecBuffer {
                cbBuffer: len_u32(record)?,
                BufferType: SECBUFFER_DATA,
                pvBuffer: self.received.as_mut_ptr().cast(),
            },
            empty_buffer(),
            empty_buffer(),
            empty_buffer(),
        ];
        let message = descriptor(&mut buffers);
        // SAFETY: `context` is a live context handle owned by `self.handles`; `message` points
        // at four buffers that outlive the call, the first covering `received`, which the call
        // decrypts in place.
        let status = unsafe { DecryptMessage(&context, &message, 0, ptr::null_mut()) };
        let opened = match status {
            SEC_E_OK => Opened::Data,
            SEC_I_RENEGOTIATE => Opened::Renegotiate,
            SEC_E_INCOMPLETE_MESSAGE => return Ok(Opened::Incomplete),
            SEC_I_CONTEXT_EXPIRED => return Ok(Opened::Closed),
            status => {
                return Err(io::Error::other(format!(
                    "DecryptMessage failed: {}",
                    hresult(status)
                )));
            }
        };
        if let Some(data) = buffers.iter().find(|b| b.BufferType == SECBUFFER_DATA) {
            // SAFETY: on success the DATA buffer points inside `received`, which is not
            // touched until this copy is done.
            let data = unsafe { buffer_bytes(data) };
            self.unread.append(data);
        }
        let extra = buffers
            .iter()
            .find(|b| b.BufferType == SECBUFFER_EXTRA)
            .map_or(0, |b| b.cbBuffer as usize);
        self.received.discard_front(record.saturating_sub(extra));
        Ok(opened)
    }

    /// Seal `data` into one record in `sealed`.
    fn seal(&mut self, data: &[u8], sizes: &SecPkgContext_StreamSizes) -> io::Result<()> {
        let context = self.handles()?.context.ok_or_else(Self::not_ready)?;
        let (header, trailer) = (sizes.cbHeader as usize, sizes.cbTrailer as usize);
        let mut record = SecretBytes::from(vec![0u8; header + data.len() + trailer]);
        record[header..header + data.len()].copy_from_slice(data);
        let base = record.as_mut_ptr();
        let mut buffers = [
            SecBuffer {
                cbBuffer: sizes.cbHeader,
                BufferType: SECBUFFER_STREAM_HEADER,
                pvBuffer: base.cast(),
            },
            SecBuffer {
                cbBuffer: len_u32(data.len())?,
                BufferType: SECBUFFER_DATA,
                // SAFETY: `header` is within `record`.
                pvBuffer: unsafe { base.add(header) }.cast(),
            },
            SecBuffer {
                cbBuffer: sizes.cbTrailer,
                BufferType: SECBUFFER_STREAM_TRAILER,
                // SAFETY: `header + data.len()` is within `record`.
                pvBuffer: unsafe { base.add(header + data.len()) }.cast(),
            },
            empty_buffer(),
        ];
        let message = descriptor(&mut buffers);
        // SAFETY: `context` is a live context handle owned by `self.handles`; the three buffers
        // lie inside `record` at the sizes the package reported, and outlive the call.
        let status = unsafe { EncryptMessage(&context, 0, &message, 0) };
        if status != SEC_E_OK {
            return Err(io::Error::other(format!(
                "EncryptMessage failed: {}",
                hresult(status)
            )));
        }
        let sealed = buffers[..3].iter().map(|b| b.cbBuffer as usize).sum();
        record.truncate(sealed);
        self.sealed = Sealed::new(std::mem::take(&mut *record));
        Ok(())
    }

    fn poll_write_sealed(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.sealed.unwritten().is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, self.sealed.unwritten()))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sealed.at += n;
        }
        Poll::Ready(Ok(()))
    }
}

enum Progress {
    Made,
    Stalled,
    Ended,
}

enum Opened {
    Data,
    Renegotiate,
    Incomplete,
    Closed,
}

impl AsyncRead for OsCredSspStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            let channel = match ready!(this.poll_channel(Direction::Read, cx)) {
                Ok(channel) => channel,
                Err(ended) if ended.unread.is_empty() => return Poll::Ready(Err(ended.error())),
                Err(ended) => {
                    ended.unread.read_into(buf);
                    return Poll::Ready(Ok(()));
                }
            };
            if !channel.unread.is_empty() {
                channel.unread.read_into(buf);
                return Poll::Ready(Ok(()));
            }
            if channel.closed {
                return Poll::Ready(Ok(()));
            }
            if channel.sizes.is_none() {
                return Poll::Ready(Err(Channel::not_ready()));
            }
            if !channel.received.is_empty() {
                match channel.open()? {
                    Opened::Data => continue,
                    Opened::Renegotiate => {
                        this.start(Channel::renegotiate);
                        continue;
                    }
                    Opened::Closed => {
                        channel.closed = true;
                        continue;
                    }
                    Opened::Incomplete => {}
                }
            }
            let n = ready!(channel.received.poll_read_from(&mut *channel.io, cx))?;
            if n == 0 {
                channel.end_of_connection()?;
            }
        }
    }
}

impl AsyncWrite for OsCredSspStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let channel =
            ready!(this.poll_channel(Direction::Write, cx)).map_err(|ended| ended.error())?;
        let Some(sizes) = channel.sizes else {
            return Poll::Ready(Err(Channel::not_ready()));
        };
        ready!(channel.poll_write_sealed(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(sizes.cbMaximumMessage as usize);
        channel.seal(&buf[..n], &sizes)?;
        if let Poll::Ready(Err(e)) = channel.poll_write_sealed(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let channel =
            ready!(this.poll_channel(Direction::Write, cx)).map_err(|ended| ended.error())?;
        ready!(channel.poll_write_sealed(cx))?;
        Pin::new(&mut channel.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.closing {
            if let State::Exchanging(exchange) = &this.state {
                exchange.abandon.notify_one();
            }
            ready!(this.poll_channel(Direction::Write, cx)).map_err(|ended| ended.error())?;
            this.closing = true;
            this.start(|channel, _| channel.close());
        }
        let channel =
            ready!(this.poll_channel(Direction::Write, cx)).map_err(|ended| ended.error())?;
        Pin::new(&mut channel.io).poll_shutdown(cx)
    }
}

/// The credentials handle and, once the first call made one, the context handle.
struct Handles {
    credential: SecHandle,
    context: Option<SecHandle>,
    request: u32,
}

impl Drop for Handles {
    fn drop(&mut self) {
        // SAFETY: each handle was returned by a successful call and is released exactly once,
        // here.
        unsafe {
            if let Some(context) = &self.context {
                DeleteSecurityContext(context);
            }
            FreeCredentialsHandle(&self.credential);
        }
    }
}

/// One `InitializeSecurityContextW` call's status and output token.
struct Step {
    status: HRESULT,
    token: Vec<u8>,
    consumed: usize,
}

const FIRST_CALL_REPEATS: usize = 3;

/// Windows can answer a connect's first `InitializeSecurityContextW` call
/// `SEC_E_INTERNAL_ERROR` where connects start together before the package was used since the
/// machine started; the same call made again has succeeded (#794).
fn first_call(mut call: impl FnMut() -> io::Result<Step>) -> io::Result<Step> {
    let mut step = call()?;
    for _ in 0..FIRST_CALL_REPEATS {
        if step.status != SEC_E_INTERNAL_ERROR {
            break;
        }
        step = call()?;
    }
    Ok(step)
}

impl Handles {
    fn acquire(
        host: &str,
        credentials: &Credentials,
        credential: OsCredential,
        restricted_admin: bool,
    ) -> Result<Self, ConnectFailure> {
        // Asked not to delegate, the package signs in as the Windows user where none is saved.
        if restricted_admin && credential == OsCredential::Saved && !holds_saved_password(host) {
            return Err(ConnectFailure::Nla {
                reason: format!(
                    "Windows Credential Manager holds no domain-password credential for {}",
                    credssp_spn(host)
                ),
                status: None,
            });
        }
        let mut identity = match credential {
            OsCredential::Password => Some(Identity::new(credentials)),
            OsCredential::Saved => None,
        };
        let mut identity_w = identity.as_mut().map(Identity::raw).transpose()?;
        let identity_w = identity_w.as_mut().map_or(ptr::null_mut(), ptr::from_mut);
        let mut versions = TLS_PARAMETERS {
            grbitDisabledProtocols: !(SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT),
            ..Default::default()
        };
        let mut tls = SCH_CREDENTIALS {
            dwVersion: SCH_CREDENTIALS_VERSION,
            dwFlags: SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS,
            cTlsParameters: 1,
            pTlsParameters: &raw mut versions,
            ..Default::default()
        };
        // SAFETY: `tls`, the `versions` it points at and the identity outlive the call.
        let mut acquired = unsafe { acquire_handle((&raw mut tls).cast(), identity_w) };
        if matches!(acquired, Err(SEC_E_UNKNOWN_CREDENTIALS)) {
            let mut tls = SCHANNEL_CRED {
                dwVersion: SCHANNEL_CRED_VERSION,
                grbitEnabledProtocols: SP_PROT_TLS1_2_CLIENT,
                dwFlags: SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS,
                ..Default::default()
            };
            // SAFETY: `tls` and the identity outlive the call.
            acquired = unsafe { acquire_handle((&raw mut tls).cast(), identity_w) };
        }
        drop(identity);
        let credential = acquired.map_err(|status| ConnectFailure::Nla {
            reason: format!(
                "the OS CredSSP package refused the credentials: {}",
                hresult(status)
            ),
            status: None,
        })?;
        Ok(Self {
            credential,
            context: None,
            request: if restricted_admin {
                REQUEST
            } else {
                REQUEST | ISC_REQ_DELEGATE
            },
        })
    }

    fn initialize(&mut self, target: &[u16], input: &mut [u8]) -> io::Result<Step> {
        if self.context.is_some() {
            return self.initialize_once(target, input);
        }
        first_call(|| self.initialize_once(target, input))
    }

    /// One call. The package takes all of `input`, or all but the `SECBUFFER_EXTRA` tail;
    /// nothing when it needs more (`SEC_E_INCOMPLETE_MESSAGE`).
    fn initialize_once(&mut self, target: &[u16], input: &mut [u8]) -> io::Result<Step> {
        let mut inputs = [
            SecBuffer {
                cbBuffer: len_u32(input.len())?,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: input.as_mut_ptr().cast(),
            },
            empty_buffer(),
        ];
        let input_desc = descriptor(&mut inputs);
        let mut outputs = [SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: ptr::null_mut(),
        }];
        let mut output_desc = descriptor(&mut outputs);
        let mut context = self.context.unwrap_or_default();
        let mut attributes = 0u32;
        let mut expiry = 0i64;
        // SAFETY: the credential and context handles are live; `target` is NUL-terminated;
        // the descriptors point at buffers that outlive the call; the package allocates the
        // output token (ISC_REQ_ALLOCATE_MEMORY), freed below.
        let status = unsafe {
            InitializeSecurityContextW(
                &self.credential,
                self.context.as_ref().map_or(ptr::null(), ptr::from_ref),
                target.as_ptr(),
                self.request,
                0,
                0,
                if input.is_empty() {
                    ptr::null()
                } else {
                    &input_desc
                },
                0,
                &mut context,
                &mut output_desc,
                &mut attributes,
                &mut expiry,
            )
        };
        if status >= 0 || self.context.is_some() {
            self.context = Some(context);
        }
        let mut token = Vec::new();
        let out = &outputs[0];
        if !out.pvBuffer.is_null() {
            // SAFETY: the package filled the output buffer and gave its length.
            token.extend_from_slice(unsafe { buffer_bytes(out) });
            // SAFETY: the package allocated it; it is freed once.
            unsafe { FreeContextBuffer(out.pvBuffer) };
        }
        let kept = if status == SEC_E_INCOMPLETE_MESSAGE {
            input.len()
        } else if inputs[1].BufferType == SECBUFFER_EXTRA {
            inputs[1].cbBuffer as usize
        } else {
            0
        };
        Ok(Step {
            status,
            token,
            consumed: input.len().saturating_sub(kept),
        })
    }

    fn close(&mut self, target: &[u16]) -> io::Result<Vec<u8>> {
        let context = self.context.ok_or_else(Channel::not_ready)?;
        let mut control = SCHANNEL_SHUTDOWN;
        let mut buffers = [SecBuffer {
            #[expect(clippy::cast_possible_truncation, reason = "the four bytes of a u32")]
            cbBuffer: size_of_val(&control) as u32,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: (&raw mut control).cast(),
        }];
        let message = descriptor(&mut buffers);
        // SAFETY: `context` is live; `message` points at one buffer that covers `control`, and
        // both outlive the call.
        let status = unsafe { ApplyControlToken(&context, &message) };
        if status != SEC_E_OK {
            return Err(io::Error::other(format!(
                "ApplyControlToken failed: {}",
                hresult(status)
            )));
        }
        let step = self.initialize(target, &mut [])?;
        match step.status {
            SEC_E_OK | SEC_I_CONTEXT_EXPIRED => Ok(step.token),
            status => Err(io::Error::other(format!(
                "the OS CredSSP package made no close_notify: {}",
                hresult(status)
            ))),
        }
    }

    /// The server's certificate chain, DER, leaf first, once the TLS part has read it; `None`
    /// before.
    fn remote_chain(&self) -> Option<Vec<Vec<u8>>> {
        let context = self.context?;
        let mut leaf: *mut CERT_CONTEXT = ptr::null_mut();
        // SAFETY: `context` is live; the attribute writes one certificate context pointer.
        let status = unsafe {
            QueryContextAttributesW(
                &context,
                SECPKG_ATTR_REMOTE_CERT_CONTEXT,
                (&raw mut leaf).cast::<c_void>(),
            )
        };
        if status != SEC_E_OK || leaf.is_null() {
            return None;
        }
        // SAFETY: `leaf` is a certificate context the query returned, freed at the end.
        let (der, store) = unsafe {
            let leaf = &*leaf;
            (
                std::slice::from_raw_parts(leaf.pbCertEncoded, leaf.cbCertEncoded as usize)
                    .to_vec(),
                leaf.hCertStore,
            )
        };
        let mut chain = vec![der];
        if !store.is_null() {
            let mut previous: *const CERT_CONTEXT = ptr::null();
            loop {
                // SAFETY: `store` is the leaf's store, alive while the leaf is; each call frees
                // the context it is passed and the last returns null.
                let next = unsafe { CertEnumCertificatesInStore(store, previous) };
                if next.is_null() {
                    break;
                }
                // SAFETY: `next` is a live certificate context from the store.
                let der = unsafe {
                    std::slice::from_raw_parts(
                        (*next).pbCertEncoded,
                        (*next).cbCertEncoded as usize,
                    )
                };
                if der != chain[0].as_slice() {
                    chain.push(der.to_vec());
                }
                previous = next;
            }
        }
        // SAFETY: the query handed over one reference to the leaf; it is released once.
        unsafe { CertFreeCertificateContext(leaf) };
        Some(chain)
    }

    fn stream_sizes(&self) -> io::Result<SecPkgContext_StreamSizes> {
        let context = self.context.ok_or_else(Channel::not_ready)?;
        let mut sizes = SecPkgContext_StreamSizes::default();
        // SAFETY: `context` is live; the attribute fills a `SecPkgContext_StreamSizes`.
        let status = unsafe {
            QueryContextAttributesW(
                &context,
                SECPKG_ATTR_STREAM_SIZES,
                (&raw mut sizes).cast::<c_void>(),
            )
        };
        if status != SEC_E_OK {
            return Err(io::Error::other(format!(
                "the OS CredSSP package reported no record sizes: {}",
                hresult(status)
            )));
        }
        Ok(sizes)
    }
}

/// Whether Credential Manager holds a password credential the `CREDSSP` package takes for `host`,
/// which it looks for under the SPN and under the host's own name.
fn holds_saved_password(host: &str) -> bool {
    [credssp_spn(host).as_str(), host]
        .into_iter()
        .any(|target| finds_saved_password(target, host))
}

fn finds_saved_password(target: &str, host: &str) -> bool {
    let mut target = wide(target);
    let mut server = wide(host);
    let mut password_type = CRED_TYPE_DOMAIN_PASSWORD;
    let wanted = CREDENTIAL_TARGET_INFORMATIONW {
        TargetName: target.as_mut_ptr(),
        DnsServerName: server.as_mut_ptr(),
        CredTypeCount: 1,
        CredTypes: &raw mut password_type,
        ..Default::default()
    };
    let mut count = 0u32;
    let mut found: *mut *mut CREDENTIALW = ptr::null_mut();
    // SAFETY: `wanted` and the buffers it points at outlive the call.
    if unsafe { CredReadDomainCredentialsW(&wanted, 0, &mut count, &mut found) } == 0 {
        return false;
    }
    // SAFETY: the call succeeded, so `found` points at `count` credentials, each with a
    // NUL-terminated target name. They are one block, freed once, after the last read.
    unsafe {
        let named = std::slice::from_raw_parts(found, count as usize)
            .iter()
            .any(|credential| !names_every_server((**credential).TargetName));
        CredFree(found.cast());
        named
    }
}

/// Whether `target` is `*` or `*Session`, which match every server, and not a `*.domain`.
///
/// # Safety
///
/// `target` points at a NUL-terminated string.
pub(crate) unsafe fn names_every_server(target: *const u16) -> bool {
    // SAFETY: the second unit is read only where the first is not the NUL.
    unsafe { *target == u16::from(b'*') && *target.add(1) != u16::from(b'.') }
}

/// A credentials handle of the `CREDSSP` package for the Schannel credential `tls` and the
/// password credential `identity`, null for the saved one.
///
/// # Safety
///
/// `tls` points at a `SCH_CREDENTIALS` or a `SCHANNEL_CRED` and `identity` is null or points at
/// an identity; both, and all they point at, stay alive for the call.
unsafe fn acquire_handle(
    tls: *mut c_void,
    identity: *mut SEC_WINNT_AUTH_IDENTITY_W,
) -> Result<SecHandle, HRESULT> {
    let auth = CREDSSP_CRED {
        Type: CredsspSubmitBufferBoth,
        pSchannelCred: tls,
        pSpnegoCred: identity.cast(),
    };
    let package = wide("CREDSSP");
    let mut handle = SecHandle::default();
    let mut expiry = 0i64;
    // SAFETY: `tls` and `identity` are the caller's contract; every other pointer is to a local
    // that outlives the call.
    let status = unsafe {
        AcquireCredentialsHandleW(
            ptr::null(),
            package.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            ptr::null(),
            (&raw const auth).cast::<c_void>(),
            None,
            ptr::null(),
            &mut handle,
            &mut expiry,
        )
    };
    if status == SEC_E_OK {
        Ok(handle)
    } else {
        Err(status)
    }
}

/// The password credential handed to the package, as NUL-terminated UTF-16 copies that are zeroed
/// when this drops. Each is built at its final capacity, so no reallocation leaves a copy behind.
struct Identity {
    user: Zeroizing<Vec<u16>>,
    domain: Zeroizing<Vec<u16>>,
    password: Zeroizing<Vec<u16>>,
}

impl Identity {
    /// `DOMAIN\\user` in `username` with no separate domain is split, since the package
    /// takes the two apart; a `user@domain` name goes as it is, with no domain.
    fn new(credentials: &Credentials) -> Self {
        let (domain, user) = match (&credentials.domain, credentials.username.split_once('\\')) {
            (Some(domain), _) => (domain.as_str(), credentials.username.as_str()),
            (None, Some((domain, user))) => (domain, user),
            (None, None) => ("", credentials.username.as_str()),
        };
        Self {
            user: utf16(user),
            domain: utf16(domain),
            password: utf16(&credentials.password),
        }
    }

    /// The package takes a null pointer as a field that was not given, and signs in as the
    /// Windows user where that is the user name, so an empty field is a pointer to its NUL.
    fn raw(&mut self) -> io::Result<SEC_WINNT_AUTH_IDENTITY_W> {
        let field = |s: &mut Zeroizing<Vec<u16>>| -> io::Result<(*mut u16, u32)> {
            Ok((s.as_mut_ptr(), len_u32(s.len() - 1)?))
        };
        let (user, user_len) = field(&mut self.user)?;
        let (domain, domain_len) = field(&mut self.domain)?;
        let (password, password_len) = field(&mut self.password)?;
        Ok(SEC_WINNT_AUTH_IDENTITY_W {
            User: user,
            UserLength: user_len,
            Domain: domain,
            DomainLength: domain_len,
            Password: password,
            PasswordLength: password_len,
            Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
        })
    }
}

fn utf16(s: &str) -> Zeroizing<Vec<u16>> {
    let mut units = Zeroizing::new(Vec::with_capacity(s.len() + 1));
    units.extend(s.encode_utf16());
    units.push(0);
    units
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn descriptor(buffers: &mut [SecBuffer]) -> SecBufferDesc {
    SecBufferDesc {
        ulVersion: SECBUFFER_VERSION,
        #[expect(
            clippy::cast_possible_truncation,
            reason = "every caller passes an array of at most four"
        )]
        cBuffers: buffers.len() as u32,
        pBuffers: buffers.as_mut_ptr(),
    }
}

fn empty_buffer() -> SecBuffer {
    SecBuffer {
        cbBuffer: 0,
        BufferType: SECBUFFER_EMPTY,
        pvBuffer: ptr::null_mut(),
    }
}

/// The bytes `buffer` describes.
///
/// # Safety
///
/// `buffer` points at `cbBuffer` readable bytes that stay alive and unchanged for the returned
/// borrow.
unsafe fn buffer_bytes(buffer: &SecBuffer) -> &[u8] {
    if buffer.pvBuffer.is_null() || buffer.cbBuffer == 0 {
        return &[];
    }
    // SAFETY: the caller's contract.
    unsafe { std::slice::from_raw_parts(buffer.pvBuffer.cast::<u8>(), buffer.cbBuffer as usize) }
}

fn first_record(bytes: &[u8]) -> Option<usize> {
    let len = bytes.get(3..5)?;
    let record = 5 + usize::from(u16::from_be_bytes([len[0], len[1]]));
    (bytes.len() >= record).then_some(record)
}

fn before_application_data(records: &[u8]) -> usize {
    let mut at = 0;
    while records.get(at) != Some(&APPLICATION_DATA) {
        let Some(record) = first_record(&records[at..]) else {
            return records.len();
        };
        at += record;
    }
    at
}

fn len_u32(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| io::Error::other("a TLS buffer over 4 GiB"))
}

fn hresult(status: HRESULT) -> String {
    format!("{:#010X}", status as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last_step_and_calls_made(answers: &[HRESULT]) -> (Step, usize) {
        let mut calls = 0;
        let step = first_call(|| {
            let status = answers[calls];
            calls += 1;
            Ok(Step {
                status,
                token: vec![calls as u8],
                consumed: 0,
            })
        });
        (step.unwrap(), calls)
    }

    #[test]
    fn a_first_call_that_hits_the_internal_error_is_made_again_and_its_answer_stands() {
        let (step, calls) =
            last_step_and_calls_made(&[SEC_E_INTERNAL_ERROR, SEC_I_CONTINUE_NEEDED]);
        assert_eq!((step.status, calls), (SEC_I_CONTINUE_NEEDED, 2));
        assert_eq!(step.token, [2]);
    }

    #[test]
    fn a_first_call_that_keeps_hitting_the_internal_error_ends_with_it_after_four_calls() {
        let mut answers = [SEC_E_INTERNAL_ERROR; 5];
        answers[4] = SEC_I_CONTINUE_NEEDED;
        let (step, calls) = last_step_and_calls_made(&answers);
        assert_eq!((step.status, calls), (SEC_E_INTERNAL_ERROR, 4));
    }

    #[test]
    fn a_first_call_that_fails_with_another_status_is_not_made_again() {
        for status in [SEC_E_UNKNOWN_CREDENTIALS, SEC_E_INCOMPLETE_MESSAGE] {
            let (step, calls) = last_step_and_calls_made(&[status, SEC_I_CONTINUE_NEEDED]);
            assert_eq!((step.status, calls), (status, 1));
        }
    }

    #[test]
    fn a_first_call_that_succeeds_is_not_made_again() {
        let (step, calls) =
            last_step_and_calls_made(&[SEC_I_CONTINUE_NEEDED, SEC_E_INTERNAL_ERROR]);
        assert_eq!((step.status, calls), (SEC_I_CONTINUE_NEEDED, 1));
    }
}
