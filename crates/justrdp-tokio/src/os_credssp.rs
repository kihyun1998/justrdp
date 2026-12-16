//! NLA through the operating system's `CREDSSP` security package (secur32), on Windows, when
//! the host chooses [`NlaPath::OsCredSsp`](crate::NlaPath::OsCredSsp) (ADR-0023). The package
//! runs TLS (Schannel) and CredSSP; the adapter carries its records and applies the host's
//! [`TrustPolicy`](crate::TrustPolicy) to the certificate between the two.

use std::ffi::c_void;
use std::io;
use std::pin::Pin;
use std::ptr;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use windows_sys::Win32::Foundation::{
    SEC_E_INCOMPLETE_MESSAGE, SEC_E_OK, SEC_I_CONTEXT_EXPIRED, SEC_I_CONTINUE_NEEDED,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, DecryptMessage, DeleteSecurityContext, EncryptMessage,
    FreeContextBuffer, FreeCredentialsHandle, ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_CONFIDENTIALITY,
    ISC_REQ_DELEGATE, ISC_REQ_MANUAL_CRED_VALIDATION, ISC_REQ_STREAM, InitializeSecurityContextW,
    QueryContextAttributesW, SCH_CRED_MANUAL_CRED_VALIDATION, SCH_CRED_NO_DEFAULT_CREDS,
    SCHANNEL_CRED, SCHANNEL_CRED_VERSION, SECBUFFER_DATA, SECBUFFER_EMPTY, SECBUFFER_EXTRA,
    SECBUFFER_STREAM_HEADER, SECBUFFER_STREAM_TRAILER, SECBUFFER_TOKEN, SECBUFFER_VERSION,
    SECPKG_ATTR_REMOTE_CERT_CONTEXT, SECPKG_ATTR_STREAM_SIZES, SECPKG_CRED_OUTBOUND, SecBuffer,
    SecBufferDesc, SecPkgContext_StreamSizes,
};
use windows_sys::Win32::Security::Credentials::{CREDSSP_CRED, CredsspSubmitBufferBoth, SecHandle};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CertEnumCertificatesInStore, CertFreeCertificateContext,
};
use windows_sys::Win32::System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W};
use windows_sys::core::HRESULT;
use zeroize::Zeroizing;

use crate::{ConnectFailure, Credentials, OsCredential, credssp_spn, with_stage_timeout};

/// What the package's records travel over.
pub(crate) trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

/// `ISC_REQ_MUTUAL_AUTH` is left out: against the WS2019 VM it fails the exchange with
/// `SEC_E_MUTUAL_AUTH_FAILED` after the server's `pubKeyAuth` (ADR-0023).
const REQUEST: u32 = ISC_REQ_DELEGATE
    | ISC_REQ_CONFIDENTIALITY
    | ISC_REQ_ALLOCATE_MEMORY
    | ISC_REQ_STREAM
    | ISC_REQ_MANUAL_CRED_VALIDATION;

/// The most bytes one read from the wire takes.
const READ_CHUNK: usize = 16 * 1024;

/// The stream a connect on [`NlaPath::OsCredSsp`](crate::NlaPath::OsCredSsp) runs over once
/// NLA is done: TLS records the OS `CREDSSP` package seals (`EncryptMessage`) and opens
/// (`DecryptMessage`), on the socket to the server. It sends no TLS `close_notify` on shutdown.
pub struct OsCredSspStream {
    io: Box<dyn Wire>,
    /// `None` only while a call runs on a blocking-pool thread, or after one was abandoned.
    handles: Option<Handles>,
    target: Vec<u16>,
    /// Bytes read from `io` that the package has not consumed.
    received: Vec<u8>,
    /// The first CredSSP message, held from the end of the TLS part until NLA starts.
    held: Option<Vec<u8>>,
    /// The record sizes, read once NLA completes; `None` before.
    sizes: Option<SecPkgContext_StreamSizes>,
    /// Opened application data not yet read, and how much of it was read.
    opened: Vec<u8>,
    opened_at: usize,
    /// A sealed record not yet written, and how much of it was written.
    sealed: Vec<u8>,
    sealed_at: usize,
    /// The server closed the TLS session or the connection.
    closed: bool,
}

impl std::fmt::Debug for OsCredSspStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsCredSspStream")
            .field("nla_complete", &self.sizes.is_some())
            .field("closed", &self.closed)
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
    ) -> Result<(Self, Vec<Vec<u8>>), ConnectFailure> {
        let mut stream = Self {
            io,
            handles: Some(Handles::acquire(credentials, credential)?),
            target: wide(&credssp_spn(host)),
            received: Vec::new(),
            held: None,
            sizes: None,
            opened: Vec::new(),
            opened_at: 0,
            sealed: Vec::new(),
            sealed_at: 0,
            closed: false,
        };
        loop {
            let step = stream.initialize().await?;
            match step.status {
                SEC_E_INCOMPLETE_MESSAGE => stream.receive().await?,
                SEC_I_CONTINUE_NEEDED => {
                    if let Some(chain) = stream.handles()?.remote_chain() {
                        stream.held = Some(step.token);
                        return Ok((stream, chain));
                    }
                    stream.send(&step.token).await?;
                    if stream.received.is_empty() {
                        stream.receive().await?;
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

    /// One `InitializeSecurityContextW` call on a blocking-pool thread, the handles and the
    /// unconsumed input moving there and back. The package's call blocks, and in CredSSP it
    /// needs more stack than the thread polling a host's future may have left. Abandoned, the
    /// call still ends on that thread, which then releases the handles.
    async fn initialize(&mut self) -> io::Result<Step> {
        let handles = self.handles.take().ok_or_else(Self::not_ready)?;
        let target = self.target.clone();
        let input = std::mem::take(&mut self.received);
        let (handles, input, step) = tokio::task::spawn_blocking(move || {
            let (mut handles, mut input) = (handles, input);
            let step = handles.initialize(&target, &mut input);
            (handles, input, step)
        })
        .await
        .map_err(io::Error::other)?;
        self.handles = Some(handles);
        self.received = input;
        step
    }

    fn handles(&self) -> io::Result<&Handles> {
        self.handles.as_ref().ok_or_else(Self::not_ready)
    }

    async fn send(&mut self, token: &[u8]) -> io::Result<()> {
        if token.is_empty() {
            return Ok(());
        }
        self.io.write_all(token).await?;
        self.io.flush().await
    }

    async fn receive(&mut self) -> io::Result<()> {
        self.received.reserve(READ_CHUNK);
        let n = self.io.read_buf(&mut self.received).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the server closed the connection during the OS CredSSP exchange",
            ));
        }
        Ok(())
    }

    fn not_ready() -> io::Error {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "the OS CredSSP stream carries data only once NLA completed",
        )
    }

    /// Open the record at the front of `received` into `opened`.
    fn open(&mut self) -> io::Result<Opened> {
        let context = self.handles()?.context.ok_or_else(Self::not_ready)?;
        let mut buffers = [
            SecBuffer {
                cbBuffer: len_u32(self.received.len())?,
                BufferType: SECBUFFER_DATA,
                pvBuffer: self.received.as_mut_ptr().cast(),
            },
            empty_buffer(),
            empty_buffer(),
            empty_buffer(),
        ];
        let message = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 4,
            pBuffers: buffers.as_mut_ptr(),
        };
        // SAFETY: `context` is a live context handle owned by `self.handles`; `message` points
        // at four buffers that outlive the call, the first covering `received`, which the call
        // decrypts in place.
        let status = unsafe { DecryptMessage(&context, &message, 0, ptr::null_mut()) };
        match status {
            SEC_E_OK => {
                self.opened.clear();
                self.opened_at = 0;
                if let Some(data) = buffers.iter().find(|b| b.BufferType == SECBUFFER_DATA) {
                    // SAFETY: on success the DATA buffer points inside `received`, which is not
                    // touched until this copy is done.
                    let data = unsafe { buffer_bytes(data) };
                    self.opened.extend_from_slice(data);
                }
                let extra = buffers
                    .iter()
                    .find(|b| b.BufferType == SECBUFFER_EXTRA)
                    .map_or(0, |b| b.cbBuffer as usize);
                let consumed = self.received.len().saturating_sub(extra);
                self.received.drain(..consumed);
                Ok(Opened::Data)
            }
            SEC_E_INCOMPLETE_MESSAGE => Ok(Opened::Incomplete),
            SEC_I_CONTEXT_EXPIRED => Ok(Opened::Closed),
            status => Err(io::Error::other(format!(
                "DecryptMessage failed: {}",
                hresult(status)
            ))),
        }
    }

    /// Seal `data` into one record in `sealed`.
    fn seal(&mut self, data: &[u8], sizes: &SecPkgContext_StreamSizes) -> io::Result<()> {
        let context = self.handles()?.context.ok_or_else(Self::not_ready)?;
        let (header, trailer) = (sizes.cbHeader as usize, sizes.cbTrailer as usize);
        let mut record = vec![0u8; header + data.len() + trailer];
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
        let message = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 4,
            pBuffers: buffers.as_mut_ptr(),
        };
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
        self.sealed = record;
        self.sealed_at = 0;
        Ok(())
    }

    fn poll_write_sealed(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sealed_at < self.sealed.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.sealed[self.sealed_at..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sealed_at += n;
        }
        self.sealed.clear();
        self.sealed_at = 0;
        Poll::Ready(Ok(()))
    }
}

enum Opened {
    Data,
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
        if this.sizes.is_none() {
            return Poll::Ready(Err(Self::not_ready()));
        }
        loop {
            if this.opened_at < this.opened.len() {
                let n = buf.remaining().min(this.opened.len() - this.opened_at);
                buf.put_slice(&this.opened[this.opened_at..this.opened_at + n]);
                this.opened_at += n;
                return Poll::Ready(Ok(()));
            }
            if this.closed {
                return Poll::Ready(Ok(()));
            }
            if !this.received.is_empty() {
                match this.open()? {
                    Opened::Data => continue,
                    Opened::Closed => {
                        this.closed = true;
                        continue;
                    }
                    Opened::Incomplete => {}
                }
            }
            let start = this.received.len();
            this.received.resize(start + READ_CHUNK, 0);
            let mut read = ReadBuf::new(&mut this.received[start..]);
            let polled = Pin::new(&mut this.io).poll_read(cx, &mut read);
            let n = read.filled().len();
            this.received.truncate(start + n);
            ready!(polled)?;
            if n == 0 {
                if !this.received.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the connection closed inside a TLS record",
                    )));
                }
                this.closed = true;
                continue;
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
        let Some(sizes) = this.sizes else {
            return Poll::Ready(Err(Self::not_ready()));
        };
        ready!(this.poll_write_sealed(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(sizes.cbMaximumMessage as usize);
        this.seal(&buf[..n], &sizes)?;
        if let Poll::Ready(Err(e)) = this.poll_write_sealed(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_write_sealed(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_write_sealed(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// The credentials handle and, once the first call made one, the context handle.
struct Handles {
    credential: SecHandle,
    context: Option<SecHandle>,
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
}

impl Handles {
    fn acquire(
        credentials: &Credentials,
        credential: OsCredential,
    ) -> Result<Self, ConnectFailure> {
        let mut schannel = SCHANNEL_CRED {
            dwVersion: SCHANNEL_CRED_VERSION,
            dwFlags: SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS,
            ..Default::default()
        };
        let mut identity = match credential {
            OsCredential::Password => Some(Identity::new(credentials)),
            OsCredential::Saved => None,
        };
        let mut identity_w = identity.as_mut().map(Identity::raw).transpose()?;
        let auth = CREDSSP_CRED {
            Type: CredsspSubmitBufferBoth,
            pSchannelCred: (&raw mut schannel).cast::<c_void>(),
            pSpnegoCred: identity_w
                .as_mut()
                .map_or(ptr::null_mut(), |raw| ptr::from_mut(raw).cast::<c_void>()),
        };
        let package = wide("CREDSSP");
        let mut credential_handle = SecHandle::default();
        let mut expiry = 0i64;
        // SAFETY: every pointer is to a local that outlives the call; the identity's buffers
        // stay alive in `identity` until after it returns.
        let status = unsafe {
            AcquireCredentialsHandleW(
                ptr::null(),
                package.as_ptr(),
                SECPKG_CRED_OUTBOUND,
                ptr::null(),
                (&raw const auth).cast::<c_void>(),
                None,
                ptr::null(),
                &mut credential_handle,
                &mut expiry,
            )
        };
        drop(identity);
        if status != SEC_E_OK {
            return Err(ConnectFailure::Nla {
                reason: format!(
                    "the OS CredSSP package refused the credentials: {}",
                    hresult(status)
                ),
                status: None,
            });
        }
        Ok(Self {
            credential: credential_handle,
            context: None,
        })
    }

    /// One call, consuming what of `input` the package took: all of it, or all but the
    /// `SECBUFFER_EXTRA` tail; nothing when it needs more (`SEC_E_INCOMPLETE_MESSAGE`).
    fn initialize(&mut self, target: &[u16], input: &mut Vec<u8>) -> io::Result<Step> {
        let mut inputs = [
            SecBuffer {
                cbBuffer: len_u32(input.len())?,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: input.as_mut_ptr().cast(),
            },
            empty_buffer(),
        ];
        let input_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 2,
            pBuffers: inputs.as_mut_ptr(),
        };
        let mut outputs = [SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: ptr::null_mut(),
        }];
        let mut output_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: outputs.as_mut_ptr(),
        };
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
                REQUEST,
                0,
                0,
                if self.context.is_some() {
                    &input_desc
                } else {
                    ptr::null()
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
        if status != SEC_E_INCOMPLETE_MESSAGE {
            let extra = if inputs[1].BufferType == SECBUFFER_EXTRA {
                inputs[1].cbBuffer as usize
            } else {
                0
            };
            let consumed = input.len().saturating_sub(extra);
            input.drain(..consumed);
        }
        Ok(Step { status, token })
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

    fn stream_sizes(&self) -> Result<SecPkgContext_StreamSizes, ConnectFailure> {
        let context = self
            .context
            .ok_or_else(|| ConnectFailure::Io(OsCredSspStream::not_ready()))?;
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
            return Err(ConnectFailure::Io(io::Error::other(format!(
                "the OS CredSSP package reported no record sizes: {}",
                hresult(status)
            ))));
        }
        Ok(sizes)
    }
}

/// The password credential handed to the package, as UTF-16 copies that are zeroed when this
/// drops. Each is built at its final capacity, so no reallocation leaves a copy behind.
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

    fn raw(&mut self) -> io::Result<SEC_WINNT_AUTH_IDENTITY_W> {
        let field = |s: &mut Zeroizing<Vec<u16>>| -> io::Result<(*mut u16, u32)> {
            if s.is_empty() {
                Ok((ptr::null_mut(), 0))
            } else {
                Ok((s.as_mut_ptr(), len_u32(s.len())?))
            }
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
    let mut units = Zeroizing::new(Vec::with_capacity(s.len()));
    units.extend(s.encode_utf16());
    units
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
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

fn len_u32(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| io::Error::other("a TLS buffer over 4 GiB"))
}

fn hresult(status: HRESULT) -> String {
    format!("{:#010X}", status as u32)
}
