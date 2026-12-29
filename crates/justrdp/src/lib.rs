//! `justrdp` — a from-scratch, **sans-IO** RDP client library.
//!
//! The connect and session logic are pure state machines (bytes in → actions / bytes out); a
//! per-runtime adapter (`justrdp-tokio`) drives the socket and supplies the frame-update sink. The
//! *drive loop* itself is a few dozen lines — a match over [`connect::Action`] — and the rest of
//! the adapter is what deliberately does not belong in a sans-IO core: the TLS handshake, the
//! CredSSP token loop, per-stage timeouts and the session runners. This split keeps the core
//! testable offline, portable across runtimes, and host-agnostic.
//!
//! See ADR-0001 (sans-IO core), ADR-0002 (own the RDP protocol; depend on `rustls` + `sspi`),
//! and ADR-0003 (phased codecs).

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/kihyun1998/justrdp/master/logo/icons/justrdp-icon-light-128.png",
    html_favicon_url = "https://raw.githubusercontent.com/kihyun1998/justrdp/master/logo/favicon/favicon-32.png"
)]
#![cfg_attr(not(test), warn(clippy::cast_possible_truncation))]

pub mod advertise;
pub mod audin;
mod auto_reconnect;
pub mod bulk;
pub mod cliprdr;
pub mod connect;
pub mod cursor;
mod device_names;
pub mod disconnect;
mod dvc;
mod egfx;
pub mod framebuffer;
pub mod gateway;
pub mod input;
pub mod location;
mod message_channel;
pub mod monitor;
mod orders;
pub mod rdpdr;
pub mod rdpexps;
pub mod rdpsnd;
mod receive_buffer;
mod secret_bytes;
pub mod server_redirection;
pub mod session;
mod svc;
pub mod tls;
pub mod webauthn;

pub use advertise::ConnectConfigError;
pub use connect::{
    Action, ActivationResult, ClientCoreConfig, ClientInfoConfig, ConnectConfig, ConnectError,
    ConnectStateMachine, Event, EventKind, LicenseConfig, LicenseEntropy, McsConnectResult,
    StaticChannel,
};
pub use cursor::{CursorEvent, CursorImage};
pub use device_names::DeviceNames;
pub use disconnect::{DisconnectClass, DisconnectReason, ServerDisconnectCause};
pub use egfx::{
    EgfxCacheMode, EgfxConfig, EgfxConfigError, EgfxFrameAcknowledgement, FrameAcknowledgeError,
};
pub use framebuffer::{FrameUpdate, Framebuffer};
pub use input::Scancode;
pub use justrdp_pdu::input::InputEvent;
pub use monitor::{
    Monitor, MonitorLayout, MonitorLayoutError, ResizeError, ServerMonitor, ServerMonitorLayout,
};
pub use orders::PersistentBitmap;
// `SessionOutput::KeyboardIndicators` carries this (issue #305), as for `SaveSessionInfo` below.
pub use justrdp_pdu::input::KeyboardIndicators;
// `SessionOutput::PlaySound` carries this (issue #354).
pub use justrdp_pdu::sound::PlaySound;
// `SessionOutput::SaveSessionInfo` carries these, so a host that matches on it must be able
// to name them without depending on `justrdp-pdu` itself (issue #304).
pub use justrdp_pdu::session_info::{
    LogonErrorNotification, LogonErrorsInfo, LogonInfo, LogonInfoExtended, SaveSessionInfo,
    ServerAutoReconnect,
};
// `SessionOutput::NetworkCharacteristics` carries this (issue #772).
pub use justrdp_pdu::autodetect::NetworkCharacteristicsResult;
// `SessionOutput::Heartbeat` carries this (issue #773).
pub use justrdp_pdu::heartbeat::Heartbeat;
// `ConnectError::RdstlsRefused` carries this (issue #821).
pub use justrdp_pdu::rdstls::RdstlsResultCode;
// `Monitor` carries these (issue #356).
pub use justrdp_pdu::displaycontrol::{DeviceScaleFactor, Orientation};
pub use server_redirection::{
    RedirectionChain, RedirectionFlags, RedirectionPassword, RedirectionRefused, RedirectionTarget,
    RedirectionTargetSource, ServerRedirection,
};
pub use session::{
    ChannelSendError, OutputControlError, ServerAnnouncement, SessionConfig, SessionError,
    SessionOutput, SessionStateMachine,
};

// The host dynamic channel seam's errors (ADR-0018).
pub use dvc::{CoreOwnedDynamicChannel, DynamicChannelError, DynamicChannelHandle};

/// The `fuzz/` lane's door into the EGFX graphics processor (#267) — **not host API**.
///
/// Compiled only under the `fuzzing` feature, which only `fuzz/` and the lint and doc gates
/// enable, so nothing here widens the published surface. `egfx` and `dvc` stay private modules; this
/// re-exports the two items a libFuzzer target needs to drive
/// [`GraphicsProcessor`](fuzzing::GraphicsProcessor) the way the manager does.
///
/// **Drive the pair, in the manager's order.** `DvcProcessor::process` and
/// `DvcProcessor::flush_frames` are one contract: `dvc::Drdynvc::on_svc_payload` propagates a
/// processor error with `?`, and `session.rs`'s flush runs *after* that — so a `flush_frames`
/// on a payload whose `process` returned `Err` is a sequence the live path cannot produce.
/// Two server-controlled `u32`s (a `MapSurfaceToOutput` origin) are reachable only through the
/// second call, which is why exposing `process` alone would leave them undriven.
///
/// **`#[doc(hidden)]` is load-bearing, not tidiness.** docs.rs builds with `--all-features`
/// by default and this crate carries no `[package.metadata.docs.rs]`, so without it the module
/// would render in published documentation as though it were API — which is the one thing the
/// feature exists to avoid. The paragraph above would then be advisory where it has to be
/// structural.
#[doc(hidden)]
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use crate::dvc::{DvcProcessor, ProcessorOutput};
    pub use crate::egfx::GraphicsProcessor;
}

#[cfg(test)]
#[path = "../../justrdp-pdu/src/freed_blocks.rs"]
mod freed_blocks;
#[cfg(test)]
#[path = "../../justrdp-pdu/src/logon_extended_body.rs"]
mod logon_extended_body;
#[cfg(test)]
#[path = "../../justrdp-pdu/src/redirection_packet.rs"]
mod redirection_packet;

/// Installs tracing-test's log capture as the global subscriber before the test harness starts
/// any test thread, so no callsite can be registered while it is half installed (#535).
#[cfg(test)]
mod log_capture {
    use std::sync::atomic::{AtomicBool, Ordering};

    static INSTALLED_BEFORE_MAIN: AtomicBool = AtomicBool::new(false);

    #[ctor::ctor(unsafe)]
    fn install() {
        tracing_test::internal::INITIALIZED.call_once(|| {
            let writer =
                tracing_test::internal::MockWriter::new(tracing_test::internal::global_buf());
            let subscriber = tracing_test::internal::get_subscriber(writer, "trace");
            if tracing::dispatcher::set_global_default(subscriber).is_ok() {
                INSTALLED_BEFORE_MAIN.store(true, Ordering::SeqCst);
            }
        });
    }

    #[test]
    fn the_log_capture_is_installed_before_main() {
        assert!(INSTALLED_BEFORE_MAIN.load(Ordering::SeqCst));
    }
}
