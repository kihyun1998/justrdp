//! The session the replayed captures were taken in, shared by the `real_server_*` tests.

use justrdp::{SessionConfig, SessionStateMachine};
use justrdp_pdu::{capability, gcc};

/// A 1280×800 desktop with the default capability sets, as `adjust` leaves it.
pub fn machine(adjust: impl FnOnce(&mut SessionConfig)) -> SessionStateMachine {
    let core = gcc::ClientCoreData {
        desktop_width: 1280,
        desktop_height: 800,
        ..Default::default()
    };
    let mut config = SessionConfig {
        user_channel_id: 1007,
        io_channel_id: 1003,
        share_id: 0x0001_03EA,
        desktop_size: (1280, 800),
        capabilities: capability::default_client_capabilities(&core),
        server: justrdp::ServerAnnouncement {
            input_flags: capability::INPUT_FLAG_SCANCODES,
            ..Default::default()
        },
        drdynvc_channel_id: None,
        message_channel_id: None,
        bandwidth_measuring: false,
        static_channels: Vec::new(),
        dynamic_channels: Vec::new(),
        egfx: Default::default(),
        persistent_bitmaps: Vec::new(),
    };
    adjust(&mut config);
    SessionStateMachine::new(config, Vec::new()).expect("1280x800 is within MAX_DESKTOP_DIM")
}
