//! `justrdp-pdu` — RDP wire-format PDUs, encoded and decoded **sans-IO**.
//!
//! TPKT / X.224 / MCS / GCC / capability sets / fast-path / … : bytes in, typed PDUs out (and
//! back). No sockets, no async — this crate is pure (de)serialization so the `justrdp` core can
//! drive it from any runtime and tests can feed it captured bytes.
//!
//! See ADR-0001 (sans-IO state machine core).

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/kihyun1998/justrdp/master/logo/icons/justrdp-icon-light-128.png",
    html_favicon_url = "https://raw.githubusercontent.com/kihyun1998/justrdp/master/logo/favicon/favicon-32.png"
)]
#![cfg_attr(not(test), warn(clippy::cast_possible_truncation))]

pub mod audin;
pub mod autodetect;
pub mod ber;
pub mod capability;
mod cbor;
pub mod client_info;
pub mod cliprdr;
pub mod cursor;
pub mod displaycontrol;
pub mod dvc;
pub mod egfx;
pub mod errinfo;
pub mod error;
pub mod fastpath;
pub mod finalization;
#[cfg(test)]
mod freed_blocks;
pub mod gcc;
pub mod heartbeat;
pub mod input;
pub mod license;
pub mod location;
#[cfg(test)]
mod logon_extended_body;
pub mod mcs;
pub mod monitor_layout;
pub mod nego;
pub mod orders;
pub mod output_control;
pub mod per;
pub mod pointer;
pub mod rdpdr;
pub mod rdpexps;
pub mod rdpsnd;
pub mod rdstls;
#[cfg(test)]
mod redirection_packet;
pub mod rfx;
pub mod server_redirection;
pub mod session_info;
pub mod share;
pub mod sound;
pub mod surface_commands;
pub mod svc;
#[cfg(test)]
mod test_hex;
pub mod tpkt;
pub mod tsgu;
pub mod update;
pub mod webauthn;
pub mod x224;

pub use error::{DecodeError, EncodeError};
