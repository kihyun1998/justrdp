//! `justrdp-security` — the legacy RDP cryptography, depending on nothing but `justrdp-pdu`
//! and `zeroize`. It holds no socket and no runtime.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/kihyun1998/justrdp/master/logo/icons/justrdp-icon-light-128.png",
    html_favicon_url = "https://raw.githubusercontent.com/kihyun1998/justrdp/master/logo/favicon/favicon-32.png"
)]
#![cfg_attr(not(test), warn(clippy::cast_possible_truncation))]

#[cfg(test)]
#[path = "../../justrdp-pdu/src/freed_blocks.rs"]
mod freed_blocks;
pub mod license_crypto;
pub mod standard;
