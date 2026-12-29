//! Typed disconnect classification (issue #42) — make every session end
//! attributable. The session machine records the server's last word ([`ServerDisconnectCause`])
//! as it arrives; when the transport closes, the adapter surfaces a single
//! [`DisconnectReason`] as the session's terminal value, and [`DisconnectClass`] tells the
//! host how to react (re-auth, notify, auto-reconnect, give up).

use justrdp_pdu::errinfo::{ErrorInfo, ProtocolIndependentCode};

/// What the server said before the session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerDisconnectCause {
    /// A Set Error Info PDU (MS-RDPBCGR 2.2.5.1.1) — the specific attribution.
    ErrorInfo(ErrorInfo),
    /// An MCS Disconnect Provider Ultimatum (T.125) — the generic farewell, used when no
    /// Error Info arrived (the specific code outranks it when both are present).
    ProviderUltimatum {
        /// The T.125 reason (`justrdp_pdu::mcs::RN_*`).
        reason: u8,
    },
    /// An X.224 Disconnect Request TPDU (X.224 13.5) — the transport-layer farewell, used when
    /// neither Error Info nor an MCS ultimatum arrived (both outrank it).
    DisconnectRequest {
        /// The X.224 `REASON` octet, as the server sent it.
        reason: u8,
    },
}

/// Why the session ended — the session's terminal value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// The server attributed the end before closing: clean and explainable.
    ServerDisconnected(ServerDisconnectCause),
    /// The RD Gateway closed the Gateway Channel with a non-zero status (`[MS-TSGU]` 2.2.10.23,
    /// `HTTP_CLOSE_PACKET`) and the server attributed nothing before it.
    GatewayClosed {
        /// The close packet's `statusCode`, an HRESULT, as the gateway sent it.
        status: u32,
    },
    /// The host gave no input and made no request for the RD Gateway's idle timeout, and the client
    /// ended the connection, as `[MS-TSGU]` 3.5.2.1 has it do. What it sent on a channel meanwhile,
    /// a file being copied included, does not count. The server attributed nothing before it.
    GatewayIdleTimeout {
        /// The timeout the gateway set, in minutes.
        minutes: u32,
    },
    /// The transport ended (EOF or a broken connection) with no server-supplied reason, no
    /// RD Gateway close status and no RD Gateway idle timeout.
    UnexpectedDisconnect,
    /// The server redirected the client to another server, which the session gave the host first
    /// ([`SessionOutput::Redirected`](crate::SessionOutput::Redirected)).
    Redirected,
    /// The host ended the session locally (cancellation) — not a disconnect at all.
    LocalClosed,
}

/// The host-reaction bucket for a disconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectClass {
    /// Credentials must be re-entered (re-auth flow).
    AuthFail,
    /// A licensing problem — notify an administrator.
    LicenseFail,
    /// A session limit elapsed — auto-reconnect eligible.
    Timeout,
    /// Access denied — non-recoverable without administrative change.
    PermissionDeny,
    /// The remote graphics stack failed — degradation / retry may help.
    GraphicsFail,
    /// The user ended or disconnected their own session — expected, nothing to repair.
    UserLogoff,
    /// No finer classification available.
    Unknown,
}

impl DisconnectReason {
    /// The host-reaction bucket for this reason — a pure mapping; the detailed cause stays
    /// available for finer-grained handling.
    pub fn class(&self) -> DisconnectClass {
        match self {
            DisconnectReason::ServerDisconnected(ServerDisconnectCause::ErrorInfo(info)) => {
                classify(*info)
            }
            DisconnectReason::ServerDisconnected(ServerDisconnectCause::ProviderUltimatum {
                reason,
            }) => classify_ultimatum(*reason),
            DisconnectReason::ServerDisconnected(ServerDisconnectCause::DisconnectRequest {
                ..
            })
            | DisconnectReason::GatewayClosed { .. }
            | DisconnectReason::UnexpectedDisconnect
            | DisconnectReason::Redirected
            | DisconnectReason::LocalClosed => DisconnectClass::Unknown,
            DisconnectReason::GatewayIdleTimeout { .. } => DisconnectClass::Timeout,
        }
    }
}

/// Classify an MCS Disconnect Provider Ultimatum by its T.125 `reason` into a host-reaction
/// bucket (pure). This is the reason-less path — when a Set Error Info PDU is also present its
/// specific code outranks the ultimatum (`session.rs`), so this only decides the generic farewell.
///
/// Only `RN_USER_REQUESTED` (3) carries a reaction: the user asked to disconnect their own session,
/// so — like the Set-Error-Info `LogoffByUser`/`RpcInitiatedDisconnectByUser` codes (#119) — it is a
/// [`DisconnectClass::UserLogoff`]. Every other reason (domain-disconnected, provider-initiated,
/// token/channel purged) and any out-of-enumeration value describes an infrastructure event with no
/// host reaction, so it stays [`DisconnectClass::Unknown`]. Reason value from FreeRDP `mcs.c`
/// (`rn-user-requested = 3`) / IronRDP (`DisconnectReason::UserRequested = 3`) — issue #149.
fn classify_ultimatum(reason: u8) -> DisconnectClass {
    match reason {
        justrdp_pdu::mcs::RN_USER_REQUESTED => DisconnectClass::UserLogoff,
        _ => DisconnectClass::Unknown,
    }
}

/// Classify one Error Info code into its host-reaction bucket (pure).
pub fn classify(info: ErrorInfo) -> DisconnectClass {
    use ProtocolIndependentCode as Pi;
    match info {
        ErrorInfo::ProtocolIndependent(code) => match code {
            // Ends originating in the *user's own session* (MS-RDPBCGR 2.2.5.1.1): a user logoff
            // (LogoffByUser) or a disconnect from a tool in their session (RpcInitiatedDisconnectByUser,
            // e.g. `tsdiscon`). Their own choice — expected, nothing to repair. The "another session"
            // pair — RpcInitiatedDisconnect (0x01) and RpcInitiatedLogoff (0x02), both admin-initiated
            // *from another session* — is a different case and stays Unknown below (#119).
            Pi::LogoffByUser | Pi::RpcInitiatedDisconnectByUser => DisconnectClass::UserLogoff,
            Pi::IdleTimeout | Pi::LogonTimeout => DisconnectClass::Timeout,
            Pi::ServerFreshCredentialsRequired => DisconnectClass::AuthFail,
            Pi::ServerDeniedConnection | Pi::ServerInsufficientPrivileges => {
                DisconnectClass::PermissionDeny
            }
            Pi::CloseStackOnDriverNotReady
            | Pi::CloseStackOnDriverFailure
            | Pi::CloseStackOnDriverIfaceFailure
            | Pi::ServerDwmCrash => DisconnectClass::GraphicsFail,
            // Administrative disconnects, displacement by another connection, server-side
            // crashes/OOM: real causes, but none of the seven buckets fits a *reaction* —
            // hosts read the typed cause itself for these.
            Pi::RpcInitiatedDisconnect
            | Pi::RpcInitiatedLogoff
            | Pi::DisconnectedByOtherConnection
            | Pi::OutOfMemory
            | Pi::ServerWinlogonCrash
            | Pi::ServerCsrssCrash
            | Pi::ServerShutdown
            | Pi::ServerReboot => DisconnectClass::Unknown,
        },
        ErrorInfo::Licensing(_) => DisconnectClass::LicenseFail,
        ErrorInfo::ConnectionBroker(_) | ErrorInfo::RdpSpecific(_) | ErrorInfo::Other(_) => {
            DisconnectClass::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use justrdp_pdu::errinfo::{ConnectionBrokerCode, LicensingCode};

    #[test]
    fn representative_codes_classify_into_their_buckets() {
        // One representative per bucket, per the issue's acceptance list.
        for (code, class) in [
            (0x0000_000Cu32, DisconnectClass::UserLogoff), // LogoffByUser
            (0x0000_000B, DisconnectClass::UserLogoff), // RpcInitiatedDisconnectByUser (tsdiscon)
            (0x0000_0001, DisconnectClass::Unknown), // RpcInitiatedDisconnect (admin, another session)
            (0x0000_0002, DisconnectClass::Unknown), // RpcInitiatedLogoff (admin, another session) — spec-sibling of 0x01
            (0x0000_0003, DisconnectClass::Timeout), // IdleTimeout
            (0x0000_0004, DisconnectClass::Timeout), // LogonTimeout
            (0x0000_000A, DisconnectClass::AuthFail), // FreshCredentialsRequired
            (0x0000_0007, DisconnectClass::PermissionDeny), // ServerDeniedConnection
            (0x0000_0010, DisconnectClass::GraphicsFail), // ServerDwmCrash
            (0x0000_0102, DisconnectClass::LicenseFail), // NoLicense
            (0x0000_10E7, DisconnectClass::Unknown), // CapabilitySetTooSmall (RDP band)
            (0xDEAD_BEEF, DisconnectClass::Unknown), // uncatalogued
        ] {
            assert_eq!(
                classify(ErrorInfo::from_u32(code)),
                class,
                "code {code:#010x}"
            );
        }
        // Category-level checks: every licensing code is LicenseFail; broker codes carry no
        // reaction of their own.
        assert_eq!(
            classify(ErrorInfo::Licensing(LicensingCode::NoRemoteConnections)),
            DisconnectClass::LicenseFail
        );
        assert_eq!(
            classify(ErrorInfo::ConnectionBroker(
                ConnectionBrokerCode::DestinationNotFound
            )),
            DisconnectClass::Unknown
        );
    }

    #[test]
    fn a_server_shutdown_or_reboot_picks_no_bucket() {
        for code in [
            ProtocolIndependentCode::ServerShutdown,
            ProtocolIndependentCode::ServerReboot,
        ] {
            assert_eq!(
                classify(ErrorInfo::ProtocolIndependent(code)),
                DisconnectClass::Unknown,
                "{code:?}"
            );
        }
    }

    #[test]
    fn reasons_expose_their_bucket() {
        let reason = DisconnectReason::ServerDisconnected(ServerDisconnectCause::ErrorInfo(
            ErrorInfo::from_u32(0x0000_000C),
        ));
        assert_eq!(reason.class(), DisconnectClass::UserLogoff);
        assert_eq!(
            DisconnectReason::UnexpectedDisconnect.class(),
            DisconnectClass::Unknown
        );
    }

    /// #622: a gateway's close status is reported as sent; no HRESULT picks a bucket.
    #[test]
    fn a_gateway_close_is_unknown_whatever_its_status() {
        for status in [0x8007_59F8u32, 0x8007_05B4, 0x0000_0001, u32::MAX] {
            assert_eq!(
                DisconnectReason::GatewayClosed { status }.class(),
                DisconnectClass::Unknown,
                "status {status:#010x}"
            );
        }
    }

    #[test]
    fn a_gateway_idle_timeout_is_a_timeout_like_the_servers_own() {
        assert_eq!(
            DisconnectReason::GatewayIdleTimeout { minutes: 30 }.class(),
            DisconnectClass::Timeout
        );
    }

    #[test]
    fn user_requested_ultimatum_is_userlogoff_others_unknown() {
        use justrdp_pdu::mcs::{
            RN_CHANNEL_PURGED, RN_DOMAIN_DISCONNECTED, RN_PROVIDER_INITIATED, RN_TOKEN_PURGED,
            RN_USER_REQUESTED,
        };
        let ult = |reason| {
            DisconnectReason::ServerDisconnected(ServerDisconnectCause::ProviderUltimatum {
                reason,
            })
            .class()
        };
        // The one ultimatum reason that carries a host reaction: the user asked to disconnect (#149,
        // sibling of #119's Set-Error-Info side). Cross-checked against FreeRDP (rn-user-requested = 3)
        // and IronRDP (DisconnectReason::UserRequested = 3).
        assert_eq!(ult(RN_USER_REQUESTED), DisconnectClass::UserLogoff);
        // Every other T.125 reason — including out-of-enumeration values — has no reaction.
        for reason in [
            RN_DOMAIN_DISCONNECTED,
            RN_PROVIDER_INITIATED,
            RN_TOKEN_PURGED,
            RN_CHANNEL_PURGED,
            0x7F, // out of the T.125 enumeration, preserved verbatim on decode
        ] {
            assert_eq!(ult(reason), DisconnectClass::Unknown, "reason {reason}");
        }
    }

    #[test]
    fn an_x224_disconnect_request_carries_no_reaction() {
        // Every REASON value, the X.224 13.5.3 enumeration and the rest alike.
        for reason in 0..=u8::MAX {
            assert_eq!(
                DisconnectReason::ServerDisconnected(ServerDisconnectCause::DisconnectRequest {
                    reason
                })
                .class(),
                DisconnectClass::Unknown,
                "reason {reason:#x}"
            );
        }
    }
}
