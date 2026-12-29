//! Server Redirection for the host (`[MS-RDPBCGR]` 2.2.13, 3.2.5.13): the server asked the client to
//! connect to another server. The core reports what it was told and ends the connection; whether,
//! where and as whom to connect again is the host's.

use crate::connect::ConnectConfig;
use crate::gateway::GatewayConfig;
use justrdp_pdu::DecodeError;
use justrdp_pdu::client_info::SEC_REDIRECTION_PKT;
use justrdp_pdu::gcc::{ClientClusterData, ClusterFlags};
pub use justrdp_pdu::server_redirection::{
    RedirectionFlags, RedirectionPassword, ServerRedirection,
};

/// How many redirections in a row a [`RedirectionChain`] follows unless the host says otherwise.
pub const DEFAULT_REDIRECTION_LIMIT: u32 = 4;

/// Counts the redirections that follow one another from the host's first connection to its desktop,
/// and builds the configuration of each next connection. Start a new chain once a session was
/// reached and the user worked in it.
///
/// ```
/// # use justrdp::ConnectConfig;
/// # use justrdp::server_redirection::{RedirectionChain, RedirectionRefused, ServerRedirection};
/// # fn next(config: ConnectConfig, redirection: &ServerRedirection)
/// #     -> Result<ConnectConfig, RedirectionRefused> {
/// let mut chain = RedirectionChain::new();
/// // For each redirection the server answers a connection with:
/// let next_config = chain.next_config(config, redirection)?;
/// # Ok(next_config)
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectionChain {
    followed: u32,
    limit: u32,
}

impl Default for RedirectionChain {
    fn default() -> Self {
        Self::new()
    }
}

impl RedirectionChain {
    /// A chain that follows [`DEFAULT_REDIRECTION_LIMIT`] redirections.
    pub fn new() -> Self {
        Self::with_limit(DEFAULT_REDIRECTION_LIMIT)
    }

    /// A chain that follows `limit` redirections; 0 follows none.
    pub fn with_limit(limit: u32) -> Self {
        Self { followed: 0, limit }
    }

    /// The redirections followed so far.
    pub fn followed(&self) -> u32 {
        self.followed
    }

    /// The configuration of the connection `redirection` asks for, from `config`, the one of the
    /// connection it ended.
    ///
    /// Past the limit there is none, and there is none where the server sent a
    /// [`ServerRedirection::tsv_url`] other than the `tsv://` [`ConnectConfig::routing_token`] in
    /// `config`: `[MS-RDPBCGR]` 2.2.13.1 has the client disconnect then. A token of another kind, or
    /// none, is compared with nothing. Being sent to the same server twice is no error.
    ///
    /// Four things change (3.2.5.13.1):
    ///
    /// - [`ConnectConfig::routing_token`] is the server's `LoadBalanceInfo`, or `None` when it sent
    ///   none.
    /// - [`ConnectConfig::cluster`] asks for the server's `SessionID`. A `SessionID` of 0 names no
    ///   session, so a session id an earlier redirection asked for is taken out; the host's own
    ///   request for session 0, the administrative session, stays.
    /// - The user name and the domain in [`ConnectConfig::client_info`] are the ones
    ///   [`ServerRedirection::next_account`] gives.
    /// - The auto-reconnect cookie in it is taken out: it resumes a session on the server that issued
    ///   it.
    ///
    /// Everything else goes to the next server as `config` has it. What must be new for every
    /// connection is the host's to renew, here as on any connect: [`crate::LicenseConfig::entropy`]
    /// and the client random in [`ConnectConfig::standard_security`]. The server's password is in
    /// no field: a host that wants to sign in with it hands it to the adapter.
    pub fn next_config(
        &mut self,
        config: ConnectConfig,
        redirection: &ServerRedirection,
    ) -> Result<ConnectConfig, RedirectionRefused> {
        if self.followed >= self.limit {
            return Err(RedirectionRefused::LimitReached { limit: self.limit });
        }
        if !tsv_url_is_the_token(
            redirection.tsv_url.as_deref(),
            config.routing_token.as_deref(),
        ) {
            return Err(RedirectionRefused::TsvUrlMismatch);
        }
        self.followed += 1;
        let mut client_info = config.client_info;
        client_info.reconnect_cookie = None;
        (client_info.username, client_info.domain) =
            redirection.next_account(&client_info.username, &client_info.domain);
        Ok(ConnectConfig {
            routing_token: redirection.load_balance_info.clone(),
            cluster: cluster_for(config.cluster, redirection.session_id),
            client_info,
            ..config
        })
    }
}

fn tsv_url_is_the_token(tsv_url: Option<&[u8]>, routing_token: Option<&[u8]>) -> bool {
    let (Some(tsv_url), Some(token)) = (tsv_url, routing_token) else {
        return true;
    };
    let token = token.strip_suffix(b"\r\n").unwrap_or(token);
    if !token.starts_with(b"tsv://") {
        return true;
    }
    let (units, _odd_byte) = tsv_url.as_chunks::<2>();
    let units = units.iter().copied().map(u16::from_le_bytes);
    char::decode_utf16(units.take_while(|&unit| unit != 0))
        .collect::<Result<String, _>>()
        .is_ok_and(|url| url.as_bytes() == token)
}

fn sent(field: &Option<String>) -> Option<&str> {
    field.as_deref().filter(|text| !text.is_empty())
}

fn cluster_for(asked: Option<ClientClusterData>, session_id: u32) -> Option<ClientClusterData> {
    const SESSION_ID_VALID: u32 = ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID.bits();
    if session_id == 0 {
        return asked.map(|cluster| match cluster.redirected_session_id {
            0 => cluster,
            _ => ClientClusterData {
                flags: ClusterFlags::from_bits(cluster.flags.bits() & !SESSION_ID_VALID),
                redirected_session_id: 0,
            },
        });
    }
    let flags = asked.unwrap_or_default().flags.bits() | SESSION_ID_VALID;
    Some(ClientClusterData {
        flags: ClusterFlags::from_bits(flags),
        redirected_session_id: session_id,
    })
}

/// Why [`RedirectionChain::next_config`] built no configuration. The connection is over either way,
/// and the chain has not counted the redirection as followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectionRefused {
    /// The chain has followed as many redirections as its limit allows.
    LimitReached {
        /// The limit.
        limit: u32,
    },
    /// The server's `TsvUrl` is not the `tsv://` routing token the client connected with, and
    /// `[MS-RDPBCGR]` 2.2.13.1 has the client disconnect then.
    TsvUrlMismatch,
}

impl core::fmt::Display for RedirectionRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LimitReached { limit } => write!(
                f,
                "the server redirected the client more than {limit} times in a row"
            ),
            Self::TsvUrlMismatch => f.write_str(
                "the server redirected the client with a TsvUrl other than its routing token",
            ),
        }
    }
}

impl core::error::Error for RedirectionRefused {}

/// Where a [`RedirectionTarget`]'s address comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectionTargetSource {
    /// `TargetNetAddress` or `TargetNetAddresses`.
    NetAddress,
    /// `TargetFQDN`.
    Fqdn,
    /// `TargetNetBiosName`.
    NetbiosName,
    /// The server the host connected to first.
    Original,
}

/// One place a redirected client can connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectionTarget {
    /// The IP address or host name to dial, or to ask an RD Gateway for. The packet names no port, so
    /// the port is the host's.
    pub address: String,
    /// The name to check the server's certificate and the sign-in against: for a target the packet
    /// names, its `TargetFQDN`, else its `TargetNetBiosName`, else `address` itself.
    pub server_name: String,
    /// Where `address` comes from.
    pub source: RedirectionTargetSource,
}

/// Every place `redirection` lets the client connect to, in the order to try them, never empty.
/// Trying them, and in another order where the host knows better, is the host's.
///
/// - The addresses come first, in the server's order, then the fully qualified name, then the NetBIOS
///   name.
/// - With a routing token the original server, `original_address` checked as
///   `original_server_name`, is there too, since a load balancer in front of the target may be what
///   reads the token. It is the first when the packet names no address, and the last when it does.
/// - Without a token the original server is there only when the packet names no other.
pub fn targets(
    redirection: &ServerRedirection,
    original_address: &str,
    original_server_name: &str,
) -> Vec<RedirectionTarget> {
    let in_order = addresses(redirection).chain(names(redirection));
    listed(
        redirection,
        in_order,
        original_address,
        original_server_name,
    )
}

/// Every place an RD Gateway can be asked for after `redirection`, in the order to ask, never empty:
/// the [`targets`], with the names before the addresses. `original_host` is the first tunnel's
/// [`GatewayConfig::target_host`].
///
/// The gateway resolves the name and holds it against its own policy, not the client. Each target
/// takes a tunnel of its own, with [`GatewayConfig::redirected`]. One the gateway refuses or cannot reach
/// fails in [`crate::gateway::STAGE_CHANNEL_CREATE`]; ask for the next one then. Where nothing answers at
/// a target, the gateway may take longer to say so than the host waits for that stage.
pub fn gateway_targets(
    redirection: &ServerRedirection,
    original_host: &str,
    original_server_name: &str,
) -> Vec<RedirectionTarget> {
    let in_order = names(redirection).chain(addresses(redirection));
    listed(redirection, in_order, original_host, original_server_name)
}

fn addresses(
    redirection: &ServerRedirection,
) -> impl Iterator<Item = (&str, RedirectionTargetSource)> {
    sent(&redirection.target_net_address)
        .into_iter()
        .chain(redirection.target_net_addresses.iter().map(String::as_str))
        .filter(|address| !address.is_empty())
        .map(|address| (address, RedirectionTargetSource::NetAddress))
}

fn names(redirection: &ServerRedirection) -> impl Iterator<Item = (&str, RedirectionTargetSource)> {
    let fqdn = sent(&redirection.target_fqdn);
    let netbios_name = sent(&redirection.target_netbios_name);
    [
        fqdn.map(|name| (name, RedirectionTargetSource::Fqdn)),
        netbios_name.map(|name| (name, RedirectionTargetSource::NetbiosName)),
    ]
    .into_iter()
    .flatten()
}

fn listed<'a>(
    redirection: &ServerRedirection,
    in_order: impl Iterator<Item = (&'a str, RedirectionTargetSource)>,
    original_address: &str,
    original_server_name: &str,
) -> Vec<RedirectionTarget> {
    let best_name = names(redirection).next().map(|(name, _)| name);
    let mut targets: Vec<RedirectionTarget> = Vec::new();
    for (address, source) in in_order {
        if targets.iter().all(|listed| listed.address != address) {
            targets.push(RedirectionTarget {
                address: address.to_string(),
                server_name: best_name.unwrap_or(address).to_string(),
                source,
            });
        }
    }
    let original = RedirectionTarget {
        address: original_address.to_string(),
        server_name: original_server_name.to_string(),
        source: RedirectionTargetSource::Original,
    };
    let has_token = redirection
        .load_balance_info
        .as_ref()
        .is_some_and(|token| !token.is_empty());
    let names_an_address = addresses(redirection).next().is_some();
    if targets.is_empty() || (has_token && names_an_address) {
        targets.push(original);
    } else if has_token {
        targets.insert(0, original);
    }
    targets
}

impl GatewayConfig {
    /// The configuration of the tunnel to `target`, one of [`gateway_targets`], from the one of the
    /// tunnel the redirected connection used. Only [`GatewayConfig::target_host`] changes: the packet
    /// names no port, so the port stays too.
    ///
    /// The name is the redirecting server's and goes in as it was sent. One that holds a control
    /// character is refused when the tunnel is opened, before anything is dialed
    /// ([`crate::gateway::GatewayConfigError`]). The configuration holds no cookie, account or password:
    /// the gateway asks for them again.
    pub fn redirected(&self, target: &RedirectionTarget) -> Self {
        Self {
            target_host: target.address.clone(),
            ..self.clone()
        }
    }
}

pub(crate) fn read(
    leg: &'static str,
    security_flags: u16,
    user_data: &[u8],
) -> Result<Option<Box<ServerRedirection>>, DecodeError> {
    let redirection = if security_flags & SEC_REDIRECTION_PKT != 0 {
        Some(ServerRedirection::decode(user_data)?)
    } else {
        ServerRedirection::decode_enhanced(user_data)?
    };
    if let Some(redirection) = &redirection {
        tracing::info!(
            target: "rdp_server_redirection",
            leg,
            session_id = redirection.session_id,
            flags = format_args!("{:#010x}", redirection.flags.bits()),
            "Server Redirection"
        );
    }
    Ok(redirection.map(Box::new))
}

pub(crate) fn redirects(redirection: &ServerRedirection) -> bool {
    !redirection.flags.contains(RedirectionFlags::NO_REDIRECT)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::tests::config;
    use justrdp_pdu::session_info::ServerAutoReconnect;
    use zeroize::Zeroizing;

    const REDIRECTABLE: ClusterFlags = ClusterFlags::from_bits(0x15);
    const REDIRECTABLE_TO_A_SESSION: ClusterFlags = ClusterFlags::from_bits(0x17);

    fn cluster(flags: ClusterFlags, redirected_session_id: u32) -> Option<ClientClusterData> {
        Some(ClientClusterData {
            flags,
            redirected_session_id,
        })
    }

    fn next(config: &ConnectConfig, redirection: &ServerRedirection) -> ConnectConfig {
        RedirectionChain::new()
            .next_config(config.clone(), redirection)
            .unwrap()
    }

    #[test]
    fn the_client_info_names_the_same_account_as_the_sign_in() {
        let next = |own: (&str, &str), user_name: Option<&str>, domain: Option<&str>| {
            let mut config = config();
            config.client_info.username = own.0.to_string();
            config.client_info.domain = own.1.to_string();
            let redirection = ServerRedirection {
                user_name: user_name.map(str::to_string),
                domain: domain.map(str::to_string),
                ..ServerRedirection::default()
            };
            let sent = next(&config, &redirection).client_info;
            (sent.username, sent.domain)
        };
        let row = |user_name: &str, domain: &str| (user_name.to_string(), domain.to_string());
        let own = ("rdptest", "WORKGROUP");
        assert_eq!(next(own, Some(""), Some("")), row("rdptest", "WORKGROUP"));
        assert_eq!(next(own, Some("alice"), None), row("alice", "WORKGROUP"));
        for name in ["CORP\\alice", "alice@corp.example.test"] {
            for sent_domain in [None, Some(""), Some("CORP"), Some("OTHER")] {
                assert_eq!(
                    next(own, Some(name), sent_domain),
                    row(name, ""),
                    "{name} with {sent_domain:?}"
                );
            }
        }
        let qualified = ("LAB\\rdptest", "");
        assert_eq!(next(qualified, None, None), row("LAB\\rdptest", ""));
        assert_eq!(next(qualified, None, Some("CORP")), row("rdptest", "CORP"));
        assert_eq!(next(qualified, Some("alice"), None), row("alice", "LAB"));
    }

    #[test]
    fn the_next_configuration_carries_what_the_server_sent_and_keeps_the_rest() {
        let config = ConnectConfig {
            correlation_id: Some([7; 16]),
            cluster: cluster(REDIRECTABLE, 0),
            ..config()
        };
        let redirection = ServerRedirection {
            session_id: 7,
            load_balance_info: Some(b"Cookie: msts=1.2.3\r\n".to_vec()),
            user_name: Some("alice".to_string()),
            domain: Some("CORP".to_string()),
            ..ServerRedirection::default()
        };
        let mut expected = ConnectConfig {
            routing_token: Some(b"Cookie: msts=1.2.3\r\n".to_vec()),
            cluster: cluster(REDIRECTABLE_TO_A_SESSION, 7),
            ..config.clone()
        };
        expected.client_info.username = "alice".to_string();
        expected.client_info.domain = "CORP".to_string();
        let next = next(&config, &redirection);
        assert_eq!(next, expected);
        assert_eq!(crate::advertise::check(&next), Ok(()));
    }

    #[test]
    fn a_user_name_or_domain_the_server_left_out_or_empty_stays_the_hosts() {
        let config = config();
        let names = |user_name: Option<&str>, domain: Option<&str>| {
            let info = next(
                &config,
                &ServerRedirection {
                    user_name: user_name.map(str::to_string),
                    domain: domain.map(str::to_string),
                    ..ServerRedirection::default()
                },
            )
            .client_info;
            (info.username, info.domain)
        };
        let expect = |user: &str, domain: &str| (user.to_string(), domain.to_string());
        assert_eq!(names(None, None), expect("sm-user", "WORKGROUP"));
        assert_eq!(names(Some(""), Some("")), expect("sm-user", "WORKGROUP"));
        assert_eq!(names(Some("alice"), None), expect("alice", "WORKGROUP"));
        assert_eq!(names(None, Some("CORP")), expect("sm-user", "CORP"));
    }

    #[test]
    fn a_token_an_earlier_redirection_left_is_not_sent_again() {
        let config = ConnectConfig {
            routing_token: Some(b"Cookie: msts=1.2.3\r\n".to_vec()),
            ..config()
        };
        assert_eq!(
            next(&config, &ServerRedirection::default()).routing_token,
            None
        );
    }

    #[test]
    fn a_reconnect_cookie_is_not_sent_to_the_next_server() {
        let mut config = config();
        config.client_info.reconnect_cookie = Some(ServerAutoReconnect {
            version: 1,
            logon_id: 7,
            random_bits: Box::new(Zeroizing::new([0x5A; 16])),
        });
        let mut expected = config.clone();
        expected.client_info.reconnect_cookie = None;
        assert_eq!(next(&config, &ServerRedirection::default()), expected);
    }

    #[test]
    fn a_tsv_url_other_than_the_token_the_client_used_is_refused() {
        let utf16 =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        const TOKEN: &str = "tsv://MS Terminal Services Plugin.1.Sessions";
        let refuses = |token: Option<&str>, tsv_url: Option<Vec<u8>>| {
            let config = ConnectConfig {
                routing_token: token.map(|token| token.as_bytes().to_vec()),
                ..config()
            };
            let redirection = ServerRedirection {
                tsv_url,
                ..ServerRedirection::default()
            };
            let mut chain = RedirectionChain::new();
            let answer = chain.next_config(config, &redirection);
            assert_eq!(chain.followed(), u32::from(answer.is_ok()));
            if let Err(refused) = &answer {
                assert_eq!(*refused, RedirectionRefused::TsvUrlMismatch);
            }
            answer.is_err()
        };
        let ended = format!("{TOKEN}\r\n");
        for token in [TOKEN, &ended] {
            for same in [
                TOKEN.to_string(),
                format!("{TOKEN}\0"),
                format!("{TOKEN}\0more"),
            ] {
                assert!(!refuses(Some(token), Some(utf16(&same))), "{same:?}");
            }
            for other in [
                "",
                "tsv://MS Terminal Services Plugin.1.Other",
                "tsv://MS Terminal Services Plugin.1.sessions",
                "tsv://MS Terminal Services Plugin.1.Session",
                "tsv://MS Terminal Services Plugin.1.Sessions2",
                "tsv://MS Terminal Services Plugin.1.Sessions\r\n",
            ] {
                assert!(refuses(Some(token), Some(utf16(other))), "{other:?}");
            }
            assert!(refuses(Some(token), Some(TOKEN.as_bytes().to_vec())));
            assert!(!refuses(Some(token), None), "the server sent none");
        }
        let unpaired: Vec<u8> = [utf16("tsv://"), vec![0x00, 0xD8]].concat();
        assert!(refuses(Some("tsv://\u{FFFD}"), Some(unpaired)));
        for token in [None, Some("Cookie: msts=1.2.3\r\n"), Some("TSV://x")] {
            assert!(
                !refuses(token, Some(utf16("Cookie: mstshash=alice"))),
                "{token:?} is no tsv:// token"
            );
        }
    }

    #[test]
    fn a_refused_tsv_url_leaves_the_limit_as_it_was() {
        let config = ConnectConfig {
            routing_token: Some(b"tsv://x".to_vec()),
            ..config()
        };
        let mismatch = ServerRedirection {
            tsv_url: Some(Vec::new()),
            ..ServerRedirection::default()
        };
        let mut chain = RedirectionChain::with_limit(1);
        assert_eq!(
            chain.next_config(config.clone(), &mismatch),
            Err(RedirectionRefused::TsvUrlMismatch)
        );
        assert!(
            chain
                .next_config(config.clone(), &ServerRedirection::default())
                .is_ok()
        );
        assert_eq!(
            chain.next_config(config, &mismatch),
            Err(RedirectionRefused::LimitReached { limit: 1 })
        );
    }

    #[test]
    fn the_session_asked_for_is_the_servers_or_none() {
        const SESSION_ONLY: ClusterFlags = ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID;
        let administrative = cluster(REDIRECTABLE_TO_A_SESSION, 0);
        for (before, session_id, after) in [
            (None, 7, cluster(SESSION_ONLY, 7)),
            (None, 0, None),
            (administrative, 7, cluster(REDIRECTABLE_TO_A_SESSION, 7)),
            (administrative, 0, administrative),
            (
                cluster(REDIRECTABLE_TO_A_SESSION, 5),
                0,
                cluster(REDIRECTABLE, 0),
            ),
            (cluster(REDIRECTABLE, 0), 0, cluster(REDIRECTABLE, 0)),
        ] {
            let config = ConnectConfig {
                cluster: before,
                ..config()
            };
            let redirection = ServerRedirection {
                session_id,
                ..ServerRedirection::default()
            };
            assert_eq!(
                next(&config, &redirection).cluster,
                after,
                "{before:?} sent to session {session_id}"
            );
        }
    }

    #[test]
    fn a_chain_ends_past_its_limit() {
        let follows = |mut chain: RedirectionChain, limit: u32| {
            let same_server = ServerRedirection {
                target_net_address: Some("10.0.0.1".to_string()),
                ..ServerRedirection::default()
            };
            for followed in 0..limit {
                assert_eq!(chain.followed(), followed);
                assert!(chain.next_config(config(), &same_server).is_ok());
            }
            for _ in 0..2 {
                assert_eq!(
                    chain.next_config(config(), &same_server),
                    Err(RedirectionRefused::LimitReached { limit })
                );
                assert_eq!(chain.followed(), limit);
            }
        };
        follows(RedirectionChain::new(), 4);
        follows(RedirectionChain::default(), 4);
        follows(RedirectionChain::with_limit(0), 0);
        follows(RedirectionChain::with_limit(6), 6);
    }

    fn listed(redirection: &ServerRedirection) -> Vec<(String, String, RedirectionTargetSource)> {
        targets(redirection, "10.9.9.9", "farm.example.test")
            .into_iter()
            .map(|target| (target.address, target.server_name, target.source))
            .collect()
    }

    fn row(
        address: &str,
        server_name: &str,
        source: RedirectionTargetSource,
    ) -> (String, String, RedirectionTargetSource) {
        (address.to_string(), server_name.to_string(), source)
    }

    #[test]
    fn every_address_the_server_sent_is_a_target_in_order() {
        use RedirectionTargetSource::{Fqdn, NetAddress, NetbiosName, Original};
        let mut redirection = ServerRedirection {
            target_net_address: Some("10.0.0.2".to_string()),
            target_net_addresses: ["10.0.0.1", "10.0.0.2", "", "fe80::1"]
                .map(str::to_string)
                .to_vec(),
            target_fqdn: Some("host.example.test".to_string()),
            target_netbios_name: Some("HOST".to_string()),
            ..ServerRedirection::default()
        };
        let named = vec![
            row("10.0.0.2", "host.example.test", NetAddress),
            row("10.0.0.1", "host.example.test", NetAddress),
            row("fe80::1", "host.example.test", NetAddress),
            row("host.example.test", "host.example.test", Fqdn),
            row("HOST", "host.example.test", NetbiosName),
        ];
        let original = row("10.9.9.9", "farm.example.test", Original);
        assert_eq!(listed(&redirection), named);

        redirection.load_balance_info = Some(Vec::new());
        assert_eq!(listed(&redirection), named, "an empty token is none");

        redirection.load_balance_info = Some(b"token".to_vec());
        assert_eq!(
            listed(&redirection),
            [&named[..], std::slice::from_ref(&original)].concat(),
            "a token and an address: the original server last"
        );

        redirection.target_net_address = None;
        redirection.target_net_addresses = Vec::new();
        assert_eq!(
            listed(&redirection),
            [&[original][..], &named[3..]].concat(),
            "a token and no address: the original server first"
        );
    }

    #[test]
    fn a_gateway_is_asked_for_the_names_before_the_addresses() {
        use RedirectionTargetSource::{Fqdn, NetAddress, NetbiosName, Original};
        let asked = |redirection: &ServerRedirection| -> Vec<_> {
            gateway_targets(redirection, "farm", "farm.example.test")
                .into_iter()
                .map(|target| (target.address, target.server_name, target.source))
                .collect()
        };
        let mut redirection = ServerRedirection {
            target_net_address: Some("10.0.0.2".to_string()),
            target_net_addresses: ["10.0.0.1", "10.0.0.2"].map(str::to_string).to_vec(),
            target_fqdn: Some("host.example.test".to_string()),
            target_netbios_name: Some("HOST".to_string()),
            ..ServerRedirection::default()
        };
        let named = vec![
            row("host.example.test", "host.example.test", Fqdn),
            row("HOST", "host.example.test", NetbiosName),
            row("10.0.0.2", "host.example.test", NetAddress),
            row("10.0.0.1", "host.example.test", NetAddress),
        ];
        let original = row("farm", "farm.example.test", Original);
        assert_eq!(asked(&redirection), named);

        redirection.load_balance_info = Some(b"token".to_vec());
        assert_eq!(
            asked(&redirection),
            [&named[..], std::slice::from_ref(&original)].concat(),
            "a token and an address: the original server last"
        );

        redirection.target_net_address = None;
        redirection.target_net_addresses = Vec::new();
        assert_eq!(
            asked(&redirection),
            [std::slice::from_ref(&original), &named[..2]].concat(),
            "a token and no address: the original server first"
        );
        assert_eq!(asked(&ServerRedirection::default()), [original]);
    }

    #[test]
    fn a_name_sent_as_an_address_too_keeps_its_place_before_a_gateway() {
        use RedirectionTargetSource::{Fqdn, NetAddress, NetbiosName, Original};
        let host = "host.example.test";
        let mut redirection = ServerRedirection {
            target_net_address: Some(host.to_string()),
            target_net_addresses: vec!["10.0.0.1".to_string()],
            target_fqdn: Some(host.to_string()),
            target_netbios_name: Some("HOST".to_string()),
            load_balance_info: Some(b"token".to_vec()),
            ..ServerRedirection::default()
        };
        let asked = |redirection: &ServerRedirection| -> Vec<_> {
            gateway_targets(redirection, "farm", "farm")
                .into_iter()
                .map(|target| (target.address, target.server_name, target.source))
                .collect()
        };
        let all = [
            row(host, host, Fqdn),
            row("HOST", host, NetbiosName),
            row("10.0.0.1", host, NetAddress),
            row("farm", "farm", Original),
        ];
        assert_eq!(asked(&redirection), all);

        redirection.target_net_addresses = Vec::new();
        assert_eq!(
            asked(&redirection),
            [&all[..2], &all[3..]].concat(),
            "an address was sent, so the original server stays last"
        );
    }

    #[test]
    fn the_next_tunnel_asks_for_the_target_and_keeps_the_rest() {
        let first = GatewayConfig {
            target_host: "farm".to_string(),
            target_port: 3390,
            client_name: "pc".to_string(),
            takes_reauthentication: true,
        };
        let redirection = ServerRedirection {
            target_net_address: Some("10.0.0.2".to_string()),
            target_fqdn: Some("host.example.test".to_string()),
            ..ServerRedirection::default()
        };
        let target = &gateway_targets(&redirection, "farm", "farm")[0];
        let GatewayConfig {
            target_host,
            target_port,
            client_name,
            takes_reauthentication,
        } = first.redirected(target);
        assert_eq!(target_host, "host.example.test");
        assert_eq!(target_port, 3390);
        assert_eq!(client_name, "pc");
        assert!(takes_reauthentication);
    }

    #[test]
    fn a_target_is_checked_against_the_best_name_the_server_sent() {
        use RedirectionTargetSource::{NetAddress, NetbiosName, Original};
        let mut redirection = ServerRedirection {
            target_net_address: Some("10.0.0.2".to_string()),
            target_fqdn: Some(String::new()),
            target_netbios_name: Some("HOST".to_string()),
            ..ServerRedirection::default()
        };
        assert_eq!(
            listed(&redirection),
            [
                row("10.0.0.2", "HOST", NetAddress),
                row("HOST", "HOST", NetbiosName),
            ]
        );
        redirection.target_netbios_name = None;
        assert_eq!(
            listed(&redirection),
            [row("10.0.0.2", "10.0.0.2", NetAddress)]
        );
        redirection.target_net_address = None;
        let original = [row("10.9.9.9", "farm.example.test", Original)];
        assert_eq!(listed(&redirection), original, "nothing sent");
        redirection.load_balance_info = Some(Vec::new());
        assert_eq!(listed(&redirection), original, "an empty token is none");
    }
}
