use crate::Credentials;
use justrdp::ServerRedirection;
use zeroize::Zeroizing;

impl Credentials {
    /// The credentials to sign in with at the server `redirection` names: the user name and the
    /// domain [`ServerRedirection::next_account`] gives, with `password`.
    ///
    /// This password is not carried over by itself, because another server is about to be given
    /// it: a host that trusts the target with it passes it again, and one that wants the password the
    /// server sent passes [`justrdp::RedirectionPassword::Text`]'s.
    pub fn redirected(&self, redirection: &ServerRedirection, password: Zeroizing<String>) -> Self {
        let own_domain = self.domain.as_deref().unwrap_or_default();
        let (username, domain) = redirection.next_account(&self.username, own_domain);
        Self {
            username,
            password,
            domain: Some(domain).filter(|domain| !domain.is_empty()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::freed_blocks::freed_holding;
    use crate::redirection_packet::{
        LOAD_BALANCE_INFO, PASSWORD, USERNAME, enhanced, packet, utf16,
    };
    use crate::tests::{
        clear_wire, confirm_frame, detecting_session, open_tunnel_to, relay_gateway, server_config,
        session_active_script, session_config_from, test_config,
    };
    use crate::{
        CancellationToken, ConnectFailure, ConnectOptions, ConnectOutcome, GatewayFailureKind,
        GatewayOptions, GatewaySignIn, ServerAddr, SessionEvent, TrustPolicy, connect_over_gateway,
        connect_with_options, generate_client_random, open_gateway, run_session,
        run_session_with_commands,
    };
    use justrdp::gateway::{GatewayConfig, GatewayConfigError, PaaCookie};
    use justrdp::server_redirection::{gateway_targets, targets};
    use justrdp::{
        ConnectConfig, DisconnectReason, RedirectionChain, RedirectionPassword, SessionStateMachine,
    };
    use justrdp_pdu::gcc::{ClientClusterData, ClusterFlags};
    use justrdp_pdu::nego::SecurityProtocol;
    use justrdp_pdu::server_redirection::RedirectionFlags;
    use justrdp_pdu::{client_info, gcc, mcs, tpkt, x224};
    use std::sync::Arc;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const TARGET_NET_ADDRESS: u32 = 0x0000_0001;
    const DOMAIN: u32 = 0x0000_0008;
    const TARGET_FQDN: u32 = 0x0000_0100;

    const TOKEN: &[u8] = b"Cookie: msts=3640205228.15629.0000\r\n";
    const SENT_PASSWORD: &str = "correct horse battery staple";

    fn credentials(username: &str, domain: Option<&str>) -> Credentials {
        Credentials {
            username: username.to_string(),
            password: Zeroizing::new("the first server's".to_string()),
            domain: domain.map(str::to_string),
        }
    }

    #[test]
    fn the_next_sign_in_takes_what_the_server_sent_and_the_password_the_host_passes() {
        let next = |own: Credentials, user_name: Option<&str>, domain: Option<&str>| {
            let redirection = ServerRedirection {
                user_name: user_name.map(str::to_string),
                domain: domain.map(str::to_string),
                ..ServerRedirection::default()
            };
            let next = own.redirected(&redirection, Zeroizing::new("passed again".to_string()));
            assert_eq!(*next.password, "passed again");
            (next.username, next.domain)
        };
        let row = |user: &str, domain: Option<&str>| (user.to_string(), domain.map(str::to_string));
        let own = || credentials("rdptest", Some("WORKGROUP"));
        assert_eq!(next(own(), None, None), row("rdptest", Some("WORKGROUP")));
        assert_eq!(
            next(own(), Some(""), Some("")),
            row("rdptest", Some("WORKGROUP"))
        );
        assert_eq!(
            next(own(), Some("alice"), Some("CORP")),
            row("alice", Some("CORP"))
        );
        assert_eq!(
            next(own(), Some("alice"), None),
            row("alice", Some("WORKGROUP"))
        );
        assert_eq!(
            next(own(), None, Some("CORP")),
            row("rdptest", Some("CORP"))
        );
        for sent_domain in [None, Some("CORP"), Some("OTHER")] {
            assert_eq!(
                next(own(), Some("CORP\\alice"), sent_domain),
                row("CORP\\alice", None),
                "a name that brings its own domain, with {sent_domain:?}"
            );
        }

        let qualified = || credentials("LAB\\rdptest", None);
        assert_eq!(next(qualified(), None, None), row("LAB\\rdptest", None));
        assert_eq!(
            next(qualified(), None, Some("CORP")),
            row("rdptest", Some("CORP"))
        );
        assert_eq!(
            next(qualified(), Some("alice"), None),
            row("alice", Some("LAB"))
        );
        assert_eq!(
            next(credentials("rdptest", None), Some("alice"), None),
            row("alice", None)
        );

        let principal = || credentials("rdptest@lab.example.test", None);
        assert_eq!(
            next(principal(), None, None),
            row("rdptest@lab.example.test", None)
        );
        assert_eq!(
            next(principal(), None, Some("CORP")),
            row("rdptest", Some("CORP"))
        );
        assert_eq!(
            next(principal(), Some("alice"), None),
            row("alice", None),
            "a principal name's suffix is no domain name"
        );
        assert_eq!(
            next(own(), Some("alice@corp.example.test"), None),
            row("alice@corp.example.test", None)
        );
    }

    struct Seen {
        request: Vec<u8>,
        server_name: Option<String>,
        blocks: gcc::ClientGccBlocks,
    }

    pub(crate) async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
        let mut frame = vec![0u8; 4];
        stream.read_exact(&mut frame).await.unwrap();
        frame.resize(tpkt::frame_len(&frame).unwrap(), 0);
        stream.read_exact(&mut frame[4..]).await.unwrap();
        frame
    }

    async fn tls_only_server(
        redirect_with: Option<Vec<u8>>,
    ) -> (u16, tokio::task::JoinHandle<Seen>) {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let tls = server_config(made.cert.der().clone(), made.signing_key.serialize_der());
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let script =
            session_active_script(
                &tls_only_config(),
                &[0; 8],
                |flags, payload| match &redirect_with {
                    Some(packet) if flags & client_info::SEC_LICENSE_PKT != 0 => enhanced(packet),
                    _ => clear_wire(flags, payload),
                },
            );
        let served = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = read_frame(&mut socket).await;
            let confirm = confirm_frame([0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00]);
            socket.write_all(&confirm).await.unwrap();
            let mut tls = acceptor.accept(socket).await.unwrap();
            let server_name = tls.get_ref().1.server_name().map(str::to_string);
            let initial = read_frame(&mut tls).await;
            let initial = x224::decode_data(tpkt::decode(&initial).unwrap()).unwrap();
            let blocks = mcs::decode_connect_initial(initial).unwrap();
            tls.write_all(&script).await.unwrap();
            while matches!(tls.read(&mut [0; 4096]).await, Ok(n) if n > 0) {}
            Seen {
                request,
                server_name,
                blocks,
            }
        });
        (port, served)
    }

    fn tls_only_config() -> ConnectConfig {
        ConnectConfig {
            requested: SecurityProtocol::SSL,
            cluster: Some(ClientClusterData {
                flags: ClusterFlags::REDIRECTION_SUPPORTED | ClusterFlags::REDIRECTION_VERSION5,
                redirected_session_id: 0,
            }),
            ..test_config()
        }
    }

    fn a_redirection() -> Vec<u8> {
        packet(
            7,
            0,
            &[
                (TARGET_NET_ADDRESS, utf16("127.0.0.1")),
                (LOAD_BALANCE_INFO, TOKEN.to_vec()),
                (USERNAME, utf16("alice")),
                (DOMAIN, utf16("CORP")),
                (PASSWORD, utf16(SENT_PASSWORD)),
                (TARGET_FQDN, utf16("target.example.test")),
            ],
        )
    }

    pub(crate) fn accept_any() -> ConnectOptions {
        ConnectOptions {
            trust: TrustPolicy::DangerAcceptAny,
            ..ConnectOptions::default()
        }
    }

    #[tokio::test]
    async fn a_redirected_host_reaches_the_target_with_the_token_the_session_and_the_servers_name()
    {
        let config = tls_only_config();
        let own = credentials("rdptest", None);
        let (port, broker) = tls_only_server(Some(a_redirection())).await;
        let failure = connect_with_options(
            ServerAddr::new("localhost", port),
            config.clone(),
            own.clone(),
            |_| {},
            accept_any(),
        )
        .await
        .unwrap_err();
        let printed = format!("{failure} {failure:?}");
        assert!(!printed.contains("horse"), "{printed}");
        let ConnectFailure::Redirected(redirection) = failure else {
            panic!("{printed}");
        };
        assert_eq!(
            *redirection,
            ServerRedirection::decode(&a_redirection()).unwrap()
        );
        let first = broker.await.unwrap();
        assert!(!first.request.windows(6).any(|w| w == b"Cookie"));
        assert_eq!(first.server_name.as_deref(), Some("localhost"));

        let (port, target) = tls_only_server(None).await;
        let next = RedirectionChain::new()
            .next_config(config, &redirection)
            .unwrap();
        let to = targets(&redirection, "localhost", "localhost").remove(0);
        let outcome = connect_with_options(
            ServerAddr::new(to.server_name, port),
            next,
            own.redirected(&redirection, own.password.clone()),
            |_| {},
            ConnectOptions {
                dial_address: Some(to.address),
                ..accept_any()
            },
        )
        .await
        .unwrap();
        drop(outcome);
        let second = target.await.unwrap();
        assert_eq!(second.request[11..11 + TOKEN.len()], *TOKEN);
        assert_eq!(second.server_name.as_deref(), Some("target.example.test"));
        assert_eq!(
            second.blocks.cluster,
            Some(ClientClusterData {
                flags: ClusterFlags::REDIRECTION_SUPPORTED
                    | ClusterFlags::REDIRECTION_VERSION5
                    | ClusterFlags::REDIRECTED_SESSION_ID_FIELD_VALID,
                redirected_session_id: 7,
            })
        );
    }

    #[tokio::test]
    async fn a_host_redirected_behind_a_gateway_reaches_the_target_by_a_second_tunnel() {
        let sent = packet(
            7,
            0,
            &[
                (TARGET_NET_ADDRESS, utf16("192.0.2.1")),
                (LOAD_BALANCE_INFO, TOKEN.to_vec()),
                (TARGET_FQDN, utf16("localhost")),
            ],
        );
        let config = tls_only_config();
        let own = credentials("rdptest", None);
        let cookies = std::cell::Cell::new(0);
        let tunnel = async |to: GatewayConfig| {
            let cookie = PaaCookie::from_token("tok").unwrap();
            let sign_in = GatewaySignIn::with_cookie(async || {
                cookies.set(cookies.get() + 1);
                Some(cookie.clone())
            });
            open_tunnel_to(relay_gateway().await, to, sign_in).await
        };

        let (port, broker) = tls_only_server(Some(sent.clone())).await;
        let first = GatewayConfig {
            target_host: "127.0.0.1".to_string(),
            target_port: port,
            client_name: "pc".to_string(),
            takes_reauthentication: false,
        };
        let failure = connect_over_gateway(
            tunnel(first.clone()).await,
            ServerAddr::new("farm.example.test", port),
            config.clone(),
            own.clone(),
            |_| {},
            accept_any(),
        )
        .await
        .unwrap_err();
        let ConnectFailure::Redirected(redirection) = failure else {
            panic!("{failure:?}");
        };
        assert_eq!(*redirection, ServerRedirection::decode(&sent).unwrap());
        let farm = broker.await.unwrap().server_name;
        assert_eq!(farm.as_deref(), Some("farm.example.test"));

        let (port, target) = tls_only_server(None).await;
        let next = RedirectionChain::new()
            .next_config(config, &redirection)
            .unwrap();
        let to = gateway_targets(&redirection, &first.target_host, "farm.example.test").remove(0);
        let second = GatewayConfig {
            target_port: port,
            ..first.redirected(&to)
        };
        assert_eq!(second.target_host, "localhost");
        let outcome = connect_over_gateway(
            tunnel(second).await,
            ServerAddr::new(to.server_name, port),
            next,
            own.redirected(&redirection, own.password.clone()),
            |_| {},
            accept_any(),
        )
        .await
        .unwrap();
        drop(outcome);
        let target = target.await.unwrap();
        assert_eq!(target.request[11..11 + TOKEN.len()], *TOKEN);
        assert_eq!(target.server_name.as_deref(), Some("localhost"));
        assert_eq!(cookies.get(), 2);
    }

    #[tokio::test]
    async fn a_session_behind_a_gateway_ends_at_a_redirection() {
        let (mut stream, mut gateway) = crate::gateway::tests::opened().await;
        let packet = crate::gateway::tests::data_packet(&redirection_frame());
        gateway.send(&packet).await;
        let (_tx, mut commands) = tokio::sync::mpsc::channel(1);
        let cancel = CancellationToken::new();
        let mut machine = detecting_session();
        let mut events = Vec::new();
        let run = run_session_with_commands(
            &mut stream,
            &mut machine,
            |_, _| {},
            |_| {},
            |event| events.push(event),
            &mut commands,
            &cancel,
        );
        let ended = tokio::time::timeout(std::time::Duration::from_secs(10), run).await;
        assert!(
            matches!(ended, Ok(Ok(DisconnectReason::Redirected))),
            "{ended:?}"
        );
        let redirection = ServerRedirection::decode(&a_redirection()).unwrap();
        assert_eq!(events, [SessionEvent::Redirected(Box::new(redirection))]);
    }

    #[tokio::test]
    async fn a_target_name_holding_a_control_character_is_refused_before_the_gateway_is_dialed() {
        let redirection = ServerRedirection {
            target_fqdn: Some("host\r\nProxy-Authorization: x".to_string()),
            ..ServerRedirection::default()
        };
        let to = gateway_targets(&redirection, "farm", "farm").remove(0);
        let mut stages = Vec::new();
        let failure = open_gateway(
            ServerAddr::new("127.0.0.1", 9),
            crate::gateway::tests::config().redirected(&to),
            |stage| stages.push(stage.to_string()),
            crate::gateway::tests::cookie_never_asked(),
            async |_: &str| false,
            GatewayOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                failure.kind,
                GatewayFailureKind::Config(GatewayConfigError::ControlCharacter {
                    field: "target_host"
                })
            ),
            "{failure:?}"
        );
        assert!(stages.is_empty(), "{stages:?}");
        assert!(!failure.to_string().contains("Proxy"), "{failure}");
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_redirection_is_no_error_in_the_log_and_a_failure_is() {
        let connect = |port| {
            connect_with_options(
                ServerAddr::new("localhost", port),
                tls_only_config(),
                credentials("rdptest", None),
                |_| {},
                accept_any(),
            )
        };
        let (port, broker) = tls_only_server(Some(a_redirection())).await;
        let redirected = connect(port).await;
        assert!(matches!(redirected, Err(ConnectFailure::Redirected(_))));
        broker.await.unwrap();
        assert!(!logs_contain("ERROR"));

        let nobody = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = nobody.local_addr().unwrap().port();
        drop(nobody);
        assert!(connect(port).await.is_err());
        assert!(logs_contain("ERROR"));
    }

    fn redirection_frame() -> Vec<u8> {
        let indication =
            mcs::encode_send_data_indication(1002, mcs::IO_CHANNEL_ID, &enhanced(&a_redirection()))
                .unwrap();
        tpkt::encode(&x224::encode_data(&indication)).unwrap()
    }

    #[tokio::test]
    async fn a_session_runner_ends_at_a_redirection_the_server_keeps_open() {
        let redirection = ServerRedirection::decode(&a_redirection()).unwrap();
        let (mut stream, mut server) = tokio::io::duplex(4096);
        server.write_all(&redirection_frame()).await.unwrap();
        let (_tx, mut commands) = tokio::sync::mpsc::channel(1);
        let mut events = Vec::new();
        let cancel = CancellationToken::new();
        let mut machine = detecting_session();
        let run = run_session_with_commands(
            &mut stream,
            &mut machine,
            |_, _| {},
            |_| {},
            |event| events.push(event),
            &mut commands,
            &cancel,
        );
        let ended = tokio::time::timeout(std::time::Duration::from_secs(10), run).await;
        assert!(
            matches!(ended, Ok(Ok(DisconnectReason::Redirected))),
            "{ended:?}"
        );
        assert_eq!(events, [SessionEvent::Redirected(Box::new(redirection))]);

        server.write_all(&redirection_frame()).await.unwrap();
        let mut machine = detecting_session();
        let run = run_session(&mut stream, &mut machine, |_, _| {}, |_| {});
        let ended = tokio::time::timeout(std::time::Duration::from_secs(10), run).await;
        assert!(
            matches!(ended, Ok(Ok(DisconnectReason::Redirected))),
            "{ended:?}"
        );
    }

    #[test]
    fn a_session_runner_keeps_no_redirected_password_in_its_read_buffer() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let password = utf16(SENT_PASSWORD);
        let needles: [&[u8]; 2] = [&password, SENT_PASSWORD.as_bytes()];
        let sent = redirection_frame();
        for with_commands in [false, true] {
            let mut machine = detecting_session();
            let mut stream = tokio::io::join(&sent[..], tokio::io::sink());
            let (_tx, mut commands) = tokio::sync::mpsc::channel(1);
            let cancel = CancellationToken::new();
            let freed = freed_holding(&needles, || {
                let ended = if with_commands {
                    runtime.block_on(Box::pin(run_session_with_commands(
                        &mut stream,
                        &mut machine,
                        |_, _| {},
                        |_| {},
                        drop,
                        &mut commands,
                        &cancel,
                    )))
                } else {
                    let run = run_session(&mut stream, &mut machine, |_, _| {}, |_| {});
                    runtime.block_on(Box::pin(run))
                };
                assert!(matches!(ended, Ok(DisconnectReason::Redirected)));
            });
            assert_eq!(freed, 0, "with commands: {with_commands}");
        }
    }

    pub(crate) fn redirector() -> (String, u16) {
        let address = std::env::var("JUSTRDP_REDIRECTOR").expect("set JUSTRDP_REDIRECTOR");
        let (host, port) = address
            .rsplit_once(':')
            .expect("JUSTRDP_REDIRECTOR is host:port");
        (host.to_string(), port.parse().expect("a port number"))
    }

    pub(crate) fn redirector_log() -> impl Fn() -> String {
        let log = std::env::var("JUSTRDP_REDIRECTOR_LOG").expect("set JUSTRDP_REDIRECTOR_LOG");
        move || std::fs::read_to_string(&log).expect("JUSTRDP_REDIRECTOR_LOG is target.log")
    }

    async fn freerdp_redirects_to_its_second_server(config: ConnectConfig) {
        let (host, port) = redirector();
        let lines = redirector_log();
        let own = credentials("rdptest", Some("WORKGROUP"));

        for in_session in [false, true] {
            let first = connect_with_options(
                ServerAddr::new(host.clone(), port + u16::from(in_session)),
                config.clone(),
                own.clone(),
                |_| {},
                accept_any(),
            )
            .await;
            let redirection = match first {
                Err(ConnectFailure::Redirected(redirection)) if !in_session => redirection,
                Ok(outcome) if in_session => redirected_in_session(outcome, &config).await,
                other => panic!("in session: {in_session}, got {:?}", other.err()),
            };
            assert_eq!(
                *redirection,
                ServerRedirection {
                    session_id: 7,
                    flags: RedirectionFlags::from_bits(
                        TARGET_NET_ADDRESS
                            | LOAD_BALANCE_INFO
                            | USERNAME
                            | DOMAIN
                            | PASSWORD
                            | TARGET_FQDN
                    ),
                    target_net_address: Some("127.0.0.1".to_string()),
                    load_balance_info: Some(TOKEN.to_vec()),
                    user_name: Some("alice".to_string()),
                    domain: Some("CORP".to_string()),
                    password: Some(RedirectionPassword::Text(
                        "sent by the server".to_string().into()
                    )),
                    target_fqdn: Some("target.example.test".to_string()),
                    ..ServerRedirection::default()
                },
                "in session: {in_session}"
            );

            let before = lines();
            let to = targets(&redirection, &host, &host).remove(0);
            let next = RedirectionChain::new()
                .next_config(config.clone(), &redirection)
                .unwrap();
            let outcome = connect_with_options(
                ServerAddr::new(to.server_name, port + 2),
                next,
                own.redirected(&redirection, own.password.clone()),
                |_| {},
                ConnectOptions {
                    dial_address: Some(to.address),
                    ..accept_any()
                },
            )
            .await
            .unwrap();
            drop(outcome);
            let token = TOKEN.strip_suffix(b"\r\n").unwrap();
            let token: String = token.iter().map(|byte| format!("{byte:02x}")).collect();
            let after = lines();
            assert_eq!(
                after.strip_prefix(&before).unwrap(),
                format!(
                    "user=alice domain=CORP password_chars=0 cluster=0x13 session=7 token={token}\n"
                ),
                "in session: {in_session}"
            );
        }
    }

    async fn redirected_in_session(
        mut outcome: ConnectOutcome,
        config: &ConnectConfig,
    ) -> Box<ServerRedirection> {
        let mut machine = SessionStateMachine::new(
            session_config_from(&outcome, config.capabilities.clone()),
            outcome.activation.leftover.clone(),
        )
        .unwrap()
        .with_standard_security(outcome.standard_security.take());
        let (_tx, mut commands) = tokio::sync::mpsc::channel(1);
        let cancel = CancellationToken::new();
        let mut redirection = None;
        let ended = run_session_with_commands(
            &mut outcome.stream,
            &mut machine,
            |_, _| {},
            |_| {},
            |event| {
                if let SessionEvent::Redirected(sent) = event {
                    redirection = Some(sent);
                }
            },
            &mut commands,
            &cancel,
        );
        let ended = tokio::time::timeout(std::time::Duration::from_secs(20), ended).await;
        assert!(
            matches!(ended, Ok(Ok(DisconnectReason::Redirected))),
            "{ended:?}"
        );
        redirection.unwrap()
    }

    #[tokio::test]
    #[ignore = "requires tests/fixtures/freerdp_redirector, JUSTRDP_REDIRECTOR and \
                JUSTRDP_REDIRECTOR_LOG"]
    async fn freerdp_redirects_to_its_second_server_under_tls() {
        freerdp_redirects_to_its_second_server(tls_only_config()).await;
    }

    #[tokio::test]
    #[ignore = "requires tests/fixtures/freerdp_redirector, JUSTRDP_REDIRECTOR and \
                JUSTRDP_REDIRECTOR_LOG"]
    async fn freerdp_redirects_to_its_second_server_under_standard_security() {
        let mut config = tls_only_config();
        config.requested = SecurityProtocol::from_bits(0);
        config.security.encryption_methods = 0x01 | 0x02 | 0x08;
        config.standard_security = Some(generate_client_random().unwrap());
        freerdp_redirects_to_its_second_server(config).await;
    }
}
