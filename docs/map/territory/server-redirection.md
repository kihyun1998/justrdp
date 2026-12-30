# Server redirection

## What it is

A server's instruction to connect somewhere else: the Server Redirection PDU (`[MS-RDPBCGR]` 2.2.13,
3.2.5.13). A broker, a load-balanced farm or a gateway to user sessions sends it in place of a
desktop, with any of a routing token, a session ID, addresses and names of the target, a user name, a
domain, a password and the target's certificate. The client ends the connection and makes a new one.

justrdp decodes the PDU, ends the connection and tells the host. The host decides whether to follow it,
and connects again itself (#820). What helps it is here too: the next connection's configuration, the
list of targets, the count of redirections in a row, and an address to dial apart from the name to
check. Behind an [RD Gateway](rd-gateway.md) the target is reached by a second tunnel, and the list and the
tunnel's configuration are made for that (#822).

## Governing decisions

**None.** No ADR is about redirection.

Adjacent but not governing: [ADR-0016](../../adr/0016-policy-flags-are-the-hosts.md) makes
`REDIRECTION_SUPPORTED` the host's flag and the core's to honour;
[ADR-0005](../../adr/0005-tls-trust-policy.md) leaves trust in the target to the host, and under RDSTLS
the comparison with the packet's certificate comes before it;
[ADR-0002](../../adr/0002-dependency-boundary.md) keeps the user's password out of
the core, so the next sign-in is built in the adapter.

## Design model

The maintainer's decisions in #24, which #820 builds:

- **The host reconnects.** Nothing in justrdp follows a redirection by itself.
- **The user's password goes to the next server only when the host passes it again**, as the argument of
  `Credentials::redirected`. The server's user name and domain replace the first ones, each where the
  server sent one that is not empty.
- **The limit is on redirections in a row**, 4 by default and the host's to change
  (`RedirectionChain`): twice the two hops measured with GNOME's remote login (below). Being sent to the same
  address twice is no loop, since a broker redirects to itself with a token.
- **The routing token is opaque.** It goes out as it came, and a host may give one for its first
  connection too. Only its length and its end are checked, and a `tsv://` one against the `TsvUrl` that
  comes back (next).
- **A `TsvUrl` that is not the token the client used ends the chain** (`next_config`,
  `RedirectionRefused::TsvUrlMismatch`). 2.2.13.1 has the client disconnect when the two differ. They are
  compared only where the ended connection's token, its closing CR LF aside, begins with `tsv://` and the
  server sent the field: a Windows broker was seen to put the client's `mstshash` cookie there when the
  client sent no token (reported in `IronRDP` pull request 2208, not measured here). The URL is read as
  UTF-16 up to its first null and compared exactly, case included. The spec names no encoding for the field.
- **The auto-reconnect cookie does not go to the next server** (`next_config`). It is a secret between the
  client and the session on the server that issued it (5.5), and the next server is one the first one
  chose. A server that finds no usable cookie signs in with the credentials (3.3.5.3.11).
- **The certificate in the packet is information**, except under RDSTLS (below). The host may compare it in
  its own trust decision; nothing trusts it by itself.
- **RDSTLS is asked for by the host, for a redirection that needs it** (#821, next), with an RD Gateway in front
  of the target or without one.

**RDSTLS** (2.2.17, 5.4.5.3) signs in at the target with a password the client cannot read:

- **The host picks it twice, and the two have to agree.** `Credentials::redirected_rdstls` makes the sign-in
  from a packet that has the encrypted password, the target's certificate and a GUID, and refuses one that lacks any
  (`RdstlsUnavailable`). The host puts `SSL | RDSTLS` in `requested` itself, as every flag is its own
  (ADR-0016); FreeRDP and IronRDP request the same pair. A sign-in and a `requested` that do not go together are
  `ConnectFailure::SignInMismatch` before anything is dialed, and `advertise::check` refuses `RDSTLS` beside
  anything but `SSL`, since the blob is of no use to another sign-in.
- **A server that selects anything else ends the connect** (`ConnectError::RdstlsNotSelected`), `SSL` included.
- **The core orders the messages and the adapter holds the password.** After TLS the machine reads the server's
  Capabilities, returns `Action::SendRdstlsRequest`, reads the answer and goes on to MCS. The PDUs have no TPKT header
  and no length, so `Stage::frame_len` gives the two sizes. The stage stays `nla-credssp` to the host: it is the
  sign-in in NLA's place, and the seven Connect Stages stay the whole set.
- **The certificate is compared inside the TLS handshake**, byte for byte, by `RedirectedServerVerifier`, before
  the trust policy is asked. So a server that is not the target leaves no TOFU pin and reaches no `TrustDecider`, and
  the connect ends with `ConnectFailure::NotTheRedirectedServer`. 5.4.5.3.1 has the client not go on with the handshake
  then. The policy still decides about the certificate that matched.
- **The server has to prove it holds the certificate's key, whatever the policy.** A certificate is public, so the
  comparison alone would let a server that copied it through. `DangerAcceptAny` checks no handshake signature by itself;
  under RDSTLS the signature is checked all the same.
- **Through an RD Gateway it is the same sign-in inside the tunnel.** `connect_over_gateway` takes an `RdstlsSignIn` as
  `connect_with_options` does, and the certificate compared is the target's; the gateway's is judged when the tunnel is
  opened, under its own policy. Two tests carry it to a mock target through the in-process stand-in gateway, one with
  the redirection's certificate and one with another, whose server reads nothing after TLS.
- **The password works once.** `RdstlsSignIn` has no `Clone` and the connect takes it by value. A host that
  connects again starts from the first server, and tells such a connection by `RDSTLS` in `mcs.selected`. FreeRDP
  goes back to the first server too: its source calls the password a one-time token whose second use is refused
  with `SEC_E_INVALID_TOKEN` (`rdp_client_reconnect_via_broker`, `libfreerdp/core/connection.c`, 3.33.1). GNOME
  refuses a second use (below).
- **`SupportedVersions` is read as a set of bits.** The spec allows the value 1 alone; FreeRDP's server sends 3.
  Version 1 is the one asked for, and a server without it is not sent the password
  (`ConnectError::RdstlsVersionUnsupported`).
- **A refusal reaches the host with the server's code** (`ConnectError::RdstlsRefused`), a code the spec does
  not name included.

What the implementation settled:

- **Both forms are read, by what the bytes say.** Under Enhanced Security the PDU is a share control
  header of type 0xA, two pad bytes and the packet (2.2.13.3). Under Standard RDP Security it is the
  packet behind a security header with `SEC_REDIRECTION_PKT` (2.2.13.2). FreeRDP's server sends the
  enhanced form under Standard Security too, encrypted and without that flag, so both are looked for
  there.
- **It can stand in for any PDU after the Client Info.** While licensing runs with no security layer, the
  first two bytes are a security header's flags to licensing and a share control header to redirection. So
  there a PDU is read as a redirection only where the packet's own `Flags`, at offset 8, hold 0x0400, and
  under Standard Security only without `SEC_LICENSE_PKT`.
- **It ends the connection in both legs.** While connecting, the machine returns `Action::Redirected` and
  is done, and `connect` returns `ConnectFailure::Redirected`. In a session,
  `SessionOutput::Redirected` is the last output: what arrived behind it is dropped, a later call gives
  nothing, and the reason is `DisconnectReason::Redirected`. `DisconnectReason` is `Copy`, so it names
  no target; the event does. A runner without events gives only the reason.
- **`LB_NOREDIRECT` leaves the connection as it is.** The packet is information then (2.2.13.1). It is
  decoded, so a malformed one is still an error, and logged; the host is not told.
- **A password is one of three things** (`RedirectionPassword`). With `LB_PASSWORD_IS_PK_ENCRYPTED` it is
  a blob that only RDSTLS can carry (`Rdstls`). Without the mark it is `Text` when it is whole
  UTF-16 with a null at its end alone and no control character, and `Opaque` otherwise. The spec calls the
  field a clear text password or a cookie, and marks neither; the two dumps in 4.5 and 4.6 hold 120 bytes with
  lone surrogates. A wrong guess is no failure: `Opaque` keeps the bytes.
- **`ServerRedirection`'s `Debug` prints neither the password nor the GUID**, only whether each was sent: both go in the
  RDSTLS request. The other fields are printed.
- **One rule makes the next account** (`next_account`), for the Client Info PDU and for the NLA sign-in: the
  server's user name and domain, each where sent and not empty. A user name that brings its domain with it
  (`CORP\alice`, `alice@corp`) leaves no domain beside it, even where a `Domain` came too: `sspi` refuses
  `CORP\alice` together with a domain (`mixed username format`, measured in #820). No server has been seen
  sending that pair. The RDSTLS request does not pass through `sspi` and carries the pair as it came, which 2.2.17.2
  asks for: FreeRDP's server refuses it with `LOGON_FAILURE` when its `Domain` is left out (2026-12-29, one run of the
  fixture with the user `a\b` and the domain `CORP`).
- **The order of the targets** (`targets`): `TargetNetAddress`, then `TargetNetAddresses` without
  repeats, then the FQDN, then the NetBIOS name. The host may take them in another order.
- **A token together with an address goes to the address, and the original server is the last target.**
  2.2.13.1 has the token used when no address is sent and a reconnection takes place, so without an address
  the original server is the first target: the load balancer in front of it reads the token. The token
  is in the next configuration either way. The references differ (below).
- **The name to check is the best one the server sent**: the FQDN, else the NetBIOS name, else the address.
  `ConnectOptions::dial_address` is dialed in place of `ServerAddr::host`, which stays the name in SNI, in the
  SPN and for the certificate. It is an option and not a part of `ServerAddr`, because an RD Gateway takes a
  `ServerAddr` as well and dials nothing itself. The packet names no port, so the first one stays.
- **Behind an RD Gateway the names come before the addresses** (`gateway_targets`, #822): the FQDN, the
  NetBIOS name, then the addresses in the server's order. There the gateway resolves what it is asked for
  and holds it against its own policy, and the client does neither. The original server keeps the place the
  rules above give it. That the order starts from the names is **the maintainer's judgement** (#822), and the
  measurement on the lab gateway bears it out (`## Reference behaviour`): a target the policy does not list is
  refused in milliseconds in either form, a name that does not resolve in at most 2.3 s, and an address where
  nothing answers only after 21 s. So the names cost the least when they are wrong.
- **One target is asked for at a time, though a channel create holds up to 50 names** (#822). One request with
  all of them would save a sign-in for each target refused. But the lab's policy plug-in judged only the first
  name, the gateway did not connect to an alternative name when the first one failed (`0x800759DD`), and the
  answer does not say which name was reached.
- **A target the gateway refuses or does not reach fails in `gateway-channel-create`**, and a host asks for the
  next one after it. The refusal carries the gateway's code. Where the gateway takes longer to give up on an
  address than `ConnectTimeouts::stage`, the host gets `GatewayFailureKind::Timeout` and no code; with the
  default it does ([RD Gateway](rd-gateway.md), `## Reference behaviour`).
- **Each target takes a tunnel of its own, with the gateway's sign-in asked of the host again** (#822).
  `GatewayConfig::redirected` changes the target's name and nothing else; the configuration never held a
  cookie or a password, so none is carried over. The first tunnel ends with the connection it carried.
  `[MS-TSGU]` 1.3.2.1.2 lets a client close a channel and create another on the same tunnel, and says that
  the creation can then fail by a race in the server, after which the client starts over. FreeRDP
  3.33.1 opens a new one too. From 3.35.0 it keeps the gateway connection where the gateway and its settings
  are the same (`gateway_redirect_matches`, read 2026-12-29).
- **A target name with a control character is refused before the gateway is dialed**
  (`GatewayConfigError::ControlCharacter`, #822). The redirecting server writes it. It goes into a
  counted UTF-16 field of the channel create and into no HTTP header, so nothing was found it could inject;
  FreeRDP put the address into an HTTP proxy's `CONNECT` request unfiltered (`CVE-2026-67289`, advisory
  summary read). The check is on `GatewayConfig`, so it holds for a host that fills in the name itself.
- **Session ID 0 names no session.** A session ID from an earlier hop is then taken out with its flag,
  while the host's own request for session 0, the
  [administrative session](mcs-gcc-channel-setup.md), stays.
- **Redirection versions 1 to 6 are honoured, and only beside `REDIRECTION_SUPPORTED`.** The version picks no
  field the decoder lacks. mstsc sends 6 (measured in #745,
  [MCS / GCC channel setup](mcs-gcc-channel-setup.md)). FreeRDP sends 5: its source says 6 needs
  multitransport. Off is the default, as no `cluster` block is sent unless the host gives one.
- **The token's limits.** The Connection Request holds 248 variable bytes, 8 of them the `RDP_NEG_REQ` and
  36 a correlation id when there is one, so a token has 240 or 204, its CR LF counted. The CR LF is added
  where the token has none. A CR LF inside it is refused, because the server would take the token as
  ended there and read the rest as the negotiation request. `advertise::check` refuses both before
  anything is dialed.
- **What the decoder forgives, and what not.** The closing `Pad` may be missing, a string may lack its
  null, and a stated `Length` may be longer than the packet by no more than that pad. An odd string
  length, a field cut short and Base64 that is none are errors. A certificate container without an X.509
  element in DER gives no certificate. The certificate's Base64 may be broken into lines and lack its
  padding, since the references read such text too (below); the stricter decoder in `gateway_http.rs` refuses it.

## Code

- `justrdp-pdu/src/server_redirection.rs` — `ServerRedirection`, `RedirectionFlags`,
  `RedirectionPassword`, `decode`, `decode_enhanced`, `has_enhanced_packet_flags`, `next_account`,
  `x509_element`, `is_clear_text`
- `justrdp-pdu/src/redirection_packet.rs` — `packet`, `enhanced`: the packets three crates' tests build
- `justrdp-pdu/src/nego.rs` — `encode_after_routing_token`, `RDSTLS`
- `justrdp-pdu/src/rdstls.rs` — `Capabilities`, `PasswordRequest`, `AuthenticationResponse`, `RdstlsResultCode`
- `justrdp-pdu/src/gcc.rs` — `ClusterFlags`, `REDIRECTION_VERSION_MASK`
- `justrdp/src/server_redirection.rs` — `RedirectionChain`, `next_config`, `RedirectionRefused`,
  `tsv_url_is_the_token`, `DEFAULT_REDIRECTION_LIMIT`, `targets`, `gateway_targets`, `listed`,
  `redirected`, `RedirectionTarget`, `RedirectionTargetSource`
- `justrdp/src/connect.rs` — `Action::Redirected`, `routing_token`, `SendRdstlsRequest`, `RdstlsCapabilities`,
  `RdstlsResponse`, `RdstlsNotSelected`, `RdstlsVersionUnsupported`, `RdstlsRefused`
- `justrdp/src/session.rs` — `SessionOutput::Redirected`, `on_redirection`
- `justrdp/src/disconnect.rs` — `DisconnectReason::Redirected`
- `justrdp/src/advertise.rs` — `HONOURED_CLUSTER_FLAGS`, `check_routing_token`, `RoutingTokenEndsEarly`,
  `check_rdstls`
- `justrdp-tokio/src/server_redirection.rs` — `redirected`,
  `freerdp_redirects_to_its_second_server_under_tls`,
  `freerdp_redirects_to_its_second_server_under_standard_security`
- `justrdp-tokio/src/rdstls.rs` — `redirected_rdstls`, `RdstlsSignIn`, `RdstlsUnavailable`, `SignIn`,
  `freerdp_signs_a_redirected_client_in_with_rdstls`,
  `gnome_remote_login_is_followed_from_the_first_connection_to_the_desktop`
- `justrdp-tokio/src/trust.rs` — `RedirectedServerVerifier`, `SignatureCheckingVerifier`, `NotTheRedirectedServer`
- `justrdp-tokio/src/lib.rs` — `ConnectFailure`, `SessionEvent`, `dial_address`,
  `a_redirection_to_the_real_vm_paints_its_desktop`,
  `a_redirection_through_a_real_rd_gateway_reaches_the_target_server`
- `justrdp-tokio/tests/fixtures/freerdp_redirector/redirector.c` — `redirect`, `on_capabilities`, `on_activate`: the
  server that sends the PDU
- `fuzz/fuzz_targets/server_redirection.rs` — `decode`, `decode_enhanced`
- `fuzz/fuzz_targets/rdstls.rs` — `Capabilities`, `AuthenticationResponse`

## Reference behaviour

**The specification's dumps.** 4.5 (Standard) and 4.6 (Enhanced) decode to the values printed beside
them: session 2, the user `administrator`, a domain, an address and the list of them, the target's two names, and
the 120-byte password that is no text. Neither holds a routing token.

**FreeRDP's server library sends it and takes the answer** (2026-12-28, 3.33.1,
`tests/fixtures/freerdp_redirector/`). Four runs passed: while connecting and in the active session, each
under TLS and under Standard RDP Security. The second server reported, for each,
`user=alice domain=CORP cluster=0x13 session=7` and the token without its CR LF, which its reader takes off
(`nego_read_request_token_or_cookie`). The packet comes between licensing and the Demand Active in the
first case, and right after the Font Map in the second.

**The same server redirected to the WS2019 VM** (2026-12-28), by address alone: the second connection signed in
with NLA and painted the desktop. This shows that a Windows server accepts such a connection. The packet
was FreeRDP's.

**The same server behind the RD Gateway lab** (#822, 2026-12-29,
`a_redirection_through_a_real_rd_gateway_reaches_the_target_server`). The gateway reached the redirecting
server through a relay on this PC's network address. The packet named the WS2019 VM by address and FQDN. Two
runs with each policy; 4 of the 5 started ended session-active at 1280×800 in the VM, through a second tunnel, and
were signed out. In the fifth the gateway lost the redirection ([RD Gateway](rd-gateway.md)):

| The gateway's policy allowed | The host |
|---|---|
| the name | reached the VM with the first target, the FQDN |
| the address | got `0x800759DA` in `gateway-channel-create` for the FQDN, and reached the VM with the second target, the address |

The policy file holds one target, so the relay held the redirecting server's connection until the file named
the VM. What the gateway answers for each kind of name is in [RD Gateway](rd-gateway.md), `## Reference behaviour`.

**FreeRDP's server library signs justrdp in with RDSTLS** (2026-12-29, 3.33.1, the same fixture, eight runs of
`freerdp_signs_a_redirected_client_in_with_rdstls`). A first server sent the blob, the GUID and the second one's
certificate; the second selected RDSTLS, compared the GUID, the user name, the domain and the blob with its own, and the
session became active. Another blob was refused with `LOGON_FAILURE` and another GUID with `ACCESS_DENIED`, each code
reaching the host. A packet with another server's certificate ended in `NotTheRedirectedServer`, and the target
reported no connection. This server does not hold a password to one use.

**GNOME's remote login is two redirections, both signed in with RDSTLS** (2026-12-29, Ubuntu 26.04.1,
gnome-remote-desktop 50.2 in system mode, FreeRDP 3.33.1; the same in all seven runs that got to the desktop,
`gnome_remote_login_is_followed_from_the_first_connection_to_the_desktop`). All three connections go to the one
address and port, and the token says where each leads:

| Connection | Signed in with | What it reaches | How it ends |
|---|---|---|---|
| first | NLA, remote login's own account | the service: session-active and not one frame | redirected about 2 s later |
| after hop 1 | RDSTLS | the greeter, where the user types the desktop account | redirected once that account is accepted |
| after hop 2 | RDSTLS | that account's desktop | the user signs out |

- Both redirections came in a session (`SessionEvent::Redirected`), none while connecting, with a user name, a
  24-byte token, an encrypted password, a certificate and a GUID, and with no address and no domain.
- The Client Info PDU carried no password on any of them, and nothing asked for one. IronRDP puts the blob there too.
- A password used a second time was refused with `LOGON_FAILURE` (one run with a changed copy of the test, once after
  each hop, on the token and the GUID it came with, while the session it had opened was still up).
- The GNOME test needs the desktop's first-login wizard out of the way: it takes the keys that sign out.

**No Windows server has been seen sending one.** That takes a farm with a connection broker, which this
project has no lab for. What a farm sends, and whether it takes what justrdp answers, is unmeasured, so
nothing here says that Windows farms are supported.

**Where the clients differ** (read for #24 and #820):

| | Order of targets | Where a token leads |
|---|---|---|
| justrdp | addresses, FQDN, NetBIOS name | the address if one was sent, then the original server |
| FreeRDP 3.33.1 | FQDN, address, NetBIOS name | the original server, even with an address |
| IronRDP | addresses, then names | the target, with the token |

Behind a gateway FreeRDP keeps its order, and takes a name without resolving it itself (3.33.1, `connection.c`).

FreeRDP also reads a password without the mark as a cookie always, which it sends to the next server in the
Client Info PDU, and puts the session ID in only when it is not 0. Its server API can send a token only as `Cookie: msts=…` with a CR LF.

**The cookie, the `TsvUrl` and the certificate's Base64 in the references** (source read 2026-12-28, FreeRDP
3.33.1 and IronRDP `446575d6`):

- *Auto-reconnect cookie.* FreeRDP goes back to the settings the connection began with before it applies a
  redirection (`rdp_reset_runtime_settings`), so a cookie received since is gone. IronRDP drops the cookie
  when it follows one.
- *`TsvUrl`.* Both read it as UTF-16 up to the first null, compare it exactly with the load-balancing
  information the client was configured with, and do not follow the redirection when they differ. Both
  compare whatever kind of token that is; justrdp compares a `tsv://` one only.
- *Base64.* FreeRDP decodes the certificate line by line, split at CR and LF. IronRDP skips CR, LF, spaces, tabs and
  nulls, and takes text without its padding.

## Cross-cutting invariants

- [What we advertise, we must implement](../invariant/what-we-advertise-we-must-implement.md) — the
  Cluster flag and its version invite this PDU, which is why they were refused until #820.
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — eleven optional fields,
  each behind a length from the wire, one a list of strings and one Base64. Two properties and a fuzz target. The
  server's two RDSTLS PDUs are of one size each, with a property and a target of their own.
- [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md) — the packet can hold a
  password, so the buffers it came through are zeroed on both legs, decoded or not. The RDSTLS request is written
  into one zeroing block of its final size.

## Blast radius

- [X.224 negotiation](x224-negotiation.md) — the routing token shares the Connection Request's 248 bytes with
  the correlation id.
- [MCS / GCC channel setup](mcs-gcc-channel-setup.md) — the Cluster block carries the flag, the version and
  the session ID.
- [Licensing](licensing.md) — a redirection may come in place of a licensing PDU, and the two are told apart by
  their bytes.
- [Session loop & PDU dispatch](session-loop-dispatch.md) — a new output, and one that ends the loop.
- [Adapter drive loop](adapter-drive-loop.md) — a connect failure, an event, a disconnect reason and the address
  to dial.
- [NLA / CredSSP authentication](nla-credssp.md) — the next sign-in's user name, domain and SPN.
- [Logon & Save Session Info](logon-session-info.md) — the auto-reconnect cookie it hands out is taken out of
  the next configuration.
- [TLS transport security & trust](tls-transport-security.md) — the name the target's certificate is
  checked against is not the address dialed, and under RDSTLS a comparison comes before the trust policy.
- [RD Gateway](rd-gateway.md) — the target's name in the next tunnel's channel create, and the check of it.

## Known holes / open

- RDSTLS with the auto-reconnect cookie (2.2.17.3) is not built, nor is a smart card in a redirected sign-in. A
  Windows server's RDSTLS is unmeasured, as its farm is.
- RDSTLS through a real RD Gateway is unmeasured: only the in-process stand-in has carried it (#821).
- Behind an RD Gateway, a redirection from a server that closes right after it can be lost in the gateway, and the
  host then sees an I/O error (#822, [RD Gateway](rd-gateway.md)).
- Behind an RD Gateway, native authorization policies are unmeasured: the lab judges targets with Microsoft's
  sample plug-in, which compares one name (#822).
- The Server Status Info PDU, a broker's progress before it redirects, is refused at the advertisement
  (#823).
- Nothing follows a redirection by itself; automatic reconnect is not built either.
- An `Opaque` password cannot be sent on, though 2.2.13.1 has an unmarked one passed to the target: the core
  sends no password (ADR-0002), and `Credentials` holds text. Whether a real farm needs it is looked at in
  #823.
- No capture of a `TsvUrl` is at hand, so its comparison rests on the spec and the two references.
- **A Windows farm is unmeasured** (above).
