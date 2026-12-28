# MCS / GCC channel setup

## What it is

The multiplexing layer underneath every later RDP message: the client packs its
GCC Conference Create Request blocks (core, cluster when the host asks for the
administrative session, security, network/channel list, the monitor and monitor
extended data for a Monitor Layout of more than one monitor, the message channel data for a
connect that asks for network characteristics detection or the heartbeat, and with detection the
multitransport data) into an MCS Connect-Initial, the server answers
with a Connect-Response carrying the joined channel IDs, and the client then runs
Erect Domain → Attach User → Channel Join for each channel. After this, everything
travels as MCS Send Data on a channel ID.

**This is where the flag that motivated the whole project lives.**
`ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL` (`0x0100`) — the bit
`ironrdp-connector` 0.9.0 omits, gating EGFX — is a GCC client-core-data field, set
here, long before any graphics capability is negotiated.

## Governing decisions

- [ADR-0017](../../adr/0017-rebuild-so-the-host-holds-every-policy-flag.md) — the founding
  decision: `ironrdp-connector` hardcoding away `SUPPORT_DYN_VC_GFX_PROTOCOL` in this layer's
  early-capability flags is why justrdp exists.
- [ADR-0016](../../adr/0016-policy-flags-are-the-hosts.md) — the early-capability flags are
  policy flags, so they are exposed rather than curated, and the core refuses a bit it cannot
  honour. Which bits, and why, is the table in
  [capability exchange](capability-exchange-activation.md) (#357), which also covers channel
  options and the colour-depth fields (#590). Its 2026-12-21 amendment (#764) derives the Core
  Data's desktop size and DPI tail from the host's Monitor Layout.

- [ADR-0021](../../adr/0021-a-relay-host-reads-what-a-client-sends.md) — the Connect-Initial and
  Send Data Request decoded and the Send Data Indication encoded, in `justrdp-pdu` for a relay
  host, which is not a server role.

Adjacent but not governing: [ADR-0001](../../adr/0001-sans-io-state-machine-core.md)
places the sequence in a state machine.

## Design model

- **Channel IDs are server-assigned and must be carried, not recomputed.** The
  Connect-Response's channel-ID list is the authority for the rest of the
  connection; a static channel the client asked for may be absent.
- **The GCC blocks are the client's whole self-description** — desktop size, colour
  depth, keyboard layout, client name, connection type, early capability flags. Most
  later behaviour that "cannot be turned on" traces back to one bit here rather than
  to a capability set.
- Encoding is BER (Connect-Initial/Response) over PER (the GCC blocks); both are
  hand-rolled in `justrdp-pdu` with no external ASN.1 dependency.
- The `sm-user` / `sm-test` stage strings mark the Attach-User and channel-join
  round-trips within the state machine.
- **The connect-time scale is the Client Core Data's DPI tail** (#738). `ClientCoreData::dpi`, a
  `DesktopDpi` or `None`, holds `desktopPhysicalWidth`, `desktopPhysicalHeight`,
  `desktopOrientation`, `desktopScaleFactor` and `deviceScaleFactor` (`[MS-RDPBCGR]`
  2.2.1.3.2) after `serverSelectedProtocol`. Each requires the ones before it, so `DesktopDpi`
  nests them (`DesktopOrientation`, `DesktopScale`) and holds exactly the three stops 2.2.1.3.2
  allows: after the height, after the orientation, after the device scale. `None` writes the
  212-byte body of the 4.1.3 example, which
  `a_core_without_the_dpi_tail_encodes_the_4_1_3_core_block_byte_for_byte` pins.
  `desktopOrientation` is 16 bits here and 32 in the Display Control monitor layout. Every value
  is a raw integer that reaches the wire, and the decoder, verbatim, as Display Control's
  `Monitor` holds its fields: the receiver ignores a value outside what it reads rather than
  failing the connect, and a relay host forwards what the client sent. Since #764 the host
  gives the tail through its Monitor Layout (next bullet), which is where the values the server
  ignores are refused.
  Physical size is in millimetres: the server ignores both dimensions when either is outside
  10–10000, so 0 says "unknown". The other scale path is a resize after connect, through Display
  Control, which does not carry this one over ([virtual channels](virtual-channels.md)). FreeRDP
  3.33.1 writes all five fields on every connect (`gcc_write_client_core_data`; defaults
  1000x1000 mm, landscape, 100/100 in `freerdp_settings_new`) and reads them one at a time,
  stopping without an error wherever the block ends (`gcc_read_client_core_data`). `ironrdp-pdu`
  0.11 reads the chains 2.2.1.3.2 allows, keeps each value as sent, and refuses a width without a
  height or a desktop scale without a device scale, as `ClientCoreData::decode` does.
- **The Monitor Layout gives the Core Data its desktop size and DPI tail, and a layout of more
  than one monitor the Client Monitor Data and Client Monitor Extended Data** (#764).
  `ConnectConfig::monitor_layout` is a `MonitorLayout` (`justrdp/src/monitor.rs`), the only source
  of `desktopWidth`, `desktopHeight` and the DPI tail: `ConnectConfig::core` is a
  `ClientCoreConfig`, the Client Core Data without them and without `serverSelectedProtocol`, and
  the connect builds `gcc::ClientCoreData` from it, the layout and the selected protocol
  (ADR-0016's 2026-12-21 amendment). The desktop size
  is the Virtual Desktop, the rectangle that encloses every monitor, gaps included. The DPI tail is
  the primary monitor's, whole (all five fields, as FreeRDP 3.32.1 writes it), and `None` when that
  monitor is of unknown size, not rotated and at 100/100, so `MonitorLayout::single(1280, 800)`
  writes the Connect-Initial written before #764 byte for byte (`config()`'s frame, 397 bytes,
  `a_one_monitor_layout_writes_the_connect_initial_it_wrote_before`).
  - **One monitor sends no monitor block; more than one sends both**, after the Network block in
    the order `[MS-RDPBCGR]` 2.2.1.3 lists them (Monitor, then Monitor Extended). Between them go
    the Message Channel block of a connect that asks for detection or the heartbeat, and the
    Multitransport block of one that asks for detection. FreeRDP 3.32.1
    (`gcc_write_client_data_blocks`) writes the same two in the same place. Monitors go in the
    order the host gave them; `[MS-RDPBCGR]` 2.2.1.3.6 names no order.
  - **A layout whose primary is not at the origin is moved so it is**: every monitor is shifted by
    the primary's left and top, as FreeRDP 3.32.1 does (`gcc_write_client_monitor_data`'s
    `baseX`/`baseY`), since 2.2.1.3.6.1 measures each monitor from the primary at (0, 0).
    `right` and `bottom` are inclusive: `left + width - 1`.
  - **A layout with no single meaning, one the server would refuse, or one of several monitors the
    session's framebuffer could not hold, is refused** by `advertise::check`
    (`ConnectConfigError::MonitorLayout`): no primary or more than one (2.2.1.3.6.1 has exactly one `TS_MONITOR_PRIMARY`), more than 16 monitors (2.2.1.3.6 `monitorCount`; FreeRDP
    3.32.1 and `ironrdp-pdu` 0.11.1 refuse 17 on decode), a monitor with no width or height (which
    no inclusive `TS_MONITOR_DEF` can express), a desktop scale factor outside 100–500 (2.2.1.3.10.1),
    a Virtual Desktop under 200 pixels a side (2.2.1.3.6), and one past `MAX_DESKTOP_DIM` (16384) a
    side. The last is the core's limit, below the 32,766 of 2.2.1.3.6: WS2019 answers with the
    size asked for (Reference behaviour), and `SessionStateMachine::new` then refuses it, so the
    connect refuses it before sending anything (#775, the maintainer's call, 2026-12-22, over documenting the limit, shown
    that a host that uses the connect without the session loses such layouts). One monitor is held to
    65,535 a side instead, the `u16` the Core Data carries, and to no minimum: it sends no monitor
    block, the bytes were sent before #764, and 3.3.5.3.3 has the server clamp a desktop size past
    its maximum rather than refuse it, which WS2019 does (Reference behaviour), so such a connect
    opens a session. Overlapping monitors and gaps are not refused here, where a
    resize refuses them (#765, [virtual channels](virtual-channels.md)); what WS2019 makes of them
    is in Reference behaviour.
  - **The two blocks are sent only to a server whose `RDP_NEG_RSP` sets
    `EXTENDED_CLIENT_DATA_SUPPORTED` (0x01)**, which 2.2.1.3.6 makes a MUST NOT otherwise. A layout of
    more than one monitor and a confirm without the flag fail the connect at the confirm, before the
    TLS upgrade, with `ConnectError::ExtendedClientDataUnsupported`; the core does not fall back to
    one spanned monitor, and whether to connect again with one is the host's (the maintainer's call,
    2026-12-21). FreeRDP 3.32.1 instead drops the blocks with a warning unless `/multimon:force`.
    A server that sends no `RDP_NEG_RSP` at all already fails as `ConnectError::Decode`. The flag
    also raises the Conference Create Request's limit from 1024 bytes to 4096 (2.2.1.3, `mcsCi`):
    16 monitors add 668 bytes of blocks (332 and 336), and with the Cluster block, the 31 static
    channels and the DPI tail the blocks come to 1306 bytes, computed from the block sizes and not
    measured.
  - **The two decoders keep what the client sent**, as a relay host forwards it (ADR-0021):
    `ClientMonitorData::decode` and `ClientMonitorExtendedData::decode` refuse only what the
    structure cannot carry, more than 16 monitors, a `monitorAttributeSize` other than 20 and (in
    `ClientGccBlocks::decode`) a Monitor Extended count that is not the Monitor block's, the three
    FreeRDP 3.32.1 refuses (`gcc_read_client_monitor_data`,
    `gcc_read_client_monitor_extended_data`). FreeRDP also refuses `left > right` and
    `ironrdp-pdu` 0.11.1 an orientation outside 0, 90, 180 and 270; justrdp keeps both, as the
    receiver ignores what it does not read. `ClientGccBlocks::encode` refuses the same count
    mismatch, and both blocks' encoders more than 16 entries.
- **A connect that asks for network characteristics detection sends the Message Channel and
  Multitransport blocks, and joins the channel the server names** (#770). Asking is
  `SUPPORT_NET_CHAR_AUTODETECT` in `earlyCapabilityFlags`; whether a host may set it is in the
  [capability table](capability-exchange-activation.md).
  - The Message Channel block (0xC006, 2.2.1.3.7) carries `flags` 0, which are reserved. The
    Multitransport block (0xC00A, 2.2.1.3.8) right after it carries `flags` 0, no transport named,
    because the core has none (#16). It is there because **WS2019 and Windows 11 send no RTT request
    without it** (Reference behaviour). The text of `[MS-RDPBCGR]` searched for #770 says neither
    that `flags` 0 is allowed nor that RTT requests depend on the block; the ground is that
    measurement and FreeRDP 3.32.1, which writes the block to every server that takes extended
    client data (`gcc_write_client_multitransport_channel_data`), whatever its switches say
    ([verification harness](verification-harness.md)).
  - Both are Extended Client Data Blocks. A server whose `RDP_NEG_RSP` lacks
    `EXTENDED_CLIENT_DATA_SUPPORTED` gets neither, and the connect goes on without detection, with an
    `rdp_message_channel` record (the maintainer's call, 2026-12-22). The host can tell, since
    `McsConnectResult::message_channel_id` is `None`, and it loses only what a server may never send.
    A Monitor Layout of more than one monitor fails the connect there rather than fall back to one
    spanned monitor (ADR-0016). The Core Data flag stays as the host wrote it (ADR-0016).
  - A connect that does not ask writes the Connect-Initial it wrote before
    (`a_one_monitor_layout_writes_the_connect_initial_it_wrote_before`, 397 bytes).
  - The server's `MCSChannelId` (2.2.1.4.5) is joined after the I/O channel and handed on as
    `McsConnectResult::message_channel_id`, which the host passes to
    `SessionConfig::message_channel_id`. Zero is not joined, as 2.2.1.4.5 says, and neither is a
    channel the client did not ask for.
  - A message channel PDU opens with the basic security header, under TLS too, and its flags name
    the PDU (`SEC_AUTODETECT_REQ` 0x1000, `SEC_AUTODETECT_RSP` 0x2000). `message_channel::receive`
    is the one reader for the connect and the session: an RTT Measure Request (0x1001 or 0x0001) is
    answered at once with its sequence number (3.2.5.14), under Standard RDP Security encrypted;
    a bandwidth measurement and the server's results are below; another request type or PDU is
    logged and skipped (ADR-0009), and a malformed one is an error.
    The connect dispatches by channel ID before the stage reads the PDU it expects, only once Client
    Info is out, so a request between Client Info and licensing does not disturb the licensing.
  - **A bandwidth measurement counts what 3.2.5.14 names, and the adapter times it** (#771).
    `BandwidthMeter` holds it, in the connect and in the session alike, because a server may run
    either kind in the connect (IronRDP's `905c28b3`, Reference behaviour).
    - After a connect-time Start (0x1014) only the Bandwidth Measure Payloads and the Stop count, each
      its `payloadLength` and 8. After the other Start (0x0014) every byte counts: a whole frame, or
      where a PDU has a security header only what follows it. That is every message channel PDU, a
      licensing PDU, and every PDU under Standard RDP Security. The frames of the Start and the Stop
      are not between the two and do not count. A second Start starts over.
    - The results (0x0003 for a connect-time Stop, 0x000B for the other) carry the Stop's sequence
      number. The core has no clock (ADR-0001 Amendment), so it says `BandwidthMeasureStarted` and
      `BandwidthMeasureStopped` and takes the milliseconds back, as `WaveConfirm` does for sound
      ([audio output](audio-output.md)). A clock reading handed in with every read would have changed
      `Event::Received` and `process_bytes` for every host, for a feature that is off by default.
    - The connect reads no frame after a Stop until `Event::BandwidthElapsed` arrives: the Font Map in
      the same read would end the connect, and the results with it.
    - `timeDelta` 0 goes out as 1, because the server divides by it (3.3.5.14). IronRDP floors it the
      same way; FreeRDP 3.32.1 does not.
    - A measurement started by 0x0014 and still open at the Font Map goes on in the session, from the
      session's start: `ActivationResult::bandwidth_measuring` to `SessionConfig::bandwidth_measuring`,
      and the first `process_bytes` opens with `BandwidthMeasureStarted`, so its bytes and its time
      begin together. Bytes in `ActivationResult::leftover` count; those the connect read do not.
    - A Stop without a Start is answered at once with 1 ms and 0 bytes, or the Stop's own bytes, as
      IronRDP does, because FreeRDP-based servers wait for the connect-time result before they go on
      (`905c28b3`).
  - **The host gets every Network Characteristics Result as the server sent it** (2.2.14.1.5, #772),
    and nothing goes back: 3.2.5.14 only has the client extract the metrics.
    - One type carries the three forms: 0x0840 has the base RTT, 0x0880 the bandwidth, 0x08C0 both,
      and a field a form leaves out is `None`. It is not zero, which a server does send as a base RTT
      (Reference behaviour). The spec marks `averageRTT` optional too, but all three forms have it, so
      it is no `Option`. The encoder refuses a result with neither of the others, which is no form.
    - One that came before the Font Map is in `ActivationResult::network_characteristics`, a later
      one is `SessionOutput::NetworkCharacteristics`. The first is a list in arrival order, as
      `save_session_info` is and for its reason: nothing bounds the count, and the last one need
      not have the fields an earlier one had.
    - The first result two servers send is a fixed starting value and no measurement (Reference
      behaviour). Nothing on the wire says so, so the core passes it on like the others and the
      public documentation tells the host. Judging the values, and keeping them for a reconnect, is
      the host's.
  - A relay host reads both blocks back (`ClientGccBlocks::message_channel`,
    `multi_transport_flags`, every flag bit kept); either without its 4 bytes of `flags` is an
    error, as in FreeRDP 3.32.1 and `ironrdp-pdu` 0.11.
- **A connect that asks for the heartbeat alone sends the Message Channel block and no
  Multitransport block** (#773); with detection as well it sends both. Asking is
  `SUPPORT_HEART_BEAT_PDU`, which a host may set without detection (the maintainer's call,
  2026-12-22, over refusing that, or refusing it where EGFX is on). The join is as for detection
  above, and so is a server without `EXTENDED_CLIENT_DATA_SUPPORTED`: the connect goes on, and no
  heartbeat comes.
  - What the call rests on: with EGFX on, the Multitransport block brings RTT requests whatever the
    detection flag says, and a desktop whose RTT requests go unanswered stops painting (Reference
    behaviour). Without the block neither server sent one. The core also answers every auto-detect
    request on the message channel without reading the detection flag, which is what 2.2.1.3.2 asks of
    a client with EGFX, so one that comes does not freeze the desktop.
  - **The host gets each Heartbeat PDU** (2.2.16.1) as a `Heartbeat`: the period in seconds and the two
    missed-heartbeat counts. `reserved` is read and not checked, as in FreeRDP 3.32.1 and
    `ironrdp-pdu` 0.11.1; a PDU cut short is an error. Nothing goes back. In the session it is
    `SessionOutput::Heartbeat`; of those before the Font Map, `ActivationResult::heartbeat` holds the
    last. That is an `Option` where the detection results are a list, because each heartbeat holds
    every value, and the host gets nothing before the connect ends, so the moment each came is lost
    to it either way.
  - The core keeps no clock and judges no missed heartbeat (ADR-0001 Amendment): the timer, the
    warning and the reconnect are the host's. 2.2.16.1 lets a client ignore both counts.
- **A Disconnect Provider Ultimatum ends the connect in every stage whose frames carry MCS**
  (#607): the Connect-Response wait, Attach User, channel join, licensing, capability exchange
  and finalization. `on_frame` tests `DisconnectProviderUltimatum::matches` on the MCS payload
  before the stage decodes the PDU it expects, the same pre-test the session loop makes, and
  fails with `ConnectError::ProviderUltimatum { reason }`. The test cannot take a well-formed
  expected PDU for an ultimatum: those open with `0x7F` (the BER `[APPLICATION 102]`
  Connect-Response) or the PER CHOICE bytes `0x2C`–`0x2F` (Attach User Confirm), `0x3C`–`0x3F`
  (Channel Join Confirm) and `0x68`–`0x6B` (Send Data Indication), and the ultimatum opens with
  `0x20`–`0x23`. An ultimatum cut short stays `ConnectError::Decode`, and X.224 negotiation does
  not test for one, since that stage reads a Connection Confirm. The host gets the raw T.125
  reason, not a `DisconnectClass`: `classify_ultimatum` reads reason 3 as a user logoff, which
  does not describe a server refusing a connect.
- **A relay host reads the client's Connect-Initial and Send Data Requests and writes Send Data
  Indications** (#668, ADR-0021). `decode_connect_initial` reads the domain selectors, the upward
  flag and the three parameter sets without keeping them, the inverse of `encode_connect_initial`,
  and hands the user data to `gcc::decode_conference_create_request`, which checks the wrapper
  against the constants the encoder writes (the 4.1.3 example's) and refuses a request that selects
  an optional field besides `userData`, since it does not parse them. The client blocks then go
  through `ClientGccBlocks::decode`, which reads the Cluster block (#745), the Monitor and Monitor
  Extended blocks (#764) and the Message Channel and Multitransport blocks (#770), and skips a block
  type it does not know; `ClientCoreData::decode`'s limit is under *Known holes*. The relay host's three
  decoders hold the peer's lengths exactly: the Connect-Initial's `[APPLICATION 101]` length must cover the body, the client blocks
  must fill the user data length after `Duca`, and a Send Data Request's PER length must cover its
  user data, a shortfall and a surplus both errors (#668's acceptance: a truncated PDU is an error).
  `SendDataIndication` and `decode_connect_response` on the client's receive path hold their
  lengths the same way, since ADR-0009 §3(a) never lets tolerance relax byte validation. `encode_send_data_indication` shares `encode_send_data_request`'s writer, `write_send_data`, and `encode_send_data_request_frame` writes the X.224 Data TPDU and the TPKT frame around the request in one buffer; the core builds every client PDU on a channel with it (#658). It
  refuses user data over 0x7FFF bytes (`per::MAX_LENGTH`, the 15 bits `per::read_length` reads, as
  IronRDP's PER does) with `EncodeError::TooLong`, and an initiator below 1001 with
  `EncodeError::BelowBase` (#670); larger user data needs MCS segmentation, which is not built.
  Whether `mstsc.exe` accepts a length above 0x3FFF is unmeasured. The vectors are 4.1.3, 4.1.10 and 4.1.11
  (`mcs.rs`'s `tests::spec_vectors`). 4.1.3's `clientName` bytes spell `ELTONS-DEV2` while its
  annotation says `ELTONS-TEST2`; the test follows the bytes.
- **The administrative session is one bit of the Client Cluster Data** (#745).
  `ConnectConfig::cluster` is sent verbatim as a Cluster block (`[MS-RDPBCGR]` 2.2.1.3.5) right
  after the Core block, as `core` and `security` are (ADR-0016 §3), and `None` sends no Cluster
  block, so the Connect-Initial is the one sent before #745 byte for byte (compared on
  `config()`'s frame, 397 bytes, 2026-12-21). A host asks for the administrative session with
  `REDIRECTED_SESSIONID_FIELD_VALID` (0x02) and `RedirectedSessionID` 0; that bit is all that
  mstsc's `/admin` changes (Reference behaviour). `REDIRECTION_SUPPORTED` and a redirection version
  from 1 to 6, which mstsc sets on every connect, advertise the Server Redirection PDU and pass since
  #820 ([Server redirection](server-redirection.md)); a version without that flag, a higher one and
  `REDIRECTED_SMARTCARD` are refused by `advertise::check` (`HONOURED_CLUSTER_FLAGS`). A nonzero
  `RedirectedSessionID` passes as the host wrote it, and is what a redirected connection sends. FreeRDP's
  server library reads it; no Windows server's answer to one is measured. `ClientClusterData` keeps `Flags` whole as `ClusterFlags`, the version bits included, as
  FreeRDP 3.33.1 reads it (`gcc_read_client_cluster_data`), so a relay host forwards what the
  client sent. `ironrdp-pdu` 0.11.1 splits off the version and refuses one above 6 (`cluster_data.rs`);
  justrdp reads any. Like the Security block, a body past its 8 bytes is not refused; FreeRDP
  skips such a pad, which it notes an old Mac client sends.
- **A host's test server writes the Connect-Response and the two confirms, and reads the Erect
  Domain, Attach User and Channel Join Requests** (#687, ADR-0021's 2026-12-09 amendment).
  `encode_connect_response` writes what `decode_connect_response` reads: the BER fields, then
  `ConferenceCreateResponse::encode`'s PER wrapper around `ServerGccBlocks::encode`, whose blocks go
  Core, Network, Security, then the message channel and multitransport blocks when set, the order
  Windows writes in `connect-response.bin` and IronRDP 0.11 writes. The `connectPDU` length, which
  the decoder does not read, is the blocks' length plus 14, IronRDP 0.11's value (its encoder adds
  13 and 1, and its FIXME calls the 1 a bug), so the core's tests compare equal to the frames IronRDP
  built for them before. The PER content after that length is 13 bytes plus the user data's own
  PER length and the blocks; Windows writes 0x2A whatever the blocks (`connect-response.bin`, 40
  bytes of blocks), and so does FreeRDP's server (`libfreerdp/core/gcc.c`). A client that ignores
  the field reads all three alike; `real_server_connect.rs` re-encodes the capture and finds that
  byte the only difference. The encoders refuse a `result` past the 16 T.125 values and early
  capability flags with no echoed protocols, which the decoder would read back as the protocols
  (`EncodeError::InvalidField`), a `nodeID` or an initiator below 1001 (`EncodeError::BelowBase`),
  and a server random or certificate with no encryption method and level; the confirms always
  write their OPTIONAL field. The three request decoders, like the confirm decoders, do not refuse
  trailing bytes.
- **The core takes the Send Data writer's `Ok` with `expect` wherever the user data size is
  the core's or the host's, and refuses it where the server sets it** (#670, the maintainer's
  call on 2026-12-01). Fixed in the core: the Security Exchange (a modulus of at most 512 bytes),
  the finalization batch, persistent key lists (169 keys a PDU), virtual channel chunks (1600 data
  bytes), slow-path input (255 events a PDU), Refresh Rect (255 rectangles), Suppress Output and
  the Shutdown Request. Set by the host, and bounded before connecting by `advertise::check` (#671,
  [capability exchange](capability-exchange-activation.md)): Client Info, the New License Request's
  user and client names, and the Confirm Active's capability sets; each `expect` names that check.
  The Connect-Initial is taken the same way (#702): `encode_connect_initial` refuses GCC blocks
  whose `connectPDU` is past 0x7FFF bytes, and `advertise::check`'s 31 static channels are the
  only part of the blocks that is not fixed-size. The connect's I/O PDUs pass through one
  `send_io`, which takes the encoder's `Result` and holds the one `expect`, as the session's
  `wrap_io` does.
  The reactivation's Confirm Active is the exception: its capability sets are
  `SessionConfig::capabilities`, measured by `SessionStateMachine::new` (#673), which its
  `expect` names.
  Set by the server: the Platform Challenge Response echoes the server's challenge, so a challenge
  whose response would exceed 0x7FFF bytes fails the connect with
  `ConnectError::Decode(InvalidField { field: "PLATFORM_CHALLENGE.EncryptedPlatformChallenge", .. })`.
- **An X.224 Disconnect Request ends the connect in the same six stages** (#631). `on_frame`
  tests `x224::DisconnectRequest::matches` on the TPDU, before the ultimatum test and before the
  stage decodes its Data TPDU, and fails with `ConnectError::DisconnectRequest { reason }`
  carrying the raw X.224 `REASON`. The code octet separates it from everything the stages expect:
  a Data TPDU carries `0xF0` there. A Disconnect Request cut short stays `ConnectError::Decode`,
  as does any other TPDU code. X.224 negotiation tests for one too, in place of the Connection
  Confirm, where X.224 6.6.3 defines it ([X.224 negotiation](x224-negotiation.md)).

## Code

- `justrdp-pdu/src/gcc.rs` — `ClientCoreData`, `DesktopDpi`, `DesktopOrientation`, `DesktopScale` (#738),
  `ClientClusterData`, `ClusterFlags` (#745),
  `ClientEarlyCapabilityFlags`
  (incl. `SUPPORT_DYN_VC_GFX_PROTOCOL`), `ClientNetworkData`, `ClientSecurityData`,
  `ChannelDef`, `ServerCoreData`, `ConferenceCreateResponse`,
  `decode_conference_create_request` (#668), `MAX_STATIC_CHANNELS` (#671),
  `MAX_CORE_STRING_UNITS` (#674), `encode_conference_create_request` (#702),
  `ClientCoreData::encode_into` (#704), `ChannelDef::new`, `ChannelDef::name_holds_nul`,
  `ClientNetworkData::encode_into` (#708), `ChannelDef::name_unterminated` (#710),
  `MAX_CHANNEL_NAME_CHARS` (#760), `ServerCoreData::encode_into`,
  `ServerNetworkData::encode_into`, `ServerSecurityData::encode_into`, `ServerGccBlocks::encode`,
  `ConferenceCreateResponse::encode` (#687), `ClientMonitorData`, `MonitorDef`, `MonitorFlags`,
  `ClientMonitorExtendedData`, `MonitorAttributes`, `MAX_MONITORS` (#764), `ClientGccBlocks` (#770)
- `justrdp-pdu/src/autodetect.rs` — `AutoDetectRequest`, `RttMeasureRequest`, `RttMeasureResponse` (#770),
  `BandwidthMeasureStart`, `BandwidthMeasurePayload`, `BandwidthMeasureStop`, `BandwidthMeasureResults` (#771),
  `NetworkCharacteristicsResult` (#772)
- `justrdp-pdu/src/heartbeat.rs` — `Heartbeat` (#773)
- `justrdp-pdu/src/client_info.rs` — `SEC_AUTODETECT_REQ`, `SEC_AUTODETECT_RSP` (#770), `BASIC_SECURITY_HEADER_LEN` (#771)
- `justrdp/src/message_channel.rs` — `receive`, `MessageChannelError` (#770), `BandwidthMeter`,
  `bandwidth_answer` (#771)
- `justrdp-pdu/src/nego.rs` — `EXTENDED_CLIENT_DATA_SUPPORTED`, `NegResponse::Selected`'s `flags` (#764)
- `justrdp/src/monitor.rs` — `Monitor`, `MonitorLayout`, `MonitorLayoutError`, and
  `MonitorLayout::for_connect`, which derives the Core Data fields and the two blocks (#764)
- `justrdp-pdu/src/mcs.rs` — `ConnectResponse`, `AttachUserConfirm`,
  `ChannelJoinConfirm`, `DomainParameters`, `SendDataIndication`,
  `DisconnectProviderUltimatum`, `encode_attach_user_request`, `decode_connect_response`,
  `decode_connect_initial`, `SendDataRequest`, `encode_send_data_indication` (#668), `encode_send_data_request_frame` (#658),
  `encode_connect_initial` (#702), `encode_connect_response`, `AttachUserConfirm::encode`,
  `ChannelJoinConfirm::encode`, `ErectDomainRequest`, `AttachUserRequest`, `ChannelJoinRequest`
  (#687)
- `justrdp-pdu/src/ber.rs`, `justrdp-pdu/src/per.rs` — the two encodings; `per::MAX_LENGTH` (#670)
- `justrdp-pdu/src/error.rs` — `EncodeError`, which the Send Data, Connect-Initial and X.224
  connection encoders return (#670, #702), the Client Core Data encoder (#704), and the Client
  Network Data encoder and the channel definition's constructor (#708: a channel name read
  shorter than written is refused; #710: so is one with no terminator,
  [wire-framing](wire-framing.md))
- `justrdp/src/advertise.rs` — `HONOURED_CLUSTER_FLAGS`, `ConnectConfigError::ClusterFlags` (#745),
  `ConnectConfigError::MonitorLayout` (#764)
- `justrdp/src/connect.rs` — `ConnectConfig::cluster` (#745), `ConnectConfig::monitor_layout`, `ClientCoreConfig`,
  `ConnectError::ExtendedClientDataUnsupported` (#764), `McsConnectResult`, `StaticChannel`, `decode_mcs_frame`,
  `Stage::reads_mcs` (the stages that test for the ultimatum),
  `Stage::reads_disconnect_request` (those and X.224 negotiation, for the X.224 Disconnect Request)
- Stage strings: `sm-user`, `sm-test`, and the MCS half of `capability-exchange`

## Reference behaviour

**Measured on the test VM** (#429, 2026-10-12): the server does not skip the channel join
(`skip_channel_join=false` on every connect), and its Channel Join Confirms arrive in the order
the requests went out: user channel, I/O channel (`1003`), then each static channel. Recorded as
`rdp_mcs` (`step="connect-response"`, `step="attach-user"`) and one `rdp_channel_join` per
confirm, and asserted in order by `connect_reaches_session_active_against_real_vm`. The machine
accepts confirms in any order; this server never exercised that. One WS2019 box.

**A connect at 150 percent starts the session at 150 percent** (#738, 2026-12-17). WS2019 at
192.168.136.136, a fresh logon, `core.dpi` with `desktopScaleFactor` 150 and `deviceScaleFactor`
100, physical size 0, and no `drdynvc` joined, so no Display Control resize could be sent:
PowerShell, per-monitor DPI aware, read `GetDpiForMonitor` at the origin as 144 in five runs
(`a_connect_at_150_percent_starts_the_server_at_150_percent_on_the_real_vm`); the same run with
`dpi` set to `None` read 96. Three other runs, the first after the session was signed out at the
console, failed before the reading because the server answered the clipboard data request with a
failure. Those runs were not instrumented; the likely cause is the one #741 measured on 2026-12-21,
a failed request on the first of two announcements after a forced sign-out. Since #741 the reading
takes the answer on the latest ([Virtual channels](virtual-channels.md),
Reference behaviour). The screen dump of a passing run shows the 150 percent desktop. A session the connect
reattaches to is not a fresh logon, and whether it takes the Core Data scale is not measured. One
WS2019 box.

**WS2019 sets `EXTENDED_CLIENT_DATA_SUPPORTED` and takes a two-monitor layout** (#764,
2026-12-21). 192.168.136.136 answered a Connection Request for `SSL | HYBRID` with
`03 00 00 13 0e d0 00 00 12 34 00 02 1f 08 00 02 00 00 00`: an `RDP_NEG_RSP` with flags `0x1F`
(`EXTENDED_CLIENT_DATA_SUPPORTED`, `DYNVC_GFX_PROTOCOL_SUPPORTED`, `NEGRSP_FLAG_RESERVED`,
`RESTRICTED_ADMIN_MODE_SUPPORTED`, `REDIRECTED_AUTHENTICATION_MODE_SUPPORTED`) selecting `HYBRID`,
read with a raw socket probe. The core's tests and `differential_ironrdp.rs` send these flags. In a
session on the same box, its Display Control capabilities were `MaxNumMonitors` 16 and
`MaxMonitorAreaFactorA`/`B` 8192 each (`rdp_displaycontrol_caps`, logged by
`display_control_resize_against_real_vm`), the limits a resize of several monitors (#765) meets.
A connect with the primary at the host's (100, 50), 1280x800, and a second monitor at (1380, 150),
1024x600 (`a_connect_with_two_monitors_opens_a_session_with_both_on_the_real_vm`) gave a Virtual
Desktop of 2304x800, and PowerShell's `System.Windows.Forms.Screen.AllScreens` in the session read
`0,0,1280,800` primary and `1280,100,1024,600`: both monitors, moved so the primary is at the
origin. The same run with the blocks turned off read one primary screen of `0,0,2304,800`. The
Windows 11 evaluation VM at 192.168.136.163 (harness row `win11`) read the same two monitors,
`0,0,1280,800` primary and `1280,100,1024,600`, in one run of the same test on 2026-12-21: it
selected `HYBRID_EX` and took the blocks, so its `RDP_NEG_RSP` set
`EXTENDED_CLIENT_DATA_SUPPORTED` (its other flags were not read). A fresh logon each time, signed
out after; one WS2019 box and one Windows 11 box.

**WS2019 connects with monitors that overlap or stand apart, as one monitor** (#765, 2026-12-22, one
run each, temporary probes). With a 1280x800 primary at the origin, a second monitor of 1024x600 at
(1282, 100) gave one screen of `0,0,2306,800`, and at (1180, 100) one of `0,0,2204,800`: the
Virtual Desktop as a single monitor. A resize to the same layouts is ignored
([virtual channels](virtual-channels.md)). A connect with a Virtual Desktop of 17280x800 (monitors
1280, 8000 and 8000 wide) reached its Demand Active at 17280x800, and `SessionStateMachine::new`
then refused it as `FramebufferError::DesktopTooLarge`, past `MAX_DESKTOP_DIM`; since #775 the
connect refuses that layout itself. Windows 11 was not measured.

**WS2019 clamps one monitor past its maximum** (#775, 2026-12-22, .136, one run, a temporary probe).
A connect with one monitor of 17280x800 reached its Demand Active at 8192x800,
`SessionStateMachine::new` took it, the desktop painted, and `Screen.AllScreens` on the server read
one primary screen of `0,0,8192,800`.

**Neither VM sends an RTT request without the Multitransport block, and with it both do on a connect
with EGFX** (#770, 2026-12-22; WS2019 at 192.168.136.131, Windows 11 evaluation at 192.168.136.163). justrdp, the
refusal lifted for the runs:

| Connect | WS2019: RTT requests answered | Windows 11 |
|---|---|---|
| Message Channel block only, EGFX not noted per test | 0, in every connect of 8 tests | 0, in every connect of 5 tests |
| Message Channel block only, EGFX, 20 s | 0 | 0 |
| and the Multitransport block, `flags` 0, the same connect | 88 | 135 |
| and the Multitransport block, `flags` 0, EGFX, 20 s | 101 | 203 |
| the shipped code, EGFX, 60 s, desktop painted | 91 | 217 |
| the shipped code, EGFX, before and after a resize to two monitors (#765) | 170, 111 | 413, 69 |
| the shipped code, no EGFX, before and after the same resize | 0, 0 | 0, 1 |

Without EGFX, one connect to each, WS2019 sent 237 bandwidth starts and stops and no RTT request in
64 s, and Windows 11 sent nothing until 6 s after the resize, then one result and one RTT request. With
EGFX the resize arrives as a ResetGraphics with no Deactivate-All, and the next RTT request came 11 ms
(WS2019) and 20 ms (Windows 11) after it.

Without the block WS2019 still sent bandwidth requests, unless the connect asked for no static
channel, and Windows 11 sent them only to a connect with EGFX. On WS2019 nothing else tried brought
an RTT request: every early capability flag through 0x0BFF, connection type, performance flags,
Client Info flags, the Cluster block, the DPI tail, more static channels, and FreeRDP's other
capability sets; nor, on both, did answering the bandwidth requests. The server returned its own
Multitransport block with `flags` 0 and sent no Initiate Multitransport Request.

What arrives, from the runs with EGFX and from FreeRDP 3.33.1 (`/network:auto`, 9 connects, each with RTT
requests, 98 to 605 of them):

- **No request before the session, from two servers that end licensing at once.** Neither VM sent an
  auto-detect request before the session to either client: not RTT 0x1001, not bandwidth 0x1014 or
  0x002B. Both answer Client Info with `STATUS_VALID_CLIENT` (`rdp_licensing`
  `branch="valid-client"`), and a longer [licensing](licensing.md) exchange is where others have seen one. FreeRDP
  3.33.1 reads the message channel there, with a comment that names 2012 R2 and 2019
  (`libfreerdp/core/connection.c`). IronRDP's commit `905c28b3` measured a WS2022 RD Session Host
  with RDS licensing: a Bandwidth Measure Start between the platform challenge response and the new
  license, on every connect, and again while it prepares the Demand Active, from continuous detection
  starting early. A WS2025 set up the same way
  sent its first request once the session was up. The connect here reads the message channel from
  Client Info to the Font Map, so such a request does not stop it.
- The first message is mostly a Network Characteristics Result (0x08C0, sequence number 0: base RTT
  400, bandwidth 512, average RTT 400, before anything was measured), with RTT request 0x0001,
  sequence number 1, right behind it, 30 to 779 ms after the session is active. In one FreeRDP
  connect to Windows 11 a bandwidth start and stop came first.
- RTT requests and results share one rising sequence counter. Bandwidth start (0x0014) and stop
  (0x0429, no payload) always carry 0, and RTT requests also arrive between a start and its stop.
- After the first answer come results 0x0840 (RTT only). 0x0880, and 0x08C0 again, came only to a
  client that answers the bandwidth requests: FreeRDP, and justrdp since #771. Leaving those unanswered stalled nothing: the
  server kept sending both kinds, and stopped within 6 s (WS2019) and 13 s (Windows 11) on an idle
  desktop, as it does for FreeRDP after about 10 s, until there is activity again.
- On the wire: request `00 10 00 00 06 00 01 00 01 00`, response `00 20 00 00 06 01 01 00 00 00`.
- With its defaults (heartbeat and multitransport on) FreeRDP also got an Initiate Multitransport
  Request (0x0002) between licensing and Demand Active, and a Heartbeat (0x4000) every second.

**Both servers take the bandwidth answers** (#771, 2026-12-22, the same two VMs). justrdp with
detection on and connection type 0x07, a debug build, 60 s from session-active on an idle desktop, one
connect each; all painted:

| Connect | Measurements, all answered | RTT requests | Results | `timeDelta` ms, median and longest | `byteCount`, smallest, median and largest |
|---|---|---|---|---|---|
| WS2019, EGFX | 14 | 26 | 4 of 0x08C0, 9 of 0x0840 | 1, 103 | 1749, 4901, 13059 |
| Windows 11, EGFX | 23 | 36 | 6 of 0x08C0, 15 of 0x0840 | 1, 201 | 4220, 4901, 24375 |
| WS2019, no EGFX | 53 | 0 | none | 3, 133 | 2221, 22490, 50173 |
| Windows 11, no EGFX | 0 | 0 | none | | |

- The first 0x08C0 is the initial one above (bandwidth 512). The next carried bandwidth 5148 on
  WS2019 and 8251 on Windows 11, so the server computed them from the answers. With the results held
  back, WS2019 sent 38 measurements and that first 0x08C0 alone.
- Every measurement was the session's kind (0x0014, 0x0429, sequence number 0), none came before the
  session, and no Stop came without a Start.
- Most measurements last under a millisecond on this virtual network (10 of 14 and 19 of 23 went out
  as 1), so the bandwidth they give the server is a floor's, below the link's.
- With the defaults, detection off, WS2019 named no message channel, sent nothing on one, and painted.

**The results a host receives** (#772, 2026-12-22): WS2019 at 192.168.136.131 and Windows 11 at
192.168.136.163, one connect each, detection on, connection type 0x07, EGFX, a debug build, 60 s from
session-active on an idle desktop. The host's list from the connect was empty on both.

| | WS2019 | Windows 11 |
|---|---|---|
| Results in the session | 18 | 42 |
| 0x0840, 0x0880, 0x08C0 | 14, 1, 3 | 40, 1, 1 |
| First, 0x08C0: base RTT, bandwidth, average RTT | 400, 512, 400, at 60 ms | 400, 512, 400, at 249 ms |
| Base RTT ms after it | 4 once, then 0 | 3 once, then 0 |
| Average RTT ms after it | 0 to 54 | 0 to 53 |
| Bandwidth kbit/s after it | 5184, 4442, 3904 | 757 |
| Last result | 3.2 s | 5.9 s |

- 1.3.9 lists this message on the main connection only for the connect, and afterwards only for the
  UDP sideband channels. Both servers send it over TCP all through the session's first seconds, and
  neither sent one during the connect.
- Both VMs run on the machine the client runs on, so the RTTs say nothing of a real link, and the
  bandwidths are low for the reason above.
- Without EGFX neither server sent one in 60 s (the #771 table).

**Both servers send heartbeats, and an unanswered RTT request freezes an EGFX desktop** (#773,
2026-12-22). A temporary build against WS2019 at 192.168.136.131 and Windows 11 at 192.168.136.163, 77 s
a connect from session-active: 45 s idle, 12 s of opening and closing the Start menu every 0.5 s,
20 s idle. Values are WS2019 / Windows 11. Without the detection flag the build left auto-detect
requests unanswered, except where the table says answered. "Other PDUs" are those off the message channel
during the 12 s.

| Early flags beside the heartbeat's | Multitransport block | Heartbeats | Auto-detect requests | Other PDUs |
|---|---|---|---|---|
| none | no | 53 / 49 | none | 141 / 113 |
| none | `flags` 0 | 57 / 50 | none | 137 / 112 |
| EGFX | no | 58 / 49 | none | 87 / 88 |
| EGFX, left unanswered, two connects each | `flags` 0 | 76 / 76 in both | RTT 5 / 6 in both | **0 / 0 in both** |
| EGFX, answered | `flags` 0 | 57 / 48 | RTT 40 / 47 | 84 / 94 |
| detection | no | 58 / 50 | 117 / 0 bandwidth starts | 134 / 616 |
| detection | `flags` 0 | 56 / 51 | 119 / 0 bandwidth starts | 136 / 618 |
| detection, EGFX | no | 60 / 51 | 37 / 38 bandwidth starts | 90 / 116 |
| detection, EGFX | `flags` 0 | 57 / 50 | RTT 29 / 45, 20 / 21 bandwidth starts | 86 / 126 |

- **The freeze takes three things together: EGFX on, the Multitransport block sent, and the RTT requests
  left unanswered.** The requests came in the first 1.3 s and then stopped, the server painted part
  of the logon, and nothing the Start menu did arrived. The session stayed up and the heartbeats went
  on. Unanswered bandwidth requests stalled nothing (above).
- Every heartbeat said period 1, and the counts 8 and 8 on WS2019, 8 and 12 on Windows 11. The first
  came 5 to 12 ms after session-active, and none during the connect.
- **The period is not the interval.** On an idle desktop most came about 1 or 2 s after the one before,
  a few about 1.5 s. Only the frozen sessions kept a steady 1.0 s.
- **They do not stop while other data flows**, where 2.2.16.1 says a server SHOULD send none: 1.0 to 1.5 s
  apart through the 12 s, in which Windows 11 sent up to 618 other PDUs.
- The shipped code, heartbeat and EGFX, detection off, 30 s idle, one connect to WS2019 and three to
  Windows 11: 23 and 19 to 21 heartbeats reached the host, no auto-detect request came, and all painted
  (`the_servers_heartbeats_reach_the_host_on_the_real_vm`).
- **Not covered**: other server versions, a server with the RD Session Host role, a session over 77 s, and a
  network with real delay or loss, on which the heartbeat is meant to be used. Every row but the freeze is
  one connect to each server.

**mstsc's `/admin` differs from its plain connect in one bit** (#745, 2026-12-21). `mstsc.exe` on
the development PC (Windows 11 Pro 10.0.26300), connected once plainly and once with `/admin` to a TLS-only listener
(verification harness, Reference behaviour), sent Connect-Initials of 446 bytes each that differ in
one byte: the Cluster block's `Flags`, `0x15` plainly and `0x17` with `/admin`
(`REDIRECTION_SUPPORTED`, redirection version 6, and with `/admin` `REDIRECTED_SESSIONID_FIELD_VALID`),
`RedirectedSessionID` 0 in both. Its Connection Requests were identical too. What mstsc sends after
the Connect-Initial was not captured. FreeRDP 3.33.1's `/admin` sets the same bit with session 0
(`client/common/cmdline.c` sets `ConsoleSession`, `gcc_write_client_cluster_data` turns it into
the bit); that is read from its source, not its wire.

**WS2019 without the RD Session Host role answers `/admin` as it answers a plain connect** (#745,
2026-12-21). On 192.168.136.131, which has no RD Session Host role, the logon's `SessionId` in Save
Session Info was 5 for a plain justrdp connect, 6 for a plain FreeRDP connect and 7 for FreeRDP with
`/admin`, each a new session signed out before the next. Session 1 was never given, and no
other field of the logon PDUs told the two apart. justrdp asking for it (`ConnectConfig::cluster`
with 0x02 and session 0) was accepted and activated (`an_administrative_session_request_is_accepted_on_the_real_vm`, a new
session each time, ids 6 and then 5, after the earlier ones were signed out). This matches Microsoft's "Changes to remote
administration in Windows Server 2008" (techcommunity, read 2026-12-21): session 0 is reserved for
services, so `/admin` connects to no physical console, and on a server without the Terminal Server
role "the same connection behavior occurs with or without the /admin switch". On a server with the
role `/admin` opens a remote administration session that needs no TS CAL (at most two, for
members of Administrators); that is not measured here.

**What the R3 acceptance checks still catch on `ironrdp-pdu` 0.11** (#587). `justrdp/src/connect.rs`
decodes three of the machine's frames with `ironrdp_pdu::decode` (ADR-0011's R3 role). Reading the
0.9 → 0.11 diff of each decode path found 10 inputs 0.9 refused and 0.11 accepts, and none on the
X.224 Data / MCS Send Data Request path:

| Frame (test) | What 0.11 accepts now | Verdict |
|---|---|---|
| Send Data Request (`client_user_data`, the Standard Security tests) | nothing new; 0.11 is stricter (TPKT length below 7) | still discriminates |
| Connect-Initial (`tls_established_under_ssl_writes_connect_initial_without_nla`, `early_capability_flags_reach_the_connect_initial_verbatim`) | an unknown GCC block type is skipped; `keyboardType` outside 1..7; undefined bits in `serverSelectedProtocol`, client `encryptionMethods`, channel `options`, cluster, monitor and multitransport flags | **owned check added** for the block type: the second test asserts the Network block arrives, and a mistyped one turns it red. The two asserted fields still discriminate: `serverSelectedProtocol` is compared by exact bits and `earlyCapabilityFlags` is still parsed with `from_bits`. The other fields are not asserted at these sites and carry host policy verbatim; **accepted** |
| Client Info (`client_info_pdu_is_sent_on_the_io_channel_with_caller_fields`) | a Password field that is not text reads as `password = ""` plus a cookie; undefined `ClientInfoFlags` bits are kept | **owned checks added**: no password cookie, and no flag bit outside `ClientInfoFlags::all()`. The basic security header is read with `from_bits_truncate` where 0.9 used `from_bits`, but both versions define all 16 bits of `BasicSecurityHeaderFlags`, so that accepts nothing new; INFO_PKT is still required, so a missing one still fails |

Each added assertion was watched failing with a mutated encoder: a Password field of `00 D8`, flag
bit `0x4`, and the Network block written as type `CS_NET + 0x100`. The old assertions passed all
three.

`justrdp-pdu/tests/differential_ironrdp.rs` `our_client_info_pdu_decodes_identically_in_ironrdp`
decodes the encoder's Client Info alone and carries the same two owned checks; the same Password and
flag mutations turn each red, and its old assertions passed both. The rest of that file feeds the
same encoders through paths 0.11 left alone or made stricter: the Connection Request (0.11's
`nego.rs` now checks the correlation info 0.9 refused), Erect Domain, Channel Join and Send Data
Request (`mcs.rs`, error context only), and Refresh Rect and Suppress Output. Its Connect-Initial
test meets the unknown-block skip as the `connect.rs` one did: 0.11 still requires the Core and
Security blocks (`gcc/mod.rs:167`, `:169`), and the test unwraps the Network block.

**No implementation comparison.** No verified external-fact store. The tolerance questions here (a server
that omits a requested channel, an unexpected join order) are exactly the class
ADR-0009 says is spec-unwritten and lives in FreeRDP's source — and none of it is
recorded.

## Cross-cutting invariants

- [Capture coverage follows what we advertise](../invariant/capture-coverage-follows-what-we-advertise.md)
  — the RTT requests that came only once the Multitransport block was sent (#770).
- [What we advertise, we must implement](../invariant/what-we-advertise-we-must-implement.md)
  — the early capability flags are the outermost instance: `SUPPORT_DYN_VC_GFX_PROTOCOL` is
  what makes the graphics channel exist at all, so a flag set here is a promise about a whole
  subsystem.
- [A decoded field with no reader is an unstated decision](../invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md)
  — `ServerCoreData.client_requested_protocols` is the server's echo of what we asked for
  and nothing compares it, though `connect.rs` already rejects a *selected* protocol we
  never advertised. Downgrade evidence, unread.
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — `gcc` and `mcs` carry both artifacts since #203, the relay host's three decoders joined them in #668 and the test server's three request decoders in #687, and `ber` / `per` are the recorded
  exception (primitives; their callers are covered). The edge is drawn by #237 because it was
  missing, not because anything here is uncovered — this section read **None.** while the
  territory parsed the whole Connect-Response.

## Blast radius

- [Capability exchange & activation](capability-exchange-activation.md) — runs on
  the channel this phase joined; an early-capability flag set here changes which
  capability sets are meaningful there.
- [Virtual channels](virtual-channels.md) — static channel IDs come from here, and
  the DVC channel (`drdynvc`) is one of them.
- [EGFX graphics pipeline](egfx-graphics-pipeline.md) — reachable **only** if
  `SUPPORT_DYN_VC_GFX_PROTOCOL` was set in this phase.
- [PDU constants & flag tables](pdu-constants.md) — the early-capability bits and
  channel-option flags live there.
- [Wire framing primitives](wire-framing.md) — BER/PER readers are the substrate.
- [Session loop & PDU dispatch](session-loop-dispatch.md) — answers the message channel this phase
  opened, through the same `message_channel::receive` (#770).
- [Server redirection](server-redirection.md) — the Cluster block advertises it, and carries the session ID
  of the connection that follows one.

## Known holes / open

- Multi-monitor (epic #27): connecting with several monitors (#764) and a resize to another layout
  of several (#765, [virtual channels](virtual-channels.md)) are built, and the host learns the
  layout the server applied (#766, [session loop](session-loop-dispatch.md)). A `FrameUpdate` is
  still measured on the Virtual Desktop, which the host splits per monitor. A server without
  `EXTENDED_CLIENT_DATA_SUPPORTED` has not been seen; that refusal, and a connect with detection or
  the heartbeat going on without its blocks (#770, #773), are proven with scripted confirm bytes only.
- **A client whose core block stops before `serverSelectedProtocol` cannot pass a relay host's
  decode** (#668). `ClientCoreData::decode` reads every field through `serverSelectedProtocol`,
  while 2.2.1.3.2 makes every field from `postBeta2ColorDepth` on optional; no such client has
  been seen, and `mstsc.exe` has not been captured here. The DPI tail after it is read at every
  stop 2.2.1.3.2 allows (#738).
- Which connect stages a real server sends the Disconnect Provider Ultimatum in is not measured.
  It was seen once: xrdp 0.9.24 sent `0300000902f0802180` (reason 3) in `capability-exchange`
  after the channel join, under Standard RDP Security (#603, 2026-11-09). The other five stages
  are covered by feeding that frame to the sans-IO machine, not by a server. No server has been
  seen sending an X.224 Disconnect Request in any stage; the six are covered with bytes built from
  X.224 13.5.
- The skip-channel-join path has a scripted test
  (`skip_channel_join_bypasses_joins_when_both_sides_advertise_it`), and Windows 11 at
  192.168.136.163 takes it (`rdp_mcs` records `skip_channel_join=true`, #770), the message channel
  included; WS2019 never skips (`skip_channel_join=false`, #429).
- **The answer to a connect-time RTT request (0x1001) is proven with scripted bytes only** (#770): no
  real server has been seen sending one, to justrdp or to FreeRDP. So is the answer to a request that
  arrives inside a reactivation, between its Deactivate-All and its Font Map.
- **A bandwidth measurement in the connect is proven with scripted bytes only** (#771), both kinds: a
  mock server over TLS and the sans-IO machine. No server here sends one. So is one under Standard RDP
  Security, in the connect and in the session.
- **A measurement that starts in the connect and stops in the session is reported short** (#771). The
  bytes and the time before the session starts are in neither number, where 3.2.5.14 counts from the
  Start, so the server gets the rate of the session's part and not of the whole. Not seen from a
  server here. IronRDP's `905c28b3` names one that could: a WS2022 sends auto-detect requests while
  it prepares the Demand Active. Closing it takes the count and the Start's moment, which only the
  adapter has, across the `ConnectOutcome` or the runners' arguments.
- **A Heartbeat during the connect is proven with scripted bytes only** (#773), and so is one under
  Standard RDP Security: neither server here sends one before the session.
- **A Network Characteristics Result during the connect is proven with scripted bytes only** (#772):
  neither server here sends one before the Font Map.
