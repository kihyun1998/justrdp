# Capability exchange & activation

## What it is

The negotiation that decides what the session can actually do: the server's Demand
Active carries its capability sets and the `shareID`; the client answers with
Confirm Active carrying its own; then the finalization round-trip (Synchronize →
Control Cooperate → Control Request Control → [Persistent Key List] → Font List → Font Map)
reaches
`session-active`. The same exchange re-runs **in-session** as
Deactivation–Reactivation, which is how a resize actually happens.

## Governing decisions

- [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) — tolerant of server
  self-inconsistency in rendering capabilities, strict on security integrity. This
  is the record that says what to do when a server advertises something it then
  contradicts.
- [ADR-0010](../../adr/0010-frameupdate-dirty-rect-contract.md) — indirectly: the
  negotiated desktop size is what the framebuffer is allocated from.
- [ADR-0016](../../adr/0016-policy-flags-are-the-hosts.md) Decision 3 — the connect layer
  sends the host's advertisement verbatim, and the core refuses what it cannot honour. The
  table below is that decision's allow-list (#357).

## Design model

- **The negotiated desktop size is the server's, not the client's request.**
  `ActivationResult::desktop_size` comes from the server's Bitmap capability set;
  allocating the framebuffer from the GCC-requested size is the bug this field
  exists to prevent.
- **Activation hands over leftover bytes, and they must be processed before the
  next socket read.** Servers start streaming graphics immediately, so bytes after
  the Font Map routinely arrive in the same read. `ActivationResult::leftover`
  carries them; a session loop that reads the socket first loses a frame's worth of
  ordering.
- **Server capability sets are handed over verbatim**, because the session loop —
  not this phase — decides what order/codec support means.
- **An unrecognized capability set is kept, not refused, and that is this project's
  choice, not a spec rule.** It decodes as `CapabilitySet::Unknown` with its raw bytes.
  `[MS-RDPBCGR]` 3.2.5.3.13.1 says only that the server's capabilities are processed per
  2.2.7, stored, and used to choose what the client sends; no section of the spec states a
  rule for a set the client does not recognize (read against v20260309, #594).
- **A host's test server writes the Demand Active and the server's finalization, and reads the
  Confirm Active and the Font List** (#687, ADR-0021's 2026-12-09 amendment). `DemandActive::encode`
  and `encode_confirm_active` share one writer for the fields after their first, and
  `DemandActive::decode` and `ConfirmActive::decode` one reader, which reads at most
  `MAX_CAPABILITY_SETS` (64) sets. The writer refuses more, so what either encoder writes our
  reader reads. `advertise::check_confirm_active` refuses a configuration of more than 64 sets
  first, as `ConnectConfigError::TooLong` from `check` and `SessionError::Capabilities` from
  `SessionStateMachine::new`, so the reactivation's `expect` never meets the writer's refusal
  (#687's ask-it). The Demand Active ends with `sessionId` 0, which 2.2.1.13.1.1 has the client ignore.
  The server's Synchronize and Control are `Synchronize` and `Control`, the client's own.
  `FontMap::encode` writes no entries, the given `mapFlags` and `entrySize` 4: the four values in
  `finalization-replies.bin` and in FreeRDP's server (`libfreerdp/core/activation.c`), whose client
  warns on another `entrySize`. `FontList::decode` keeps `listFlags` alone, as `FontMap::decode`
  keeps `mapFlags`, through the same reader.
- **Reactivation is the same exchange with session state alive.** `Phase::Reactivating`
  re-runs it; caches belong to the *connection*, not the share, so they survive.
- **The Font Map alone gates `session-active`, deliberately.** The server's Synchronize and
  Control replies are decoded and their values checked, then discarded — their *arrival* is
  recorded nowhere, so there is no completeness or ordering ladder. #252 decided this against
  a capture rather than by default; the grounds are in `## Reference behaviour`. The Font Map's
  own *body* is still strictly parsed — a separate question, settled by #237/#242.
- **Both legs answer the same question the same way.** `connect.rs`'s finalization arms and
  `session.rs`'s `Phase::Reactivating` arms call the same parsers and the same
  `Control::check_server_action`. Until #252 they did not: the reactivation leg dropped the
  `ReadCursor` unread, so a server `Control(Detach)` was fatal on connect and invisible on
  resize.
- **The default General set advertises `AUTORECONNECT_SUPPORTED`** since #306 — the
  maintainer's call, because it is the bit that makes the server issue an auto-reconnect cookie,
  and #306 implements the answer to it ([Logon & Save Session Info](logon-session-info.md)).
- **Set Keyboard Indicators (0x29) is the exception, deliberately.** The session leg surfaces
  it and this leg's catch-all skips it — the maintainer's call in #305, recorded with what it
  was decided on in [Input & platform scancode tables](input-scancodes.md).
- **The connect layer refuses what it cannot honour, before any byte** (#357).
  `ConnectStateMachine::new` returns `ConnectConfigError` naming the first refused item, and the
  adapter returns it as `ConnectFailure::Config` before dialing. The allow-lists are
  `justrdp::advertise`'s `HONOURED_*` constants plus a per-set judgement, and they grow as the
  core implements more. The rule for each row: refused if it lets the server send something the
  core skips or rejects, or obliges the client to do something the core does not do. A row that
  only describes what the client may send to the server is honoured. Every row below is a
  derivation from `[MS-RDPBCGR]` (sections cited) plus the dispatch that would receive the
  traffic.

  | Advertisement | Honoured | Refused, and why |
  |---|---|---|
  | `earlyCapabilityFlags` (2.2.1.3.2) | `ERRINFO` (Set Error Info is decoded), `WANT_32BPP` (planar decodes 32 bpp), `STRONG_ASYMMETRIC_KEYS` (Standard RDP Security only, which the connect refuses), `RELATIVE_MOUSE_INPUT` (client to server only), `VALID_CONNECTION_TYPE`, `DYNVC_GFX` (EGFX), `SKIP_CHANNELJOIN`, `MONITOR_LAYOUT` (the Monitor Layout PDU is decoded, #766), `NETCHAR_AUTODETECT` (RTT requests, #770, and bandwidth measurements, #771, are answered, and the host gets the results, #772), `HEARTBEAT` (the host gets each Heartbeat PDU, #773) | `STATUSINFO` (a PDU the session skips); `DYNAMIC_TIME_ZONE` (obliges dynamic DST fields the Client Info encoder does not write); undefined `0x1000`–`0x8000` |
  | `requestedProtocols` (2.2.1.1.1) | `SSL`, `HYBRID`, `HYBRID_EX`, and `RDSTLS` alone or beside `SSL` ([X.224 negotiation](x224-negotiation.md)) | any other bit, `RDSAAD` among them: the core has no sign-in for it (#821) |
  | GCC colour depths (2.2.1.3.2) | `highColorDepth` 8, 15, 16, 24; `postBeta2ColorDepth` `0xCA01`–`0xCA04`, the same four (#590); `supportedColorDepths` its four defined bits | any other value: `HIGH_COLOR_4BPP` and `RNS_UD_COLOR_4BPP`, which no decoder renders; 32 in `highColorDepth`, which has no such value and is requested with `WANT_32BPP`; undefined `supportedColorDepths` bits. `postBeta2ColorDepth` is checked though 2.2.1.3.2 has a server ignore it beside `highColorDepth`, which `ClientCoreData` always writes: the maintainer's call, so no 4 bpp request reaches the wire. `supportedColorDepths` has no 4 bpp bit |
  | Client Info `flags` (2.2.1.11.1.1) | `MOUSE`, `DISABLECTRLALTDEL`, `AUTOLOGON`, `UNICODE`, `MAXIMIZESHELL`, `LOGONNOTIFY` and `LOGONERRORS` (Save Session Info is decoded), `ENABLEWINDOWSKEY`, `REMOTECONSOLEAUDIO`, `NOAUDIOPLAYBACK`, `VIDEO_DISABLE`, `FORCE_ENCRYPTED_CS_PDU`, `PASSWORD_IS_SC_PIN`, `USING_SAVED_CREDS`, `MOUSE_HAS_WHEEL`, `AUDIOCAPTURE` (audio input, #401), `COMPRESSION` with `CompressionTypeMask` 0 to 3 (MPPC 8K/64K #454, NCRUSH #455, XCRUSH #456, which the session decompresses; the mask is a value) | `CompressionTypeMask` 4 and above, which nothing decompresses; `RAIL`, `HIDEF_RAIL_SUPPORTED` (RemoteApp, #14); every undefined or reserved bit |
  | Static channel `options` (2.2.1.3.4.1) | `INITIALIZED`, `ENCRYPT_*`, `PRI_*`, `SHOW_PROTOCOL`, `REMOTE_CONTROL_PERSISTENT` | `COMPRESS_RDP`, `COMPRESS` (compressed chunks, which the SVC layer refuses); undefined bits |
  | General | `extraFlags` `FASTPATH_OUTPUT`, `LONG_CREDENTIALS`, `AUTORECONNECT`, `ENC_SALTED_CHECKSUM`, `NO_BITMAP_COMPRESSION_HDR`; the server-only support bytes are ignored in the client's copy | any other `extraFlags` bit |
  | Bitmap | `preferredBitsPerPixel` 8, 15, 16, 24, 32, the depths `color::bytes_per_pixel` takes (#590); `drawingFlags` `0x02`/`0x04`/`0x08` (planar decodes CLL, subsampling and NA), `0x10` | any other `preferredBitsPerPixel`, with or without orders; any other `drawingFlags` bit |
  | Order (2.2.7.1.3) | `orderSupport` DstBlt and PatBlt with OpaqueRect (#475), MultiOpaqueRect (#485), Polyline (#488), ScrBlt (#461), MemBlt and Mem3Blt (#460, [drawing orders](drawing-orders.md)), GlyphIndex only with a glyph cache (#476); `orderFlags` `NEGOTIATEORDERSUPPORT`, `ZEROBOUNDSDELTASSUPPORT`, `SOLIDPATTERNBRUSHONLY`, `ORDERFLAGS_EXTRA_FLAGS`; `orderSupportExFlags` `ALTSEC_FRAME_MARKER_SUPPORT` (#462) | any other order, which the session cannot decode; `COLORINDEXSUPPORT` (palette-index colours at any depth); `CACHE_BITMAP_REV3_SUPPORT` and any other `orderSupportExFlags` bit |
  | Bitmap Cache rev. 2 (2.2.7.1.4.2) | up to five caches within the per-cache maxima, `ALLOW_CACHE_WAITING_LIST_FLAG`, and only with MemBlt **and** Mem3Blt in `orderSupport`, which 2.2.7.1.4.2 makes a MUST for receiving Cache Bitmap (Revision 2) (#460) | `PERSISTENT_KEYS_EXPECTED_FLAG` and a persistent cell (no key store, #28); a cache without both blits; a rev. 1 set beside it |
  | Glyph Cache (2.2.7.1.8) | `GLYPH_SUPPORT_NONE`, `PARTIAL` or `FULL` (both Cache Glyph rev. 1), up to 254 entries and 2048-byte cells per cache, no fragment cache (#476) | `GLYPH_SUPPORT_ENCODE` (Cache Glyph rev. 2), a fragment cache |
  | Offscreen Bitmap Cache (2.2.7.1.9) | level 0, or TRUE with MemBlt in `orderSupport`, any size and entries ([drawing orders](drawing-orders.md), #489) | a level other than FALSE and TRUE; TRUE without MemBlt |
  | Bitmap Cache rev. 1, Brush | every cache empty, `BRUSH_DEFAULT` | anything that invites cache or brush orders |
  | Pointer, Input | all values (the pointer cache is sized from the set; input flags are client to server) | — |
  | Virtual Channel | `VCCAPS_COMPR_CS_8K` | `VCCAPS_COMPR_SC` (compressed channel data); undefined bits |
  | Sound | `SOUND_FLAG_BEEPS` (#354) | any other bit |
  | Multifragment Update (2.2.7.2.6) | `MaxRequestSize` up to `HONOURED_MAX_REQUEST_SIZE`, the session's fast-path reassembly cap at its floor (#150) | a larger one: the server may then send a reassembled update the session refuses |
  | Surface Commands (2.2.7.2.9) | `SETSURFACEBITS`, with `FASTPATH_OUTPUT` in the General set (#150) | `FRAMEMARKER` (the session drops Frame Markers); `STREAMSURFACEBITS` (2.2.9.2.2 makes its destination bounds meaningful where 2.2.9.2.1 says to ignore them, the session reads neither, and no capture holds one); any other bit; any command flag without `FASTPATH_OUTPUT`, which 2.2.7.2.9 makes a MUST |
  | Bitmap Codecs (2.2.7.2.10) | no codecs, or NSCodec at codec ID 1 with properties `TS_NSCODEC_CAPABILITYSET` allows (#150) | any other codec (Set Surface Bits decodes NSCodec alone); NSCodec at another ID, which 2.2.7.2.10.1.1 forbids |
  | Large Pointer (2.2.7.2.7) | `LARGE_POINTER_FLAG_96x96` and `_384x384`, with a Multifragment Update set of at least 38,055 and 608,299 bytes (#767, [pointer & cursor](pointer-cursor.md)) | an undefined flag; a missing or smaller Multifragment Update set, which 2.2.7.2.7 makes a MUST |
  | Any other set | — | refused unread: it cannot be judged. Frame Acknowledge, Control, Share, Font and the rest wait for a reader |

  #352 had listed `RELATIVE_MOUSE` among the refused bits. The spec gives it no
  server-to-client traffic (2.2.1.3.2 points only at client input events), so it is honoured.
  `DYNAMIC_TIME_ZONE` is refused on a different ground than #352 gave: it invites no server
  PDU, but it promises Client Info fields the encoder does not write.
- **A null-terminated string holding U+0000 is refused at configuration** (#706, #707; the new
  public variant was the maintainer's call at #706's question, 2026-12-14). `check` returns
  `ConnectConfigError::Nul { field }` for a Client Info `domain`, `username`, `alternate_shell`,
  `work_dir`, `client_address` or `client_dir`, or a `core.client_name`, `core.ime_file_name`,
  `core.dig_product_id` or time zone name holding one: `cursor::put_utf16_fixed` and
  `put_utf16_nul` refuse it
  ([wire-framing](wire-framing.md)), and the connect sequence's `expect`s on the Client Core Data
  and Client Info encoders, and on the New License Request (whose names are `username` and
  `client_name`), hold because `check` refuses it first. Before `check` did, a probe with
  `client_name` "a\0b" passed `check` and panicked at the Connect-Initial's `expect`. #707 held
  the variable-length Client Info strings to it, since the maintainer set the rule's unit to every
  null-terminated string at #706's ask-it (2026-12-14); the password is not in `ConnectConfig`, the
  core sending it empty. #708 adds a `channels` entry whose name has a byte other than NUL after a
  NUL (`gcc::ChannelDef::name_holds_nul`, `ConnectConfigError::Nul { field: "channels" }`):
  `ClientNetworkData::encode_into` refuses it, so the Connect-Initial's `expect` holds because
  `check` refuses it first. #710 does the same for a `channels` name whose last byte is not NUL
  (`gcc::ChannelDef::name_unterminated`): an 8-character name with no terminator, refused as
  `ConnectConfigError::TooLong { field: "channels", length: 8, maximum: 7 }`, since it holds no
  NUL for `Nul` to name.
- **A DPI tail value the server would ignore cannot be configured** (#738, #764). Since #764 the
  connect derives the Client Core Data's DPI tail from the Monitor Layout's primary monitor
  ([MCS / GCC channel setup](mcs-gcc-channel-setup.md)), and a `Monitor` holds its orientation and
  device scale as the Display Control enums (`Orientation`, `DeviceScaleFactor`), which carry only
  the values 2.2.1.3.2 has the server read. The desktop scale factor is a number, so `check`
  refuses one outside 100–500 percent with
  `ConnectConfigError::MonitorLayout(MonitorLayoutError::DesktopScaleFactor { index, value })`,
  through `displaycontrol::reads_desktop_scale_factor`, which `request_resize` uses too: an
  invalid scale factor makes the server ignore both. Physical size is not checked: 0 is how a host
  says it does not know it.
- **A Client Info string, a Client Core Data string, the channel list, a Bitmap Codecs list or a
  Confirm Active longer than the wire carries is refused the same way** (#671, #674; the
  maintainer's calls on 2026-12-02: refuse at
  configuration, refuse a long client name rather than cut it, bound the Confirm Active; refuse the strings and the codec list the encoders then cut or wrapped
  rather than cut and document; since #704 the encoders refuse them as well). `check` returns `ConnectConfigError::TooLong { field, length,
  maximum, unit }` for a Client Info `domain`, `username`, `alternate_shell`, `work_dir` or
  `client_dir` past 255 UTF-16 code units (512 bytes with the terminator, 2.2.1.11.1.1 and
  2.2.1.11.1.1.1), a `client_address` past 39 (80 bytes), a `core.client_name` past 15
  (2.2.1.3.2: the GCC encoder refuses it too, #704, while the New License Request sends it whole), more than
  31 static channels (2.2.1.3.4, `gcc::MAX_STATIC_CHANNELS`, which `ClientNetworkData::decode`
  holds too), and capability sets whose Confirm Active is past the 0x7FFF bytes of Send Data user
  data, a `core.ime_file_name` or `core.dig_product_id` past 31 UTF-16 code units
  (`gcc::MAX_CORE_STRING_UNITS`, from which the encoder sizes its 64-byte fields), a time zone
  `standard_name` or `daylight_name` past 31 (`client_info::MAX_TIME_ZONE_NAME_UNITS`, the same),
  and a Bitmap Codecs set with more than 255 codecs (`capability::MAX_BITMAP_CODECS`: its
  one-byte `bitmapCodecCount`; 256 codecs with empty properties make a set of 4869 bytes, as
  measured at triage, inside the 0x7FFF bound, so the length bound alone does not catch them). The
  31 is the encoders' bound, not the spec's: MS-RDPBCGR gives `imeFileName` 31 units and a
  terminator, but `StandardName`, `DaylightName` and `clientDigProductId` 32 with none stated
  (read by #674's `lens` review), so a change to the encoders would move those three to 32. The
  Confirm Active bound is the sum of its parts, not a length read from an encoder's error:
  `connect::confirm_active_pdu_len`, beside the `connect::confirm_active_pdu` it measures for the
  connect and the reactivation, plus `SLOW_PATH_HEADER_LEN` under Standard RDP Security (#702,
  the maintainer's call at #700's close). It is `share::ShareControlHeader::ENCODED_LEN` plus
  `capability::confirm_active_len` of the private `SOURCE_DESCRIPTOR` and the sets;
  `confirm_active_len` and `encode_confirm_active` take the fixed fields' length from one
  constant and the sets' from one helper, which encodes each set's body to measure it (#703), so
  `confirm_active_len` passes on the encoder's refusals not of a length: a Bitmap Codecs set past
  255 codecs (#704), and a revision 2 Bitmap Cache set past five caches or with a cache's
  `NumEntries` past 31 bits (#705); `check_confirm_active` refuses those sets first, and its
  `expect` on the measurement holds.
  The `len` of an `EncodeError::TooLong` names the first field that overflows, not the PDU: `encode_confirm_active` refuses `lengthCombinedCapabilities` with 65544 for a 65568-byte
  Confirm Active.
  Strings count UTF-16 code units,
  the unit the wire writes, so a surrogate pair counts two. The lower maxima 2.2.1.11.1.1 and
  2.2.1.11.1.1.1 give RDP 4.0 to 6.0 servers are not held. The password has no field to bound:
  `ClientInfoConfig` holds none. The Client Info, Client Core Data and Bitmap Codecs encoders
  refuse what their fields cannot carry with `EncodeError::TooLong` and write nothing (#704, the
  maintainer's reversal of #674 at #703's close); each field's bound is in
  [wire-framing](wire-framing.md). `check` keeps its own measurement: its string maxima are the
  spec's, lower than the `cb*` fields', and it names the `ConnectConfig` field before anything is
  sent. `SessionConfig::capabilities`, which the host sets apart from
  `ConnectConfig`, is measured the same way by `SessionStateMachine::new`
  (`advertise::check_confirm_active`, which `check` calls too), and refused as
  `SessionError::Capabilities`, the 64-set bound (#687), the 255-codec bound and the revision 2
  set's five caches and 31-bit counts included: `check` refuses them through the same function, which once the encoder
  refused such a set had to, or a session built with one would reach the reactivation's `expect`
  (#704, #705; #673 left out tying the two lists). `check` refuses a revision 2 set past the
  per-cache maxima before that, so on the connect path only the session's measurement can reach the
  31-bit bound. `SessionStateMachine::new` runs the same per-cache check
  (`advertise::check_bitmap_cache_rev2_entries`, whose one-set check `check_capability_set` runs) after
  `check_confirm_active` and before `Orders::new` allocates `entries + 1` slots a cache, and
  refuses as `SessionError::Capabilities` with `ConnectConfigError::CapabilitySet`: five caches
  of 0x7FFF_FFFF entries aborted #705's test run on a 64 GiB allocation, which no `catch_unwind`
  catches (#706, the maintainer's call at #705's ask-it: the bound connect already applies, not a
  new policy; only the check is shared, and the two lists stay untied as #673 left them). Both `check` and `SessionStateMachine::new` run `check_confirm_active` before
  `check_persistent_bitmaps`, which counts each cache's bitmaps in a five-slot array by cache ID:
  a sixth cache with a bitmap in it is refused there, not indexed past the array (#705, the
  maintainer's call at its check-it). It always counts `SLOW_PATH_HEADER_LEN`, since
  `with_standard_security` can add the header after the machine is built and stays infallible
  (#673, the maintainer's call at triage, 2026-12-02). The reactivation's `expect` so holds for
  any list the session was built with. Its consequence: under TLS, a list whose Confirm Active is
  in (0x7FFF − 12, 0x7FFF] bytes passes `check`, which counts no header there, and is refused by
  `SessionStateMachine::new` once the connect has finished.
- **`STATUSINFO` stays refused, and the Status Info PDU belongs to server redirection (#823) — the
  maintainer's call** (#440, 2026-10-13). Its status codes (2.2.5.2) are broker and VM-pool
  progress: finding, loading and redirecting to a destination (0x401–0x404), a VM loading, waking
  or starting (0x501–0x505). The spec does not place the PDU in the sequence, and 0x404 belongs to
  the window before Demand Active where, as #24 describes it, a broker sends the Redirection PDU
  instead. Measured: with the flag forced on, the standalone WS2019 VM sent no Status Info at any
  stage (one run, with every skipped data PDU printed). FreeRDP's handler decodes it into a
  callback with no connection-state check, unlike its IME Status handler. If one ever arrives
  during licensing, the connect fails today, because the licensing step accepts nothing without
  `SEC_LICENSE_PKT` but a [server redirection](server-redirection.md); that window is #823's too.
- **The defaults advertise NSCodec over Set Surface Bits, with a Multifragment Update set**
  (#150). Adding them to `default_client_capabilities` was the maintainer's call, made on
  the build plan's *"advertise everything we can handle"* (since superseded by ADR-0016) and
  shown against an opt-in-only option;
  it was made **before** two measurements it could not have seen. The Multifragment set then
  went in as a derivation: without it this server sent Set Error Info `0x112F` and closed the
  session before any surface bits, so a default without it would end every 32-bpp legacy
  session. And with the defaults, a legacy session on a server at 32 bpp paints in NSCodec
  surface bits rather than bitmap updates, which the decision did not address by name.
  `SURFCMDS_FRAME_MARKER` is refused: the session decodes and drops markers rather than grouping
  a frame's tiles, and 2.2.9.2.3 gives markers that purpose.
- **Two calls after those measurements were the maintainer's** (#150, judgements). Shown that this
  VM closes a session advertising Surface Commands without a Multifragment Update set, they chose
  **not** to refuse that combination: the evidence is one server's behaviour, not a spec
  obligation, and ADR-0016 Decision 3 covers traffic the core drops, not a server's
  preconditions. Shown that the default NSCodec properties (dynamic fidelity, subsampling,
  colour-loss level 3, FreeRDP's values) make a 32-bpp legacy session lossy, they kept them; a host
  wanting lossless pixels sets the properties or leaves NSCodec out of its capability sets.
- **`DYNVC_GFX` carries an obligation, met since #771.** 2.2.1.3.2: *"Setting this flag requires that
  the client support network characteristics detection"*. The core answers the RTT (#770) and
  bandwidth (#771) requests in the connect and the session. They ride the message channel, which the
  client requests only with `NETCHAR_AUTODETECT` or `HEARTBEAT`, so a host that sets `DYNVC_GFX` alone,
  as the default does, still receives none. The answers do not depend on `NETCHAR_AUTODETECT`;
  why that matters is in [MCS / GCC channel setup](mcs-gcc-channel-setup.md) (#773).
- **Detection is the host's to turn on** (#771): `NETCHAR_AUTODETECT` and connection type 0x07
  (`gcc::CONNECTION_TYPE_AUTODETECT`), which 2.2.1.3.2 pairs. The core checks neither against the
  other, and the defaults stay LAN and off. With 0x07 a server that can determine the connection type
  SHOULD ignore the host's `performanceFlags` (2.2.1.3.2), which the public documentation says.
- **The heartbeat is off by default** (#773). What a connect that asks for it sends is in
  [MCS / GCC channel setup](mcs-gcc-channel-setup.md).

## Code

- `justrdp-pdu/src/capability.rs` — `DemandActive`, `CapabilitySet`,
  `GeneralCapabilitySet`, `BitmapCapabilitySet`, `OrderCapabilitySet`,
  `PointerCapabilitySet`, `InputCapabilitySet`, `VirtualChannelCapabilitySet`,
  `SoundCapabilitySet` (`SOUND_FLAG_BEEPS`, #354), `BitmapCodec`, `BitmapCodecsCapabilitySet`,
  `BitmapCacheCapabilitySet`, `BrushCapabilitySet`, `GlyphCacheCapabilitySet`,
  `OffscreenCacheCapabilitySet` (#357), `MultifragmentUpdateCapabilitySet`,
  `LargePointerCapabilitySet` (#767), `SurfaceCommandsCapabilitySet`, `NsCodecProperties`,
  `CODEC_GUID_NSCODEC`, `CODEC_ID_NSCODEC` (#150), `MAX_BITMAP_CODECS` (#674, refused by the encoder since #704), `encode_confirm_active`,
  `confirm_active_len` (#702), `DemandActive::encode`, `ConfirmActive` (#687)
- `justrdp/src/advertise.rs` — `check`, `ConnectConfigError`, `HONOURED_EARLY_CAPABILITY_FLAGS`,
  `HONOURED_CLIENT_INFO_FLAGS`, `HONOURED_CHANNEL_OPTIONS`, `HONOURED_GENERAL_EXTRA_FLAGS`,
  `HONOURED_DRAWING_FLAGS`, `HONOURED_VIRTUAL_CHANNEL_FLAGS`, `HONOURED_SOUND_FLAGS`,
  `HONOURED_SURFACE_COMMANDS`, `HONOURED_LARGE_POINTER_FLAGS` (#767),
  `HONOURED_MAX_REQUEST_SIZE`, `HONOURED_HIGH_COLOR_DEPTHS`,
  `HONOURED_POST_BETA2_COLOR_DEPTHS`, `HONOURED_SUPPORTED_COLOR_DEPTHS`,
  `HONOURED_BITS_PER_PIXEL`, `check_color_depths`, `check_bitmap_codec`, `check_lengths`,
  `MAX_CLIENT_INFO_STRING_UNITS`, `MAX_CLIENT_ADDRESS_UNITS`, `MAX_CLIENT_NAME_UNITS` (#671),
  `check_confirm_active` (#673), `check_persistent_bitmaps`, `check_bitmap_cache_rev2_entries`
  (#706), `ConnectConfigError::MonitorLayout` (#764)
- `justrdp-security/src/standard.rs` — `SLOW_PATH_HEADER_LEN` (#671)
- `justrdp-tokio/src/lib.rs` — `ConnectFailure::Config`
- `justrdp-pdu/src/share.rs` — `ShareControlHeader`, `ShareDataHeader`,
  `encode_share_control`, `encode_share_data`, `encode_deactivate_all` (#688)
- `justrdp-pdu/src/finalization.rs` — `Synchronize`, `Control`, `FontMap`,
  `Control::check_server_action`, `encode_font_list`, `encode_persistent_key_lists` (#705),
  `FontMap::encode`, `FontList` (#687)
- `justrdp/src/connect.rs` — `ActivationResult`, `Stage`, `confirm_active_pdu` (#671),
  `confirm_active_pdu_len` (#703)
- `justrdp-pdu/src/session_info.rs` — `SaveSessionInfo`
- `justrdp/src/session.rs` — `Phase::Reactivating`, `SessionError::Capabilities` (#673)
- Stage strings: `capability-exchange`, `session-active`

## Reference behaviour

**The server's Demand Active carries 17 sets, none of the four #357 typed** (2026-10-01,
`vm_advertised_bitmap_codecs_and_surface_commands`). Typed: General, Bitmap, Order, Pointer,
Input, Virtual Channel, Multifragment Update, Surface Commands, Bitmap Codecs (NSCodec, RemoteFX,
Image RemoteFX and `CODEC_GUID_IGNORE`). Unread: `0x0009` Share, `0x000A` Color Cache, `0x000E`
Font, `0x0012` Bitmap Cache Host Support, `0x0017` Rail, `0x0018` Window List, `0x001E` Frame
Acknowledge; `0x001B` Large Pointer, unread then, is typed since #767. So the stricter decode of
Bitmap Cache, Brush, Glyph Cache and Offscreen Cache does not reach this server's receive path.

**Advertising a codec is not sending it** (#150, 2026-10-01). The same Demand Active offered
Surface Commands and NSCodec in July, which read as a proof path; the server still sent no
Surface Bits to a client advertising both, because it capped every non-EGFX session at 16 bpp.
FreeRDP 3.31 (`+nsc /bpp:32`) got 16 bpp and no Surface Bits too. With the VM's *Limit maximum
color depth* policy at 32 bpp the server answers a legacy session at 32 bpp, even one asking 24,
and paints it in NSCodec Set Surface Bits — given a Multifragment Update set, without which it
closed with Set Error Info `0x112F`. It sent Frame Markers only when `SURFCMDS_FRAME_MARKER` was
advertised, and needed no Frame Acknowledge set. The capture is
`justrdp/tests/fixtures/session/nscodec-surface-bits.bin`.

Opened by #252. It read **"None"** until then, with the note that this was the
territory where the absence cost most — and it did: #252 opened on the premise
*"the real VM sends all four finalization replies, in order"*, which nothing in
the repo could confirm or deny.

**What the real server sends** — captured 2026-08-25 via
`JUSTRDP_CONNECT_CAPTURE_FILE` (server-to-client only, hence commitable), four
activations across two tests, **identical on the connect leg and the
reactivation leg**:

```
DEMAND_ACTIVE
SYNCHRONIZE   messageType=1   targetUser=0
CONTROL       action=0x0004 (Cooperate)        grantId=0     controlId=0
CONTROL       action=0x0002 (Granted Control)  grantId=1007  controlId=0x03EA
FONT_MAP      mapFlags=0x0003  entrySize=4
```

`grantId` is the MCS user channel and `controlId` is the server channel — the two
values `[MS-RDPBCGR]` 2.2.1.21 marks MUST. Pinned as
`justrdp-pdu/tests/fixtures/connect/finalization-replies.bin`, walked by
`a_real_servers_finalization_replies_decode_in_order`. **One WS2019 box on one
advertised config**: it proves what *this* server sends, never what servers send
(see [capture coverage follows what we advertise](../invariant/capture-coverage-follows-what-we-advertise.md)).

**What the references require of the client.** The `[MS-*]` half is thinner than
it looks: 1.3.1.1 phrases every finalization rule as a *server* obligation
("is sent in response to", "is sent after transmitting"), and the client-side
processing sections 3.2.5.3.19–.22 are one sentence each plus a MUST-ignore
field list — **no ordering obligation, no arrival precondition**, and §3.2.1's
abstract data model has no finalization-arrival variable. So the spec does not
answer the question this territory kept asking.

FreeRDP does track arrival (`finalize_sc_pdus`, `rdp_handle_sc_flags` in
`libfreerdp/core/rdp.c`), and two things about it are routinely misread:

- **It is a completeness gate, not an ordering gate.** The flag word is only
  ever OR-ed and is cleared solely at reset, so out-of-order replies still
  satisfy every rung, one PDU behind.
- **It never fails.** The else branch warns and leaves `status` untouched, so a
  missing reply parks the client on the rung rather than dropping the session.
  It **did** fail once: `ff2509bbc4e9` (2022-11-29, *"relax sc flags state
  checks"*) deleted `status = STATE_RUN_FAILED` one day after FreeRDP#8458 — an
  xrdp resolution change disconnecting on the reactivation leg.

IronRDP tracks nothing: one flat wait state, `FontMap → Finished`.

**What justrdp does with that** (#252): no completeness gate — the Font Map alone
reaches session-active, deliberately — but the field values the spec does fix are
checked, identically on both legs.

**What the activation differentials still catch on `ironrdp-pdu` 0.11** (#587).
`justrdp-pdu/tests/differential_activation.rs` decodes our Confirm Active
(`our_confirm_active_with_default_capabilities_decodes_in_ironrdp`) and our Synchronize, Control and
Font List (`our_finalization_batch_decodes_identically_in_ironrdp`) with `ironrdp_pdu::decode`.
Reading the 0.9 → 0.11 diff of the Share Control and Share Data headers, `CapabilitySet` and the
finalization PDUs found no relaxation that reaches these frames:

| What 0.11 changed (file in 0.11's `src/rdp/`) | Why it does not reach our frames |
|---|---|
| `shareId` is read only when 4 bytes remain after the 6-byte header (`headers.rs:345`) | every frame here has more than 4 bytes there, so it is read as in 0.9; the Confirm Active test asserts it |
| a Data PDU may declare a `totalLength` below its content for an empty Update or Pointer (0) or a Server Font Map (18) (`headers.rs:364`, `:376`) | we send neither; a short length on Synchronize, Control or Font List is still refused |
| `pduType` `0xA` (Server Redirection) decodes where 0.9 refused it | both tests match the variant they expect, so a frame typed `0xA` still fails |
| a non-zero Input `keyboardType` outside 1..7 reads as `Some` (`capability_sets/input/mod.rs:104`) | 0.9 read it as `None` without refusing it, and neither test asserts it |
| stricter: a Share Data PDU with a compression flag stays an undecoded `Compressed` body (`headers.rs:550`); Rail and Window List sets must have their exact length (`capability_sets/mod.rs:586`, `:593`) | a compression flag from our encoder now fails the finalization test's variant match, where 0.9 parsed the body anyway |

The other sets our Confirm Active carries decode as in 0.9 apart from error context. Both tests
still discriminate; no owned check was added. The licensing frames in the same file are in
[licensing](licensing.md).

## Cross-cutting invariants

- [What we advertise, we must implement](../invariant/what-we-advertise-we-must-implement.md)
  — this territory builds the Confirm Active capability sets, which are the general form of
  the rule: every set sent here tells the server which orders and surface commands it may now
  use, and a set advertised past what the client handles produces dropped traffic rather than
  an error.
- [A decoded field with no reader is an unstated decision](../invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md)
  — the discovery site. `Synchronize.messageType` was discarded under a spec citation the
  spec does not make, and a server `Control.action` was decoded and dropped; both closed by
  #252, both rejected by both references.
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — every PDU
  this territory parses is server-supplied: the Demand Active capability walk, the Share
  headers, and the three finalization replies. **Listed only from #237 onward, and the
  omission is the finding**: `finalization`'s three parsers had neither artifact and appeared
  in no uncovered list either, because this edge was the one place a reader would have been
  sent from. `check_map.py`'s reciprocity gate cannot catch that — it verifies that the edges
  which *exist* run both ways.
- [Capture coverage follows what we advertise](../invariant/capture-coverage-follows-what-we-advertise.md)
  — this territory builds the advertised config, so it is where a capture's coverage is
  decided, one connect sequence before anything is observed.

## Blast radius

- [Session loop & PDU dispatch](session-loop-dispatch.md) — receives `share_id`,
  the capability sets and the leftover bytes; every one of the three is a contract.
  **And a fourth since #252**: it re-runs this territory's finalization parsers on the
  reactivation leg, `Control::check_server_action` included, so a change to what a server
  reply may contain moves `session.rs` too. That edge was silent before #252, and the
  silence is what let the two legs disagree. **A fifth since #673**: `SessionStateMachine::new`
  measures the capability sets with `advertise::check_confirm_active`, so a change to that
  measurement moves what the session constructor refuses.
- [Framebuffer & frame delivery](framebuffer-frame-delivery.md) — allocated from
  the negotiated size, and reallocated on reactivation.
- [Drawing orders](drawing-orders.md) — the Order and Revision 2 rows decide which orders can
  arrive, and `Orders::new` sizes the caches from the advertised Revision 2 set.
- [Bitmap codecs](bitmap-codecs.md) — `BitmapCodecsCapabilitySet` decides which
  decoders can be reached at all (the VM's advertised set bounds what is provable).
- [EGFX graphics pipeline](egfx-graphics-pipeline.md) — the two graphics paths this territory
  can invite share one framebuffer. Measured on the VM, a server that negotiates EGFX sends no
  legacy graphics, surface commands included (#150), so they do not paint one session together.
- [PDU constants & flag tables](pdu-constants.md) — capability type codes and their
  flags.

## Known holes / open

- **Client-initiated resize via Deactivation–Reactivation is only half-built** — the
  inbound request handler is missing (IronRDP's `ironrdp-displaycontrol` pushes and does not
  pull). The resize to several monitors is built since #765.
- Drawing orders are built for the bitmap cache path alone (#460, [drawing
  orders](drawing-orders.md)); every other order stays refused at the advertisement.
- ADR-0009's tolerance for drawing orders, which the record says is not yet exercised, is
  exercised since #460: an order the client did not advertise is painted with a warning, and
  one it cannot decode ends the update without ending the session.
