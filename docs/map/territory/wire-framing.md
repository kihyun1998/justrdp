# Wire framing primitives

## What it is

The bottom of the stack: deciding where one message ends and the next begins, and
the two ASN.1-ish encodings the connect sequence needs. TPKT headers, X.224 data
TPDUs, the fast-path header (which is distinguished from a TPKT header by its first
byte), and the BER/PER readers used by MCS and GCC. Everything else in the repo is
built on the assumption that this layer hands it exactly one well-delimited message.

## Governing decisions

**None.** No ADR is about framing.

Adjacent but not governing: [ADR-0002](../../adr/0002-dependency-boundary.md)
decides that no external ASN.1 crate is pulled in — which is *why* BER and PER are
hand-rolled here, but it decides the dependency, not the encoders.

## Design model

- **Framing is length-first and must be safe before it is correct.** `frame_len`
  answers "do I have a whole message yet?" from a partial buffer; every caller feeds
  it attacker-controlled bytes, so it returns a need-more-bytes answer rather than
  panicking or over-reading.
- **Fast-path and slow-path are distinguished by the first byte** (`is_fastpath`).
  A misread here silently reinterprets a graphics stream as a TPKT header.
- **`ReadCursor` is the single read primitive**, and it is read-side only for now —
  there is no `WriteCursor` and no object-safe `Encode`/`Decode` trait pair; encoders
  build `Vec<u8>` directly. Two helpers beside the readers `cursor::read_utf16_fixed` and
  `utf16_string` write the null-terminated UTF-16 strings named here: `cursor::put_utf16_fixed` a
  fixed-width field (the Client Core Data strings, the time zone names, the clipboard file name
  (#705) and a short format name), and `cursor::put_utf16_nul` a variable-length one (the Client
  Info strings, a long format name and the `rdpdr` computer name, #707). Both refuse a string
  holding U+0000 with `EncodeError::InvalidField`, since the reader ends the string at the first
  null unit and would hand back a shorter one (#706), or, in a long Format List, read what follows
  as another format (#707). Their ANSI counterparts `cursor::put_ansi_nul` and `put_ansi_fixed`
  (#708) refuse it the same way: `license::encode_new_license_request` writes its
  `ClientUserName` and `ClientMachineName` through `put_ansi_nul` (#707, #708), and
  `gcc::ChannelDef::new` its fixed-width 8-byte name through `put_ansi_fixed`, returning
  `Result<Self, EncodeError>` (`TooLong` past 7 characters, `InvalidField` for a name that is
  not ASCII or holds U+0000; the signature was the maintainer's call at #708's question,
  2026-12-14). `ChannelDef::name` is a public byte array, so `ClientNetworkData::encode_into`
  also refuses, writing nothing, a name with a byte other than NUL after a NUL
  (`ChannelDef::name_holds_nul`, `InvalidField`), and a name whose last byte is not NUL
  (`ChannelDef::name_unterminated`, #710), which `[MS-RDPBCGR]` 2.2.1.3.4.1 requires
  null-terminated: with no NUL before it, that is an 8-character name, so it is refused with the
  `TooLong` `ChannelDef::new` gives the same name (`len: 8, max: 7`). The RD Gateway's `tsgu::UnicodeString::from_str_nul` and
  `PaaCookie::from_token` write through `put_utf16_nul` and return `Result` (#708). The maintainer
  set the rule's unit to every null-terminated string at #706's ask-it (2026-12-14); these are
  the writers #706, #707 and #708 hold to it. **One exception, the maintainer's call at #707's
  ask-it (2026-12-14)**: `cliprdr::encode_unicode_text` writes `CF_UNICODETEXT` data as given,
  U+0000 included, since it is text a user copied rather than a name, and Windows ends it at its
  first null too, so refusing it would fail a paste that works locally.
- **The encoders named here refuse what their length fields cannot carry; they never truncate.**
  `fastpath::encode_pdu` refuses an update past its 16-bit `size` and a PDU past the 15-bit
  header length (0x7FFF bytes); `share::encode_share_control` and `encode_share_data` refuse a
  `totalLength` or `uncompressedLength` past 65535 (#700). `per::write_length` takes the length
  as `usize` with the field it names and refuses one past `per::MAX_LENGTH` (0x7FFF), so no caller
  casts it to `u16` first; `ber::write_octet_string` refuses a value past 65535 bytes, the most
  the `0x82` length form carries; `gcc::encode_conference_create_request` and
  `mcs::encode_connect_initial` refuse GCC blocks whose `connectPDU` is past 0x7FFF bytes, which
  holds the Connect-Initial's own BER lengths inside 65535 too; `capability::encode_confirm_active`
  refuses a `lengthSourceDescriptor` or `lengthCombinedCapabilities` past 65535 (#702), and more
  capability sets than the `MAX_CAPABILITY_SETS` (64) `ConfirmActive::decode` reads (#687). `tpkt::encode` refuses a frame past 65535 bytes; `CapabilitySet::encode` a set
  past its `lengthCapability`; `gcc::ClientGccBlocks::encode` a block past its
  `TS_UD_HEADER.length`, which only the Network block's channels reach (5460 fit);
  `license::encode_new_license_request` and `encode_platform_challenge_response` a blob past its
  `wBlobLen` or a message past its `wMsgSize`; `rdpsnd::encode_client_formats` a body past its
  `BodySize`. `per::write_octet_string` and `write_numeric_string` pass `write_length`'s refusal
  on as it comes, and refuse a string shorter than its SIZE lower bound with
  `EncodeError::InvalidField` (#703). `gcc::ClientCoreData::encode_into` refuses a `clientName`
  past 15 UTF-16 code units and an `imeFileName` or `clientDigProductId` past 31, the widths of
  their fixed fields with a null terminator; `client_info::ClientInfo::encode_body_into` and
  `encode` a string past the 65535 bytes of its `cb*` length and a time zone name past 31 code
  units; `CapabilitySet::encode` a Bitmap Codecs set past the 255 its `bitmapCodecCount` carries;
  `egfx::encode_caps_advertise` more than 65535 capsets, `egfx::wrap_uncompressed` a blob past
  65535 segments of 65535 bytes, and `rdpdr::encode_client_capabilities` more than 65535 sets
  (#704). `cliprdr::encode_file_list` refuses a file name past 259 UTF-16 code units, the width
  of its 520-byte field with a null terminator; `finalization::encode_persistent_key_lists` more
  than five caches or a cache past the 65535 keys its `totalEntriesCacheN` states;
  `CapabilitySet::encode` a revision 2 Bitmap Cache set past five caches or a cache whose
  `NumEntries` is past its 31 bits (#705); `encode_persistent_key_lists` refuses five totals
  past the 262,144 `[MS-RDPBCGR]` 2.2.1.17.1 allows together, which the core, holding the five
  caches to `BITMAP_CACHE_REV2_MAX_ENTRIES`, cannot reach (#706). An `_into` encoder that refuses leaves `out` as it
  was. Each refusal past a length, a count or a fixed width is an `EncodeError::TooLong`.
  One encoder cuts, because the spec requires it: `cliprdr::encode_format_list` without long
  format names writes each name into its 32-byte `formatName` cut to 15 UTF-16 code units and a
  null terminator, since `[MS-RDPECLIP]` 2.2.3.1.1.1 says a name that does not fit "MUST be
  truncated" (#706). It cuts after the last whole character within 15 units, so a surrogate pair
  is never split into a unit the receiver reads as U+FFFD, and refuses a name holding U+0000
  wherever it is, kept or cut, so a name is refused in both forms alike (#707).
  The connection-setup encoders a host's test server writes refuse the same way (#687):
  `gcc::ServerNetworkData::encode_into` more channel IDs than its 16-bit `channelCount`,
  `ServerSecurityData::encode_into` a server random or certificate past its 32-bit length,
  `ConferenceCreateResponse::encode` blocks whose `connectPDU` is past 0x7FFF bytes, and
  `capability::DemandActive::encode` a `lengthSourceDescriptor` or `lengthCombinedCapabilities`
  past 65535 and more capability sets than the `MAX_CAPABILITY_SETS` its decoder reads, through
  the writer `encode_confirm_active` shares, each an `EncodeError::TooLong`. The values they refuse that fit their fields are in
  [MCS / GCC channel setup](mcs-gcc-channel-setup.md).
  The New Pointer encoder a host's test server writes refuses what the client's shape decoder
  refuses (#701): `pointer::encode_pointer_attribute` refuses, with `EncodeError::InvalidField`
  naming `TS_COLORPOINTERATTRIBUTE.lengthXorMask` or `.lengthAndMask`, an XOR mask that is not
  `height` scan lines of `width × xorBpp` bits and an AND mask that is neither empty nor
  `height` scan lines of `width` bits, each scan line padded to 2 bytes (`[MS-RDPBCGR]`
  2.2.9.1.1.4.4), as `justrdp_codecs::pointer::decode_pointer` does: both take a scan line's
  length from `pointer::mask_scan_line_len` (#760). At zero width or height
  the two differ: `decode_pointer` returns no pixels before it reads the masks, so it takes any,
  and the encoder takes only empty ones, since a scan line count of 0 makes 0 bytes. FreeRDP's
  reader agrees with the encoder: `s_update_read_pointer_color` (`libfreerdp/core/update.c`,
  master `6503d05`) compares a non-empty mask with scan line size × height and fails the update
  when they differ. An `xorBpp` the codec cannot decode is not refused.
  The dynamic channels' server-direction encoders refuse the same way (#689):
  `egfx::encode_reset_graphics` more than the 16 monitors `[MS-RDPEGFX]` 2.2.2.14 allows,
  `egfx::encode_wire_to_surface_1` and `egfx::encode_wire_to_surface_2` (#712) a PDU past its
  32-bit `pduLength`, and
  `egfx::Avc420BitmapStream::encode` a `qp` past its 6 bits or regions past its 32-bit
  `numRegionRects`, each an `EncodeError::TooLong`; `dvc::encode_create_request` refuses a
  channel name holding U+0000 with `EncodeError::InvalidField`. The core calls none of them: they
  write what a server sends. `dvc::encode_data`, which both directions use for Data, refuses a
  message past `u32::MAX` bytes, which its Data First's 32-bit `Length` cannot announce, with
  `EncodeError::TooLong` (#713). The core reaches it only through `send_dynamic_channel`, whose
  host message nothing else bounds, and passes it on as `DynamicChannelError::Encode`; what the
  core itself sends on a dynamic channel, a 20-byte Frame Acknowledge, a Caps Advertise held by
  its capset count and a Monitor Layout of at most 656 bytes (16 monitors), is far inside it and goes
  through `justrdp`'s `dvc::encode_own_message`, which expects success. The boundary is tested on
  `error::u32_length` alone (#716): the refusal naming `DYNVC_DATA_FIRST.Length` takes a message past
  4 GiB, and no test makes one. A call site that writes `message.len() as u32` instead of the
  checked length fails `clippy -D warnings` on the unused `total_length` (measured, #713).
  `displaycontrol::encode_monitor_layout` refuses more than 107,374,181 monitors with
  `EncodeError::TooLong` naming `NumMonitors` (#715): its 32-bit `Length` counts 16 + 40 bytes
  a monitor, so it runs out long before `NumMonitors` does, and one more monitor would be written
  as a `Length` of 0. The core sends at most 16 monitors and expects success. The test drives the count
  through the length computation, not 107 million monitors.
  `egfx::encode_caps_advertise` and `egfx::encode_caps_confirm` refuse a `CapSet::Flags` of
  version 10.1 with `EncodeError::InvalidField` naming `RDPGFX_CAPSET.version` (#718):
  `[MS-RDPEGFX]` 2.2.3.4 fixes 10.1's `capsDataLength` at 0x10, `decode_client_all` refuses a
  four-byte 10.1 (#714), and `CapSet::Version101` is how 10.1 is written. The Caps Advertise
  refuses before it writes anything. The core reaches neither: its `EgfxConfig` advertises no
  10.1 and refuses one as `NotAdvertisable`.
  The static channel and clipboard encoders refuse the same way, each an `EncodeError::TooLong`
  (#717): `svc::encode_chunks` and `encode_chunks_show_protocol` a message past `u32::MAX`
  bytes, which the 32-bit `length` every chunk's `CHANNEL_PDU_HEADER` repeats cannot announce.
  Every clipboard PDU travels as one such message, so `cliprdr::encode_format_list`,
  `encode_format_data_response` and `encode_file_contents_response` refuse a body past
  `u32::MAX` − 8 bytes, the PDU's 8-byte header aside, and check that length before they copy
  the host's data; `encode_file_list` refuses more than 7,255,012 descriptors, the most whose
  Format Data Response still fits. A bound at `dataLen`'s own `u32::MAX` let 8 bytes through
  that `send_channel` then refused after the clipboard helper had acted (#717's lens review,
  probed). The other clipboard encoders write a fixed body of at most 28 bytes and expect
  success, a failed response's `encode_format_data_failure` and `encode_file_contents_failure` (#716)
  among them. How the core passes these refusals to the host is in `virtual-channels.md`. What the
  core chunks itself, a drdynvc PDU that fits one 1,600-byte chunk, is far inside the limit. As
  with #713 the tests check the lengths, not a 4 GiB message; writing `message.len() as u32` or
  `len as u32` in place of the checked length fails `clippy -D warnings` on the unused
  `total` or `data_len` (measured, #717).
  **Clippy holds the rule in `justrdp-pdu`'s library since #720**: `cast_possible_truncation` is on
  there ([Supply chain & gates](supply-chain-and-gates.md)), so a new narrowing cast fails the gate.
  A cast the code bounds is written so it cannot cut, or allowed at its own line with the bound in
  the attribute's `reason`. What #720 made refuse, each an `EncodeError::TooLong`:
  `audin::encode_formats` a PDU past its 32-bit `cbSizeFormatsPacket`, and a format whose extra
  bytes pass 65535, its 16-bit `cbSize`, which nothing else bounds in that PDU;
  `client_info::encode_security_exchange` a `length` past 32 bits;
  `gcc::ClientNetworkData::encode_into` a `channelCount` past 32 bits. The `rdpdr` encoders count
  the whole message, as the clipboard's do, since each travels as one static channel message of at
  most `u32::MAX` bytes: `encode_client_name` a `ComputerNameLen` past `u32::MAX` − 16;
  `encode_device_list_announce` a device list past `u32::MAX` − 8 bytes, 20 a device and its data
  (`device_list_fits`); `encode_device_list_remove` more than 1,073,741,821 IDs;
  `encode_directory_entry` a `FileNameLength` past `u32::MAX` − 113, the same bound for both classes
  (`directory_entry_name_fits`); `length_prefixed` a buffer past `u32::MAX` − 20;
  `encode_volume_information` a `VolumeLabelLength` or `FileSystemNameLength` past 32 bits. The
  tests check the lengths, not a 4 GiB message. How the core passes the `rdpdr` ones to the host is
  in [Device redirection](device-redirection.md). The core reaches none of the others: its audio
  input formats are the server's, taken at most once each, its Security Exchange carries one RSA
  block, and `advertise::check` holds the channels first.
  With `capsSetCount` held, a Caps Advertise's 32-bit `pduLength` is at most 8 + 2 + 65535 × 24
  bytes; with `segmentCount` held, `wrap_uncompressed`'s `uncompressedSize` is at most
  0xFFFE0001, inside its 32 bits, and each segment's size at most 65536 (#704). The core reaches
  none of the #704 refusals: `advertise::check` holds the Client Info and Client Core Data
  strings below their fields and the codecs to 255, the Graphics Pipeline advertises each honoured
  version at most once, and device redirection sends four capability sets. Nor the #705 ones:
  `Clipboard::announce_files` refuses a name past 259 units first,
  `advertise::check_persistent_bitmaps` holds each of the five caches' keys to 65535, and
  `advertise::check_confirm_active` refuses a revision 2 set past its fields. Nor the U+0000
  refusals (#706, #707): `advertise::check` refuses one in the Client Core Data strings, the time
  zone names and the Client Info strings (`ConnectConfigError::Nul`), which holds the New License
  Request's user and client names too; `Clipboard::announce` and `announce_files` in a format
  name (`BadFormatName`) and `announce_files` in a file name; `DeviceRedirection::new` in the
  computer name (`DriveError::ComputerName`); each first. Nor the #708 ones: `advertise::check`
  refuses a channel name with a byte other than NUL after a NUL
  (`ConnectConfigError::Nul { field: "channels" }`), and `GatewayStateMachine::new` a
  `client_name` or `target_host` holding U+0000 (`GatewayConfigError::Nul`), or a `target_host`
  holding another control character (`GatewayConfigError::ControlCharacter`, #822), each first.
  `input::encode_fastpath_input` needs no check: 1–255 events of at most 7 bytes each make at
  most 1789 bytes, inside the 15-bit length.
  Nor do a Bitmap Codecs set's `codecPropertiesLength` and, in the audio output's Client Audio
  Formats, an audio format's `cbSize`: each
  counts bytes inside the length that encloses it, which is refused first, so a codec's properties
  reach the wire at most 65511 bytes and one format's extra bytes at most 65497 (#703, measured by
  its boundary tests), and `wNumberOfFormats` counts formats of at least 18 bytes each inside
  `BodySize`. The core reaches none of these refusals: its TPKT payloads are
  `mcs::encode_send_data_request`'s, refused past 0x7FFF, the Connect-Initial, whose `connectPDU`
  is refused past 0x7FFF, or fixed-size, and the client's audio formats are server formats taken
  at most once each, so its body is no longer than the server's.
  A fast-path update too large for one PDU is refused, not split into `FP_FRAGMENT_FIRST/NEXT/LAST` sections: no consumer needs
  fragmentation (a host's test server sends 64×64 tiles, which fit). ironrdp-pdu 0.11.0
  does not split either; its `FastPathHeader` refuses only a length past `u16::MAX`
  and writes one in 0x8000..=0xFFFF as `length | 0x8000` (`per::write_long_length`),
  dropping the top bit.
- **BER and PER are implemented only as far as the connect sequence needs.** They
  are not general codecs, and nothing says so at their module boundary.

## Code

- `justrdp-pdu/src/tpkt.rs` — `encode`, `decode`, `frame_len`
- `justrdp-pdu/src/x224.rs` — `encode_data`, `decode_data`,
  `encode_connection_request`, `decode_connection_confirm`
- `justrdp-pdu/src/fastpath.rs` — `is_fastpath`, `frame_len`, `decode_updates`,
  `encode_pdu`
- `justrdp-pdu/src/cursor.rs` — `ReadCursor`, `utf16_string`, `read_utf16_fixed`, `put_utf16_fixed` (#705),
  `put_utf16_nul`, `refuse_nul` (#707), `put_ansi_nul`, `put_ansi_fixed`, `HOLDS_NUL` (#708), `put_counted` (#829),
  `counted_body` (#793), the bound of a body whose header gives the message's length
- `justrdp-pdu/src/ber.rs` — `read_length`, `read_integer`, `read_octet_string`, `write_octet_string`,
  `read_sequence_tag`, `read_application_tag`, `read_bool`, `read_enumerated`
- `justrdp-pdu/src/per.rs` — `read_length`, `write_length`, `MAX_LENGTH`, `read_choice`, `read_enum`,
  `read_octet_string`, `read_numeric_string`, `read_object_id`, `read_u16`,
  `read_padding`
- `justrdp-pdu/src/error.rs` — `DecodeError`, `EncodeError` (#670), `length_up_to` (#720)

## Reference behaviour

**None.** No verified external-fact store.

## Cross-cutting invariants

- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) —
  this territory is the invariant's widest surface: every byte in the process passes
  through it.

## Blast radius

- [RD Gateway](rd-gateway.md) — `tsgu` reads its packets through `ReadCursor`, and the
  gateway's bytes are framed by `packetLength` before a TPKT frame is seen.
- [Session loop & PDU dispatch](session-loop-dispatch.md) — its read loop is built
  on `frame_len` / `is_fastpath`.
- [MCS / GCC channel setup](mcs-gcc-channel-setup.md) — the consumer of BER and PER, except
  `per::write_length`, which writes a fast-path PDU's length too.
- [X.224 negotiation](x224-negotiation.md) — the connection request/confirm framing.
- [Virtual channels](virtual-channels.md) — chunk lengths sit inside these frames.
- [Adapter drive loop](adapter-drive-loop.md) — decides how much to read before
  handing bytes over, so a framing change is a read-loop change.

## Known holes / open

- **No `WriteCursor` / `Encode` trait pair** — stated in the module doc as "for
  now"; encoders duplicate bounds logic instead.
- BER/PER coverage is need-driven and undocumented: nothing states which subset is
  supported, so a new PDU can silently need a missing primitive.
- Fast-path *input* encoding and fast-path *update* decoding live in the same module
  with no separation of the client-sent from the server-sent halves.
