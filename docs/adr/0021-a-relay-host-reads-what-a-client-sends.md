# 0021 — A relay host reads what a client sends, and that is not a server role

- Status: Accepted
- Date: 2026-11-30
- Kind: **judgement**. The maintainer chose it; a better derivation does not reopen it.
- Issue: #668

## Context

A relay host is the server to an unmodified RDP client (`mstsc.exe`) and the client to the target.
`justrdp-pdu` encoded what a client sends and decoded what a server sends, and nothing else, so the
relay host took the opposite direction of five connection-setup PDUs from IronRDP's `ironrdp-pdu`:
the X.224 Connection Request (decode), the X.224 Connection Confirm (encode, the response and the
failure), the MCS Connect-Initial (decode), the MCS Send Data Request (decode) and the MCS Send Data
Indication (encode). Its one other production use of `ironrdp-pdu` is the Client Info PDU, which
`ClientInfo::decode` already covered.

These were the last gap on justrdp's side of that host's production code: its CredSSP leg has
`justrdp_tokio::run_credssp` (#614) to move to and its RD Gateway leg `open_gateway` (#613, #666).
Dropping IronRDP from the host needs those moves as well, and its tests use IronRDP after them.

## Decision

1. **The five codecs live in `justrdp-pdu`, unconditionally**: no feature and no new crate, and
   `justrdp-pdu` keeps no dependency. They are `x224::decode_connection_request` with
   `nego::NegRequest::decode`, `x224::encode_connection_confirm` with `nego::encode_neg_rsp` and
   `nego::encode_neg_failure`, `mcs::decode_connect_initial` with
   `gcc::decode_conference_create_request`, `mcs::SendDataRequest::decode`, and
   `mcs::encode_send_data_indication`.
2. **They are wire codecs, not a server role.** Nothing in `justrdp` or `justrdp-tokio` calls them,
   and no state machine accepts a connection, runs server licensing or answers a capability exchange.
3. **Every decoder among them reads untrusted input**, now from a client, so each has a no-panic
   property and a fuzz target, and a round-trip property where an encoder exists (ADR-0008). `ClientInfo::decode` got both too, since a relay host
   feeds it a client's bytes.
4. **`NegResponse::decode` still drops the `RDP_NEG_RSP` flags**, and `encode_neg_rsp` takes them
   as an argument. *(Superseded by #764, 2026-12-21: `NegResponse::Selected` keeps `flags`, which
   the connect reads for `EXTENDED_CLIENT_DATA_SUPPORTED`.)* A field on `NegResponse` would have been decoded and read by nothing in this
   repository (`docs/map/invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md`).

## What the maintainer was shown

A `lens` pass over three options, with a read-only look at the relay host's code and `cargo tree`:

- **In `justrdp-pdu`, unconditionally** (chosen). For: a consumer exists now, and the move follows
  #597, #608 and #614. Cost: this record, the client-only lines that had to change, and the
  `RDP_NEG_RSP` flags question in 4.
- **Behind a feature of `justrdp-pdu`.** With no dependency to keep out, a feature only hides API.
  The crate's two existing features are for tests and fuzzing, and a third adds a CI build and lint.
- **Nowhere.** The host keeps `ironrdp-pdu`, or its own BER/PER outside justrdp's fuzz lane.

A crate of its own was ruled out by the ADR-0001 Amendment: the crate count grows only when a
dependency must be kept out or a consumer needs a part alone, and neither holds.

## Consequences

- "Every encoder in `justrdp-pdu` writes client-to-server" is no longer true. The Connection
  Confirm, the negotiation response and the Send Data Indication are encoded for the other peer.
- A relay host inherits two limits, recorded in `docs/map/territory/mcs-gcc-channel-setup.md`:
  the client core block `ClientCoreData::decode` accepts, and the Send Data writer's length bound:
  user data over 0x7FFF bytes is refused with `EncodeError::TooLong` (#670), and larger user data
  needs MCS segmentation, which is not built.
- The test vectors are `[MS-RDPBCGR]` 4.1's annotated dumps (the `spec_vectors` tests in `x224.rs`
  and `mcs.rs`). No capture of `mstsc.exe` was taken.

## What this did not cover

- **A server role**: accepting connections, server licensing, sending a Demand Active or reading a
  Confirm Active, or any state machine on the server side.
- **Server-direction PDUs beyond these five.** The Connect-Response, Attach User Confirm and Channel
  Join Confirm a relay host does not encode are not added, and adding one is a new call.
- **The in-repo test helpers that encode server PDUs with `ironrdp`** (ADR-0011's R2 role).
  `server_io_frame` in `justrdp/src/connect.rs` encodes a Send Data Indication, which now has an
  encoder of ours; the other three helpers encode PDUs this record does not add. None was moved.
  **Note (2026-12-11, #688):** under the amendment's decision 5, `server_io_frame` now encodes with
  `mcs::encode_send_data_indication`, after a test asserted its bytes equal `ironrdp`'s.
  **Note (2026-12-15, #687):** the amendment's connection-setup encoders now exist, and the other
  three helpers, with `iron_connect_response_echoing` and `standard_connect_response`, encode with
  them, after tests asserted their bytes equal `ironrdp`'s.
- **The relay host's own migration.**

## Amendment (2026-12-09, #684): a host's in-process test server is the second consumer

### Context

A desktop host that moves from IronRDP to justrdp in one change (epic #685) loses its in-process
test server with IronRDP. That server runs IronRDP's acceptor, its EGFX and Display Control servers
and its server-side encoders. IronRDP cannot stay as a test-only dependency beside justrdp:
`ironrdp-connector` 0.12.0 pins `picky =7.0.0-rc.26` and `sspi` 0.23.1 pins `=7.0.0-rc.27`, and
Cargo refuses to resolve both, also from a dev-dependency (measured with `cargo generate-lockfile`,
2026-12-09). IronRDP's master has moved to rc.27, but the release prepared on 2026-12-09 does not
publish `ironrdp-connector`.

### Decision

1. **The codecs the test server needs enter justrdp, in both directions.** The scope is what that
   host's test server sends and reads, read from its code:
   - sent, connection setup: the MCS Connect-Response with the GCC Conference Create Response and
     the server data blocks, the Attach User Confirm, the Channel Join Confirm, the licensing Error
     Alert with `STATUS_VALID_CLIENT`, the Demand Active, and the server's Synchronize, Control and
     Font Map;
   - sent, session: Share Control and Share Data on a Send Data Indication, Shutdown Denied, Set
     Error Info, Deactivate All, the MCS Disconnect Provider Ultimatum, fast-path update framing with
     the Bitmap Update and the Hidden, Default and New Pointer updates, and static virtual channel
     chunking toward the client;
   - sent, dynamic channels: the DRDYNVC Capabilities Request, Create Request and Data, the Display
     Control Capabilities PDU, and the EGFX Capabilities Confirm, Reset Graphics, Create Surface,
     Map Surface to Output, Start Frame, WireToSurface1 (uncompressed, and AVC420 with its
     metablock) and End Frame;
     **Note (2026-12-15, #712):** the test server also sends a WireToSurface2 (RemoteFX
     Progressive), found while building #689; #712 added its encoder.
   - read from the client: the Erect Domain, Attach User and Channel Join requests, the Confirm
     Active, the client's Synchronize, Control and Font List, the Shutdown Request, the Refresh Rect,
     the MCS Disconnect Provider Ultimatum, fast-path input, the DRDYNVC Capabilities Response,
     Create Response and Data, the EGFX Capabilities Advertise and Frame Acknowledge, and the Display
     Control Monitor Layout;
   - the RDP 6.0 planar encoder, in `justrdp-codecs`.

   A codec justrdp already has is reused, not doubled; `egfx::wrap_uncompressed` is one. The H.264
   bitstream the test server sends is built by the host and stays out.
2. **Decision 2 stands.** No state machine accepts a connection, runs server licensing or answers a
   capability exchange. The host writes its accept sequence on these codecs, and its CredSSP accept
   on `sspi`'s `CredSspServer`.
3. **Decision 1's placement holds**: PDUs in `justrdp-pdu`, the planar encoder in `justrdp-codecs`
   (the ADR-0001 Amendment), with no feature. There is still no dependency to keep out.
4. **Decision 3 holds for every new decoder**: a no-panic property and a fuzz target each, and a
   round-trip property where an encoder exists (ADR-0008). A new encoder is also checked by
   `ironrdp`'s decoder reading its bytes (ADR-0011's R3 role).
5. **justrdp's own test helpers that encode server PDUs with `ironrdp` move onto the new
   encoders** in the same work: the `iron_*` helpers, `server_io_frame` and
   `standard_connect_response` in `justrdp/src/connect.rs`. Each first asserts that our bytes equal
   `ironrdp`'s, then drops `ironrdp`. The planar R2 test,
   `rdp6_planar_decodes_ironrdp_encoder_output_identically`, moves onto our encoder only with
   `ironrdp`'s decoder reading that encoder's output, since an encoder graded by our own decoder
   alone is the trap `differential_rfx.rs` names. ADR-0011's R2 row changes with each move.

### What the maintainer was shown

Three options, with a read-only look at the host's test server and the `picky` resolution above:

- **Server-direction codecs, no accept state machine** (chosen). It is the "new call" this record's
  scope left open, it keeps decision 2, and justrdp needs the same encoders to end ADR-0011's R2.
  Decoders for what the client sends were added to it, since the host's tests assert on them.
- **Codecs and an accept sequence**, behind a feature or in a test-support crate. It reopens
  decision 2, which is a judgement.
- **Nothing in justrdp.** The host keeps an IronRDP test server in a workspace of its own, or waits
  for an `ironrdp-connector` release on rc.27, which no release has scheduled.

### Consequences

- `justrdp-pdu` decodes a client's PDUs past connection setup, so the untrusted-input surface a
  fuzz target must cover grows by every decoder above.
- The build is sliced under epic #685.
