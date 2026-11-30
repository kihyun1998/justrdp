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
   as an argument. A field on `NegResponse` would have been decoded and read by nothing in this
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
- `ClientCoreData::decode` reads through `serverSelectedProtocol` and refuses a core block that
  stops earlier, although `[MS-RDPBCGR]` 2.2.1.3.2 makes every field from `postBeta2ColorDepth` on
  optional. The 4.1.3 example's block ends at `serverSelectedProtocol`.
- `encode_send_data_indication` shares `encode_send_data_request`'s length bound: 16383 bytes,
  checked by a `debug_assert` only.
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
- **The relay host's own migration.**