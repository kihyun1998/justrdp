# X.224 negotiation & security selection

## What it is

The first protocol exchange after the TCP socket opens: the client sends an X.224
Connection Request carrying an RDP Negotiation Request (requested security
protocols), optionally followed by a correlation id (#441), and the server answers with a
Connection Confirm carrying either a Negotiation Response (the *selected* protocol
— TLS, HYBRID, HYBRID_EX, RDSTLS) or a Negotiation Failure code. Everything downstream —
which transport wraps the socket, whether NLA runs at all, whether an Early User
Authorization Result PDU arrives — is decided here, by one byte the server picks. The
request may also start with a routing token, from a server redirection or the host
([Server redirection](server-redirection.md)). The `mstshash` cookie is not sent.

## Governing decisions

[ADR-0020](../../adr/0020-standard-rdp-security-when-the-host-opts-in.md) decides that Standard RDP
Security is selectable, and only by a host that opted in.
[ADR-0021](../../adr/0021-a-relay-host-reads-what-a-client-sends.md) decides that the reverse
direction, the request decoded and the confirm encoded, is in `justrdp-pdu` for a relay host and
is not a server role. No ADR is about the rest of this exchange.

Adjacent but not governing: [ADR-0001](../../adr/0001-sans-io-state-machine-core.md)
decides that this runs as a pure state transition rather than inline in a socket
loop — that is *where the code lives*, not what the negotiation does.
[ADR-0009](../../adr/0009-tolerant-negotiation-posture.md) governs tolerance of
server self-inconsistency in **rendering** capabilities and explicitly stays strict
on security integrity, so it constrains what this territory may *forgive* without
deciding the exchange itself.

## Design model

- The selected protocol is a **fact the server owns**; the client requests a set and
  must accept the answer or abort. Downgrade is not silently absorbed — a security
  protocol weaker than requested is a security-integrity question, which
  ADR-0009 places on the strict side of its split.
- The negotiation result **fans out into three later territories** and is the reason
  they are separate: `PROTOCOL_SSL` → TLS only; `HYBRID` → TLS + CredSSP;
  `HYBRID_EX` → TLS + CredSSP + a 4-byte Early User Authorization Result read by
  the adapter before the MCS phase. A fourth, `RDSTLS`, is TLS and then the sign-in of a redirected client (#821).
- The machine emits `Action::StartTls { selected }` and never sees a TLS record —
  the handshake belongs to the adapter (ADR-0002; [TLS transport security](tls-transport-security.md)).
- **TLS-only security is a path of its own** (#474). When the server selects `PROTOCOL_SSL`,
  `Event::TlsEstablished` leads straight to the MCS Connect-Initial: no CredSSP, no Early User
  Authorization Result, and the certificate is not parsed, since only CredSSP binds to its key.
  Without it, a request carrying `SSL` (the default `SSL|HYBRID|HYBRID_EX`) advertises a protocol
  the client cannot complete; xrdp selects `SSL` from that request. That the path exists is the
  maintainer's call (2026-10-16), made over keeping NLA mandatory and dropping `SSL` from the
  default request, or deferring both. The test VM refuses a TLS-only connect
  (`HYBRID_REQUIRED_BY_SERVER`); xrdp and the Windows Server 2008 R2 VM accept one (#484).
- **Standard RDP Security is a path of its own, off unless the host opts in** (ADR-0020, #599).
  `ConnectConfig::standard_security` carries the client random and requires an empty `requested`,
  because `PROTOCOL_RDP` is 0 and cannot join a set. A selection of 0 from any other host stays
  refused. The selection leads straight to the Connect-Initial on the plain socket, and the security
  exchange happens after the channel join (`justrdp_security::standard`, [licensing](licensing.md)).
- **The request is checked twice against a downgrade.** The Connection Request and Confirm are
  plaintext, so an attacker can strip `HYBRID` from the request and a server that allows TLS-only
  then selects `SSL` honestly. Two checks stand against it. `SSL` is honoured only when the host
  requested it. And the Server Core Data's `clientRequestedProtocols`, which travels inside TLS,
  must equal the request sent (`[MS-RDPBCGR]` 3.2.5.3.4, a SHOULD taken as a MUST on ADR-0009's
  strict side); otherwise the connect fails with `ConnectError::RequestedProtocolsMismatch`.
  An absent echo counts as `PROTOCOL_RDP`. Every measured server echoes the request:
  xrdp 0.9.24 sent `0x0B` for justrdp's `0x0B` (a capture on 2026-10-16), and the WS2019 and
  Windows Server 2008 R2 VMs' connects reach session-active. The 2008 R2 VM selects `HYBRID`
  from `0x0B`, since it predates HYBRID_EX (#484).
- **A correlation id is the host's, and the flag and the structure travel together** (#441).
  `ConnectConfig::correlation_id` puts a 16-byte id in an `RDP_NEG_CORRELATION_INFO` after the
  request (2.2.1.1.2), which a server or broker records for diagnostics. 2.2.1.1 makes
  `CORRELATION_INFO_PRESENT` and the structure a pair, so `NegRequest::encode` sets the flag from
  the id and clears it without one, whatever `flags` holds. The ids 2.2.1.1.2 says SHOULD NOT be
  sent (a first byte of 0x00 or 0xF4, or any 0x0D byte) are refused by `advertise::check`: the
  spec only advises against them, but FreeRDP's server fails a Connection Request carrying one.
  The same id is meant to reach RD Gateway and UDP transports (#23, #16). The RD Gateway
  upgrade request carries it as `RDG-Correlation-Id` when the host gives the gateway the same
  bytes (#666), held to the same rule by `advertise::check_correlation_id`
  ([RD Gateway](rd-gateway.md)).

- **A protocol the core does not speak is refused before the dial** (#821, ADR-0016 decision 3).
  `advertise::HONOURED_PROTOCOLS` is `SSL`, `HYBRID`, `RDSTLS` and `HYBRID_EX`; any other bit of `requested`, such as
  `PROTOCOL_RDSAAD` (0x10, 2.2.1.1.1), is `ConnectConfigError::RequestedProtocols` with the bits refused. The confirm is
  held to what was requested, so without the check a server that selected such a bit would have been taken into
  NLA after TLS. The check comes before the two on `RDSTLS` and Restricted Admin mode, so the error names the bit.

- **A host that requests `RDSTLS` gets that or nothing** (#821). It goes with `SSL` alone
  (`ConnectConfigError::RdstlsBesideAnotherSignIn`), and a confirm that selects anything but exactly `RDSTLS`, `SSL`
  included, fails with `ConnectError::RdstlsNotSelected` before TLS: the password it would sign in with is of no use
  elsewhere, and the confirm is plaintext ([Server redirection](server-redirection.md)).

- **Restricted Admin mode is asked for and checked here** (#798, decided in #425).
  `ConnectConfig::restricted_admin` sets `RESTRICTED_ADMIN_MODE_REQUIRED` in the request, and the
  confirm must carry `RESTRICTED_ADMIN_MODE_SUPPORTED` and select exactly `HYBRID` or `HYBRID_EX`,
  or the connect fails with `ConnectError::RestrictedAdminUnsupported` before TLS. A `requested`
  that names neither is refused by `advertise::check` before the dial
  (`ConnectConfigError::RestrictedAdminWithoutNla`, the maintainer's decision on 2026-12-24 under
  ADR-0016 decision 3): no server could answer it with NLA, and the failure at the confirm read as
  the server's. A host that opted in to Standard RDP Security requests nothing, so the same check
  refuses the two opt-ins together. An `RDP_NEG_FAILURE`, a confirm with no `RDP_NEG_RSP` and an
  unrequested protocol keep the errors they give without the mode. The selection is compared by
  value: `PROTOCOL_RDP` is 0 and a set such as `SSL | HYBRID` contains `HYBRID`. The confirm is
  plaintext, so an attacker on the path can set the flag; the password stays unsent all the same, since the adapter sends empty credentials from the
  field and not from the answer ([NLA / CredSSP](nla-credssp.md)). What the flag does not promise is a
  logon (Known holes there).

- **A relay host reads the request and writes the confirm** (#668, ADR-0021).
  `x224::decode_connection_request` returns the variable part and `NegRequest::decode` reads it.
  A variable part that opens with a printable ASCII byte holds a routing token or cookie, which is
  ANSI text ended by CR LF (2.2.1.1), and is skipped through the CR LF without being kept; the
  `RDP_NEG_REQ` type byte 0x01 is not printable. With nothing after the text the result is `None`,
  which 2.2.1.1 allows. The decoder refuses a wrong type, a length other than 8, a correlation info
  with a wrong type, non-zero flags or a length other than 36, and any byte after the structures; it
  keeps `flags` as sent and does not read the correlation info's `reserved` bytes. The correlation
  id's SHOULD NOTs (a first byte of 0x00 or 0xF4, any 0x0D) are not checked: the decoder returns the
  id and the host decides. Against the references: FreeRDP's server (`nego_read_request`,
  `nego_read_request_token_or_cookie` and `nego_process_correlation_info` in
  `libfreerdp/core/nego.c` at `81515ba7`) refuses the same structural faults and trailing bytes and
  skips `reserved` too, but it recognises only text opening with `Cookie: mstshash=`,
  `Cookie: msts=`, `tsv:` or `mth://`, and it refuses the three SHOULD-NOT ids. `ironrdp-pdu`
  0.11 (`ConnectionRequest` in its `nego.rs`) refuses a non-zero `reserved`. The answer is
  `x224::encode_connection_confirm` over `nego::encode_neg_rsp(selected, flags)` or
  `nego::encode_neg_failure(code)`. The `RDP_NEG_RSP` flags are an argument of the encoder, and
  `NegResponse::decode` keeps them as sent (#764): the connect machine reads
  `EXTENDED_CLIENT_DATA_SUPPORTED` and, in Restricted Admin mode, `RESTRICTED_ADMIN_MODE_SUPPORTED`
  (above). Without the first a Monitor Layout of more than one monitor fails
  the connect, and a connect that asks for network detection or the heartbeat goes on without it (#770, #773;
  [MCS / GCC channel setup](mcs-gcc-channel-setup.md)); the `RDP_NEG_FAILURE` flags
  are 0, as 2.2.1.2.2 requires. The vectors are 4.1.1 and 4.1.2 (`x224.rs`'s `tests::spec_vectors`);
  4.1.2's SRC-REF is `0x1234`, which its annotation calls bogus, and the encoder writes 0. A CR or
  CC TPDU carries at most 248 variable bytes: LI is one octet, 255 is reserved (X.224 13.2.1), and
  LI counts the six-octet fixed part; `encode_connection_request` and `encode_connection_confirm`
  refuse a longer one with `EncodeError::TooLong` (#670).

- **A Disconnect Request TPDU ends the connect, in the negotiation and after it** (#631). X.224 13.5
  (ITU-T X.224 11/1995, read from the PDF) gives it the full-octet code `0x80`, a six-octet fixed
  part (code, DST-REF, SRC-REF, `REASON`) counted in LI, then a variable part, and forbids user
  data in class 0. `DisconnectRequest::decode` refuses a LI below six, the reserved LI 255
  (13.2.1), and a frame shorter than the header LI declares; it keeps only `REASON`, raw, and does
  not read the variable part or anything after it, since the connection ends either way. In place
  of the Connection Confirm, X.224 6.6.3 defines it: a responder that cannot accept the connection
  answers the CR-TPDU with a DR-TPDU whose reason says why, and the initiator regards the
  connection as released. After the connection is set up, class 0 releases implicitly (8.2.4, the
  implicit variant of 6.7.1.4), by closing the network connection rather than sending a DR. There the machine fails with
  `ConnectError::DisconnectRequest { reason }`, `stage()` naming `x224-negotiate`. A Disconnect
  Request cut short, and any TPDU code but `0x80` and `0xD0`, stays `ConnectError::Decode`; that
  includes the ER-TPDU 6.6.3 also allows in answer to an invalid CR-TPDU. The machine also tests for
  one in the stages that read MCS, and the session loop on every slow-path frame (see
  [MCS / GCC channel setup](mcs-gcc-channel-setup.md) and
  [Session loop & dispatch](session-loop-dispatch.md)). `Stage::reads_disconnect_request` names the
  connect stages. FreeRDP master
  (`698c704108ff`) treats one as a disconnect only where it reads through `rdp_read_header`
  (`libfreerdp/core/rdp.c`, called from `rdp_recv_tpkt_pdu`): it logs "terminating" and aborts
  the connect. Its Connection Confirm read (`tpdu_read_connection_confirm`) and the three MCS reads
  in `mcs.c` (through `tpdu_read_data`, the Connect-Response among them) fail on any code but the
  one they expect, so there a Disconnect Request is an error; justrdp reads it as the server ending
  the connect in all of those positions, the negotiation among them. Its
  `tpdu_read_header` (`tpdu.c`) checks LI against the TPKT length and seeks past five bytes after
  the code without reading `REASON`, and checks neither the LI floor nor LI 255: where FreeRDP reads a
  Disconnect Request as one, a frame this decoder refuses still ends the connection as a disconnect
  there and as `Decode` here.

## Code

- `justrdp-pdu/src/nego.rs` — `NegRequest`, `NegResponse`, `NegFailureCode`,
  `SecurityProtocol`, `CORRELATION_INFO_PRESENT` (#441), `NegRequest::decode`,
  `encode_neg_rsp`, `encode_neg_failure` (#668), `RESTRICTED_ADMIN_MODE_REQUIRED`,
  `RESTRICTED_ADMIN_MODE_SUPPORTED` (#798)
- `justrdp/src/advertise.rs` — `ConnectConfigError::CorrelationId` (#441), `check_correlation_id`,
  which the RD Gateway transport shares (#666), `ConnectConfigError::RestrictedAdminWithoutNla` (#798),
  `HONOURED_PROTOCOLS`, `ConnectConfigError::RequestedProtocols` (#821)
- `justrdp-pdu/src/x224.rs` — `encode_connection_request`,
  `decode_connection_confirm`, `encode_data`, `decode_data`, `DisconnectRequest` (#631),
  `decode_connection_request`, `encode_connection_confirm` (#668)
- `justrdp/src/connect.rs` — `ConnectStateMachine`, `Stage`, `Action::StartTls`,
  `Stage::reads_disconnect_request` (#631), `ConnectError::RestrictedAdminUnsupported` (#798), `decode_confirm`, `Action::ServerCertificate`, `ConnectStateMachine::take_standard_security`
- Stage strings: `tcp-connect`, `x224-negotiate`

## Reference behaviour

**Measured on the test VM** (#429, 2026-10-12): justrdp requests `0xb` (SSL | HYBRID | HYBRID_EX)
and the server selects `0x8` (HYBRID_EX), on 5 of 5 connects; both are recorded as `rdp_x224`
(`step="request"`, `step="selected"`) and asserted in order by
`connect_reaches_session_active_against_real_vm`. One WS2019 box.

**Correlation info: this VM accepts it, and checks none of it** (#441, 2026-10-13). A request
carrying a spec-valid `RDP_NEG_CORRELATION_INFO` reaches session-active and paints the desktop
(`a_correlation_id_in_the_connection_request_is_accepted_by_the_real_vm`). So did three malformed
ones, each tried once by mutating the encoder: a length of 0x23, the flag with no structure after
it, and an id starting with 0x0D. That test therefore proves the server tolerates the field, not
that the encoding is right; the bytes rest on 2.2.1.1.2 and agree with IronRDP's `CorrelationInfo`
(master). `ironrdp-pdu` 0.11 decodes the field (`CorrelationInfo::read` in its `nego.rs`), and no
differential test feeds it these bytes. The refusal of 0x00 / 0xF4 / 0x0D
rests on FreeRDP's server (`nego_process_correlation_info`, `libfreerdp/core/nego.c` at
`18513805`), which fails the request on each, not on anything this VM does. Whether the VM
records the id is not observed: nothing here reads its event log.

**Standard RDP Security on Windows Server 2019** (#599, 2026-11-06), `SecurityLayer=0`,
`UserAuthentication=0`, requested `0x0`, offering 40, 56 and 128 bits. The server selects `0x0`, then:

| `MinEncryptionLevel` | Selected | Result |
|---|---|---|
| 1 Low | method 2, level 1 | logon screen, 1131 frames |
| 2 Client Compatible | method 2, level 2 | logon screen, 1124 frames |
| 3 High | method 2, level 3 | logon screen, 1121 frames |
| 4 FIPS | none | connection reset after the Connect-Initial |

At level 2 a session is usable (#600): a password typed fast-path at the logon screen logs on, the
clipboard channel answers a Format List, and a console and pointer sweep reach 4284 PDUs sent and
6152 received, past a key update each way, with no MAC failure on either side. An earlier run reached
221,422 received. Whether Salted MAC appeared is not recorded: the default capabilities do not
advertise it.

With FIPS offered too at level 4, the server selects it and the core refuses it by value. 40 and 56
bits were never selected, so they rest on the FreeRDP vectors alone. With `SecurityLayer=2` the same
request is answered `HYBRID_REQUIRED_BY_SERVER`. One server.

**No implementation comparison for the security selection.** This repo keeps no verified
external-fact store (see the hub's *what the map cannot answer*), so apart from the correlation
info above, no FreeRDP / IronRDP behaviour is recorded here with a pinned citation. The modules cite `[MS-RDPBCGR]` section numbers inline, which is a
*spec* pin — the implementation comparison this project's tie-breaker table relies
on has never been written down for this territory.

## Cross-cutting invariants

- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — `x224` and `nego` carry both artifacts since #200, and the relay host's two decoders joined both in #668. The edge is drawn by #237 because it was
  missing, not because anything here is uncovered — this section read **None.** while the
  territory parsed the connect sequence's first server bytes.

## Blast radius

- [TLS transport security & trust](tls-transport-security.md) — the selected
  protocol decides whether the TLS stream is the end of the story or the carrier
  for CredSSP.
- [NLA / CredSSP authentication](nla-credssp.md) — runs only for `HYBRID` /
  `HYBRID_EX`, and `HYBRID_EX` adds the Early User Authorization read.
- [Adapter drive loop](adapter-drive-loop.md) — a new `Action` variant or a changed
  stage name is a change to the adapter's match arms and to its per-stage timeout
  map.
- [PDU constants & flag tables](pdu-constants.md) — the protocol bits are constants
  there, and a wrong bit fails the connection silently rather than loudly.
- [Server redirection](server-redirection.md) — its routing token goes in front of the request, in the
  same 248 bytes as the correlation id, and `RDSTLS` is requested for its target.

## Known holes / open

- **No governing record**, per the sentinel above: the strict/tolerant line for a
  *security* downgrade is stated in ADR-0009 only as the side it is not on.
- Through an RD Gateway (#613) this exchange runs unchanged inside the tunnel: the machine is
  handed a `GatewayStream` where it would have dialed. A real gateway has carried it to a session
  ([RD Gateway](rd-gateway.md)).
- **Whether any real server sends an X.224 Disconnect Request is unmeasured** (#631). The tests
  build the bytes from X.224 13.5; no capture holds one.
- **Where the echo check could refuse a server that is not hostile, unmeasured.** A TLS-capable
  server that omits `clientRequestedProtocols` reads as `PROTOCOL_RDP` and fails, and so does a
  TLS-terminating proxy that negotiates with the backend on its own and forwards the backend's
  GCC. Neither has been seen; the two measured servers echo the request.
