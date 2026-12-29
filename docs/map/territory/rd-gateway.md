# RD Gateway

## What it is

Reaching a server that only an RD Gateway can reach (`[MS-TSGU]`, HTTP transport). The client opens
TLS to the gateway, asks to upgrade an HTTP request to WebSocket, or opens a second connection where
the gateway does not take the upgrade, and runs four request/response pairs: handshake, tunnel
create, tunnel authorize, channel create. A gateway may put a consent message in its tunnel response, which the host accepts or declines
before the tunnel is authorized, and it may send its administrator's system message at any time,
which goes to the host as text. It may also ask the client to authenticate again while the session
runs, which the host answers over a second connection. Once the channel is open
the gateway relays opaque bytes, and the whole RDP connection (X.224, the target's own TLS,
CredSSP) runs end to end with the target inside data packets.

Both forms of the HTTP transport are built, the WebSocket and the two connections (#825), with two
ways to sign in to the gateway: a PAA cookie, which the host gives when it is asked, right before the
tunnel create, or an account and password over HTTP NTLM on each connection (#744). See
`## Known holes / open` for the rest.

## Governing decisions

- [ADR-0001](../../adr/0001-sans-io-state-machine-core.md) — the MS-TSGU sequence is a sans-IO
  machine in the core; sockets, TLS and the WebSocket are the adapter's.
- [ADR-0002](../../adr/0002-dependency-boundary.md), 2026-12-22 amendment — `sspi` signs in to the
  gateway; 2026-11-16 amendment — the WebSocket client
  is owned, inside `justrdp-tokio`, with no new dependency.
- [ADR-0005](../../adr/0005-tls-trust-policy.md), 2026-11-16 amendment — the gateway's
  certificate is checked under a `TrustPolicy` of its own, chosen by the host.
- [ADR-0016](../../adr/0016-policy-flags-are-the-hosts.md) — `capsFlags` is an implementation
  flag: the core advertises what it handles, not what `mstsc.exe` sends. Whether a consent
  message is accepted is the host's policy, so nothing here accepts one for it, and so is whether a
  reauthentication request is answered, which is why that one bit is the host's to set (#819).
- [ADR-0008](../../adr/0008-robustness-testing-fuzz-and-property.md) — every parser here reads
  the gateway's bytes.

## Design model

- **Three layers, and each owns one framing.** `justrdp_pdu::tsgu` is bytes to packets.
  `justrdp::gateway::GatewayStateMachine` is the sequence, and it frames the gateway's bytes
  into packets by `packetLength`. `justrdp_tokio::GatewayStream` is TLS, the WebSocket or the two
  HTTP bodies (`Framing`), and the stream a connect runs over.
- **A gateway that answers the upgrade with HTTP 200 is used over two connections** (#825,
  `[MS-TSGU]` 3.3.5.1 and 3.3.5.2). The connection that asked becomes OUT: the body of its response is
  the gateway's packets. A second one, IN, sends `RDG_IN_DATA` under the same `RDG-Connection-Id`, and
  the body of that request is the client's packets, in chunks. `TwoConnections` reads from the one and
  writes to the other, and the state machine and everything above the framing are the same.
  - **The gateway's answer chooses the transport, and the host is told which**
    (`GatewayStream::transport`). There is no option to force one. A gateway that answers 101 gets the
    same bytes as before #825. That is **the maintainer's judgement** (#825).
  - **`open_gateway_over` asks the host for the second connection**, and only once the 200 is there,
    so the host can check its far end as it did the first's. `open_gateway` dials it to the address the
    first one reached, as FreeRDP does (`rdg.c`, `rdg_connect`): the name may stand for several
    gateways, and the two have to meet at one. The two `reauthenticate_gateway` functions do the same.
    All three are **the maintainer's judgement** (#825).
  - **The password is asked for once** and signs both connections in, each with the binding of its own
    certificate. `Account` holds it from the question until IN is signed in or the attempt fails, and
    dropping it wipes it. Also **the maintainer's judgement** (#825). That it is gone by then follows
    from `over_two_connections`, which takes the account by value and drops it there; no test looks into
    the memory.
  - IN's own TLS handshake runs under `GatewayOptions::trust` again, so a `TrustDecider` is asked
    twice. The certificate does not have to be the first one's.
  - **IN takes two requests**, as FreeRDP sends them: one with `Content-Length: 0`, which signs in and
    is answered, then one with `Transfer-Encoding: chunked`, which is not. NTLM needs the first, since
    a request with a body cannot be sent again after a 401. The Windows gateway took a cookie without
    it (`## Reference behaviour`).
  - **The HTTP cookies set on OUT go with both requests on IN**, so a proxy that picks the server by a
    cookie sends IN where OUT went. That they are sent is **the maintainer's judgement** (#825); how
    follows RFC 6265. `HttpCookies` keeps those of every response on OUT, the 401s of a sign-in and the
    200, and a name set again takes the later value in the earlier one's place. Where none is set the
    requests have no `Cookie` header, and the requests on OUT never have one, so a gateway that answers
    101 sees no change.
    - A value goes back as it came, its quotes and spaces included (5.2). FreeRDP takes the quotes off,
      and ends a value without quotes at its first space (`http.c`). Neither reads the attributes, so a
      cookie that has expired or is for another path is sent too.
    - One that holds a control character is dropped whole (`draft-ietf-httpbis-rfc6265bis-20` 5.6): a
      header line may hold a lone CR, which would go into the request.
    - The peer chooses how many there are, so 50 are kept, each of at most 4096 bytes in its name and
      value, the least 6.1 asks a client to have room for. A new name past that is ignored; FreeRDP
      ignores one past 256.
    - The log has their number, and no name or value. The buffers they pass through are not zeroed.
    - What a response on IN sets is not kept. FreeRDP has one collection for both connections and sends
      it with every later request on either (`rdg.c`, `rdg_establish_data_connection`).
  - **What the gateway sends on OUT before the client's first packet is skipped.** 3.3.5.1 puts "a
    random entity body of limited size (100 bytes)" there and the Windows gateway sent 10, so the length
    is not assumed: `read_past_seed` waits for 10 bytes and takes what has arrived with them. Nothing
    else can be there, since the gateway only answers. Bytes that come later than that are read as
    packets (`## Known holes / open`). FreeRDP skips 10 (`rdg_skip_seed_payload`).
  - A body without a length runs to the end of the connection, which is what the Windows gateway sends,
    and one in chunks is read as chunks. A 200 with a `Content-Length`, or with another transfer
    coding, cannot carry a session and fails `gateway-websocket-upgrade` with its status, as every 200
    did before. FreeRDP does not refuse a length: it reads that much of the body for four content types
    (`http.c`, `http_response_recv`) and goes on.
  - **`gateway-in-connection` is a stage of its own**, from the 200 to the first packet: the dial, TLS,
    the sign-in, the chunked request and the skipped bytes. The dial has the TCP timeout and each wait
    for the gateway the stage timeout; the host's own dial has none, like its other answers.
  - **The end of either connection ends the stream.** OUT is read first, so a close packet that has
    arrived by the time IN ends is still read, unless something waits to be written: a read writes
    that first, as over a WebSocket, and its failure on IN is then the end. A close packet that comes
    after IN's end is not read. Bytes on IN are its HTTP response: they are logged by length and
    dropped. FreeRDP does not watch IN.
  - Shutting down sends the close packet, waits for the response as over a WebSocket, and shuts both
    connections, also where the close packet could not be written because IN is gone or takes no
    bytes; the shutdown then fails with that error, and OUT is closed all the same. No last chunk is
    sent, as FreeRDP sends none; the Windows gateway answers it with the reset it answers the end of
    IN with. An error that says the gateway has already dropped a
    connection counts as shut, since it drops the one when the other ends.
- **WebSocket frames carry a byte stream, not messages**, and so do the chunks. The payload of every binary frame is
  appended to one stream and split by `packetLength`, as FreeRDP does for every packet but a
  data packet (`rdg.c`, `rdg_read_all`/`rdg_process_packet`; its data path reads `cbDataLen`
  bytes instead, below). A packet may span frames and a frame may hold several
  packets. IronRDP's `ironrdp-mstsgu` assumes one message is one packet.
- **`packetLength` is capped in the core, at `MAX_PACKET_LEN` = 131,116 bytes**: the longest
  packet whose layout `tsgu` knows, a tunnel response with two 65,535-byte strings. The header
  alone refuses a longer one, so its body is never awaited. `tsgu::Packet::decode` itself
  answers `NotEnoughBytes` for any `u32`; a caller that buffers until `needed` without this cap
  holds up to 4 GiB.
- **Body bytes after a packet's last field are logged, not refused.**
  `tsgu::Packet::decode_with_unread` returns the packet and how many bytes inside
  `packetLength` follow its last field: after `Data`'s `cbDataLen`-prefixed data too, the
  whole body of a keep-alive, and none for `Other`, which keeps its body. `receive` acts on the
  packet as it would without them, and when the count is not zero writes one debug record under
  the `rdg_packet` target with `packet_type` and `unread`, never the bytes. A field that runs
  past `packetLength` is still `InvalidField`, which ends the tunnel in every packet but a service
  message and a reauthentication request (below), and a packet the padding takes past
  `MAX_PACKET_LEN` is still `PacketTooLong`.
  - Ground: `[MS-TSGU]` 2.2.10.9 calls `packetLength` "the length of the packet" and has no
    MUST that the fields fill it, nor anything about extra bytes. FreeRDP master warns
    "unparsed data detected" with the type and the count and carries on, for the packets
    `rdg_process_packet` handles (`rdg.c`, commit `de4109b0a7`, first in 3.22.0); its data
    path reads `cbDataLen` bytes and does not look at `packetLength`. `ironrdp-mstsgu`
    (`lib.rs`) differs per packet: an error after the handshake response and an extended auth
    message, an `assert!` on the tunnel and channel responses, and no check on the tunnel
    authorization response or a data packet. A decode failure of any packet but those two
    ends the tunnel in every state,
    so a refusal would put a session-ending failure on a path nothing has observed, the ground
    ADR-0009's 2026-09-18 amendment kept a skip on. The Windows Server 2019 gateway's
    committed packets (`## Reference behaviour`) fill `packetLength` exactly; the success
    run's packets were not committed.
  - The record catches a layout this decoder gets wrong as much as a gateway that pads:
    FreeRDP's warning fired on its own unparsed channel response optional fields, and commit
    `3d8bcd1c71` parsed them "just to avoid warnings about incompletely parsed packets". That
    is the risk ADR-0009's Consequences names, tolerance masking a bug in our own decoder.
  - Every occurrence is logged, not the first per machine. The record is at debug under a
    target the host enables, `rdg_packet` already writes one record per skipped packet, a
    once-flag would be state on the machine kept for a log line, and it would hide a second
    packet type that pads after the first.
  - Tolerating and logging is **the maintainer's judgement** (#629), chosen over refusing
    trailing bytes in every packet, refusing them after the handshake response only, and
    recording the tolerance here with no log, with each option's consequences shown. Logging
    every occurrence is a technical call, made on the reasons above.
- **Binary frame payload is never held whole.** `FrameDecoder` hands payload on as it arrives, so
  a frame's 63-bit length needs no cap. What is capped: a control frame at 125 bytes (RFC 6455
  5.5), the upgrade response header at 16 KiB, and replies not yet written at 256 KiB.
- **`capsFlags` is one constant, `ADVERTISED_CAPS`, and one bit the host decides. The constant is 0xE:
  `HTTP_CAPABILITY_IDLE_TIMEOUT` (0x2, #818), `HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN` (0x4) and
  `HTTP_CAPABILITY_MESSAGING_SERVICE_MSG` (0x8, #817).** Those three are handled: the adapter runs
  the idle timer, and a consent message and a service message go to the host (all below).
  `HTTP_CAPABILITY_REAUTH` (0x10, #819) joins them, for 0x1E, only where the host sets
  `GatewayConfig::takes_reauthentication`: the second sign-in is the host's to make, so whether to
  promise it is the host's too (ADR-0016). Each of the other two asks the client for something it
  does not do: a statement of health and UDP.
  `mstsc.exe` sends 0x3f, FreeRDP 0x0D (`rdg.c`, `rdg_send_tunnel_request`) and IronRDP 0x14,
  consent and reauth, under the comment "No observed server works without this capability"
  (`ironrdp-mstsgu`, `src/lib.rs`). **It was 0 until a Windows gateway refused it** (see
  `## Reference behaviour`): `[MS-TSGU]` 2.2.6 gives `E_PROXY_CAPABILITYMISMATCH` to a client
  without consent signing when the gateway is configured to allow only clients that have it.
  **A negotiated `capsFlags` bit outside what this client advertised is logged, not refused.** The
  tunnel response stores the value as received in `negotiated_caps`; when it holds a bit this
  client did not advertise, one debug record under the `rdg_tunnel` target names those bits
  (`unadvertised`) and the value (`negotiated`). 2.2.10.21 calls the field "the capabilities
  negotiated by the RDG server" and has no MUST that it be a subset of the client's, so the
  record marks a mismatch with what this client advertised, not a spec violation (unlike the
  handshake `serverVersion` record). 3.7.5.2 step 4 has the client "initialize the ADM element
  Negotiated Capabilities with capsFlags" as received, which is why the value is stored
  unfiltered. The nearest case in ADR-0009 §2's list is "a capability
  the server under- or over-advertises"; that list is scoped to rendering-feature
  self-inconsistency (its 2026-08-25 amendment), so this applies it by analogy, and §3(b)
  asks for the record. FreeRDP logs every negotiated value at debug
  with no subset check (`rdg.c`, `rdg_process_tunnel_response_optional`); `ironrdp-mstsgu`
  decodes the field and reads none (`proto.rs`). Logging only the bits outside
  the advertised ones is **the maintainer's judgement** (#634), confirmed again once the
  2026-08-25 scoping of §2 was put to them, and chosen over logging every
  negotiated value as FreeRDP does and over no record with this note alone. It does not cover
  the `idleTimeout` filter, which drops an `idleTimeout` without the capability negotiated and
  stays silent.
- **The sequence asks the host for the PAA cookie, and waits** (#736). On a handshake response
  that offers PAA the core emits `GatewayAction::CookieRequested`, in the stage
  `gateway-tunnel-create`, and sends nothing; `supply_cookie` sends the tunnel create and
  `decline_cookie` fails that stage with `CookieDeclined`. `GatewayConfig` holds no cookie, so a
  host that keeps it encrypted decrypts it only for an attempt that got this far: any failure
  before it, the TLS handshake and the trust policy's refusal included, never asks.
  - The host's answer is the async callback in `GatewaySignIn::Cookie`, returning
    `Option<PaaCookie>` (an argument of its own, `on_cookie`, until #744). That it is the one way
    to give the cookie, with no config field beside it, and that it is asked here rather than
    right after TLS, are **the maintainer's judgements** (#736).
  - A tunnel response in the same read as the handshake response fails the stage as an unexpected
    packet, and the host is not asked: the tunnel create it would answer has not been sent. Before
    #736 it was accepted, since that read already queued the tunnel create. One that arrives in a
    later read is accepted: nothing is read while the cookie is awaited, so it is read after the
    tunnel create went out. No gateway has been seen to send either.
  - A cookie over 65,535 bytes fails the stage with `GatewayErrorKind::Cookie` and is not sent.
    It was a config refusal before the dial while the config held the cookie.
  - A refusal, or a cookie that cannot be sent, ends as a declined consent does: the WebSocket
    close frame, then the connection's shutdown.
- **How the host signs in is one argument, `GatewaySignIn`** (#744): `Cookie` or `Password`, each
  holding its callback. One argument in `on_cookie`'s place, over a second callback beside it or a
  field of `GatewayOptions`, is **the maintainer's judgement**, a breaking change. The variants'
  two callback types differ, so `with_cookie` and `with_password` fill in the unused one
  (`NeverAsked`), and a host that chooses while running names the variants.
- **With a password the sequence carries no cookie** (#744). `GatewayStateMachine::without_cookie`
  sends `ExtendedAuth` 0 (`HTTP_EXTENDED_AUTH_NONE`, 2.2.5.3.2), reads nothing into the response's
  `ExtendedAuth`, since what authenticated was the HTTP request, and sends the tunnel create with
  `fieldsPresent` 0 without asking. The cookie sequence's bytes are unchanged.
- **HTTP NTLM is three requests on one connection** (#744, `Exchange`): one that
  authenticates nothing, one with the negotiate message, one with the authenticate message, each
  the whole upgrade request with the same key and `RDG-Connection-Id`, and no `RDG-Auth-Scheme`. On IN
  each is the `RDG_IN_DATA` request with no body (#825).
  - 3.3.5.1 has the client preselect `Negotiate` in its first request, as FreeRDP does (`rdg.c`).
    This client's first request carries no token, so the host is asked only by a gateway that wants
    a password. It costs one round trip.
  - `Negotiate` is used when it is offered, `NTLM` otherwise. Both carry NTLM alone, with the
    configuration NLA has (`ntlm_only_negotiate`). Basic and Digest are not used.
  - The answer is final: a 401 to the authenticate message is `GatewaySignInError::Refused`, and
    the exchange is not started again.
  - NTLM authenticates a connection, and the exchange is not moved to another, so a 401 after
    which no request can follow (`Connection: close`, HTTP/1.0, no `Content-Length`) is
    `ConnectionNotKept`. A chunked body counts as one: no gateway has been seen to send it. The
    body of any other 401 is read past, up to 64 KiB.
- **The NTLM response is bound to the gateway's certificate** (#744): `tls-server-end-point:` and
  the certificate's hash (RFC 5929 section 4), always, with no option to leave it out. The hash is
  the certificate signature's own, SHA-256 for MD5 and SHA-1 (`justrdp::tls::end_point_hash`).
  RFC 5929 defines no binding for a signature with no hash of its own, such as Ed25519, or with
  two, such as RSASSA-PSS over SHA-256 with MGF1 over SHA-1; one is then not sent. For the first,
  FreeRDP sends OpenSSL's fallback digest (`x509_utils.c`).
  - Always sending it is **the maintainer's judgement** (#744), on the measurement under
    `## Reference behaviour`: a Windows gateway as installed refuses a response without it.
- **A consent message stops the sequence until the host answers.** `[MS-TSGU]` 3.7.5.2 step 5
  has the client "pass the consentMsg to the higher layer if it is present" in the tunnel
  response (`fieldsPresent` 0x10, 2.2.10.21). The core emits
  `GatewayAction::ConsentRequested` and sends nothing; `accept_consent` sends the tunnel
  authorization and `decline_consent` fails the tunnel create with `ConsentDeclined`. The HTTP
  transport has no field that tells the gateway the answer: `HTTP_TUNNEL_AUTH_PACKET`
  (2.2.10.14) carries the client name and a statement of health, so accepting is carrying on
  and declining is ending the protocol. No Gateway Channel exists at that point, so 3.7.5.4
  leaves only "closes the HTTP connection": the adapter sends the WebSocket close frame and
  shuts the connection, and no MS-TSGU packet.
  - `open_gateway` takes the answer as `on_consent`, an async callback with no default. It is a
    required argument so that no value of `GatewayOptions` accepts by omission. FreeRDP's
    callback is optional and its absence accepts (`rdg.c`, `IFCALLRESULT(TRUE, ...
    PresentGatewayMessage ...)`); the `ironrdp-mstsgu` source read for this change accepts
    when no callback is given (`evaluate_consent_message`, `ConsentFallback::Accept`).
  - Neither this answer, the cookie's nor the account's is under the stage timeout, since a person
    may be reading the message, unlocking the cookie or typing the password. The gateway is not read while one is awaited, so a
    WebSocket ping it sends then goes unanswered until the answer. A gateway that
    gives up meanwhile shows as a failure of `gateway-tunnel-auth` after an accept, and of
    `gateway-tunnel-create` after a cookie. A Windows gateway sent nothing during 1100 s of
    pending consent and took the accept after it (#623, under `## Reference behaviour`). Leaving
    the gateway unread there is **the maintainer's judgement** (#623), made on that measurement.
  - Either question is put to the host once the stage it belongs to is announced, the requests
    before it are written, and only while the gateway is still there. A gateway may answer ahead
    of a request (the handshake response can share a read with the 101), and asking first would
    send that request after a refusal. A gateway that closes in the read that carried the
    handshake response or the message fails `gateway-tunnel-create` as closed, unasked. One that
    closes later is not noticed until the host has answered.
  - The message is what the gateway sent, unchecked: control characters reach the host, whose
    display it is.
  - The message is the text up to its first NUL. One that is present and empty is still
    handed over: the field's presence is what the spec keys on. IronRDP treats an empty one as
    absent. What a Windows gateway with no message configured sends is not measured.
  - A tunnel response with a non-zero `statusCode` asks for no consent, whatever its fields.
  - The stage stays `gateway-tunnel-create` while the answer is awaited; consent has no stage of
    its own.
- **A service message goes to the host as text, and nothing waits for it** (#817). The gateway sends
  its administrator's system message as `HTTP_SERVICE_MESSAGE` (`[MS-TSGU]` 2.2.10.13). The core
  emits `GatewayAction::ServiceMessage`; the adapter puts a `GatewayEvent::ServiceMessage` in a
  channel whose receiver the host takes with `GatewayStream::take_events`. No answer goes to the
  gateway, and showing the message is the host's.
  - The way out is a receiver, not a callback or a read of the stream. After
    `connect_over_gateway` the `GatewayStream` is inside the target's TLS stream, which only the
    session runner reads, and a callback would run the host's code inside `poll_read`, where a slow
    one holds the session up. A receiver is also what the session runners take their commands on.
  - The host takes it before the connect takes the stream, and the events that came while the
    tunnel opened are in it. It ends when the stream is dropped.
  - `MAX_HELD_EVENTS` is 16, and an event that finds the channel full is dropped and logged: waiting
    for room would hold the session up, and no limit would let a gateway fill the memory of a host
    that never reads them. One message is at most 65,535 bytes, whose text takes up to 98,301 bytes
    of UTF-8 in an allocation of 131,072 (measured, #817), so at most about 2 MiB is held.
  - `GatewayEvent` is `#[non_exhaustive]`, and a reauthentication request (#819) is its second
    variant. The newest event is the one dropped when the channel is full, and losing that request
    loses the session, so service messages take at most 15 of the 16 places, and the last
    (`KEPT_FOR_REAUTHENTICATION`) is kept for a request. One place is enough: the gateway asks again only after the
    session timeout has run once more, and a second request unread beside the first names the same
    tunnel.
  - It is accepted in every stage. A gateway that sends one before the channel is open does not
    fail the connect, as before #817, when it was a packet type the core skipped. After the
    client's close it is still handed on, unlike data.
  - 1.3.2.1.3 calls service messages "periodic", so the same one may come again. Each goes to the
    host; nothing here compares them. The Windows lab gateway sent each message once (`## Reference
    behaviour`).
  - 2.2.10.13 calls the text "an array of bytes which specifies the message string" and names no
    encoding. The Windows lab gateway sends UTF-16LE (`## Reference behaviour`). It is read as the
    consent message is, UTF-16LE up to the first NUL, an unpaired
    surrogate as U+FFFD and a trailing odd byte dropped. The RPC transport's form of the same
    message is a `wchar_t` array (2.2.9.2.1.9.1.1, "Administrative Message"), and FreeRDP also
    reads this one as UTF-16 (`rdg.c`, `rdg_process_service_message`).
  - **One whose `cbMessageLen` runs past `packetLength` is logged under `rdg_packet` and skipped.**
    `tsgu` answers `InvalidField` as for any packet, and `receive` carries on where every other
    packet's failure ends the tunnel. `packetLength` still says where the next packet starts, the
    message carries nothing the session needs, and before #817 its body was not read at all, so
    ending the tunnel would end a session that used to go on. This rests on #817's confirmed rule
    that reading a message never ends the session; FreeRDP ends the connection there.
- **A reauthentication request goes to the host, and the host answers it over a second connection**
  (#819). When its session timeout is set to reauthenticate, the gateway sends
  `HTTP_REAUTH_MESSAGE` (`[MS-TSGU]` 2.2.10.12, 3.3.6.1) and starts a timer of 1 to 3 minutes
  (3.1.2.2). The core emits `GatewayAction::ReauthenticationRequested` with the tunnel context, the
  adapter a `GatewayEvent` of the same name, and the host calls `reauthenticate_gateway`. That
  dials the gateway, signs in, puts the context in the tunnel create's `reauthTunnelContext`, goes
  through the channel create and closes. The session never leaves the connection, or the two, it was
  opened on. "Second connection" below is the reauthentication's, which over the two-connection
  transport is a pair itself (#825).
  - **The host signs in anew.** The library keeps no cookie, account or password from the first
    sign-in, so it cannot answer the request by itself, and it hands the request out where IronRDP
    answers it in the background with a connection factory it holds (`ironrdp-mstsgu`, `lib.rs`).
  - **An unanswered channel create is not a failure.** `Ok` means that nothing refused the second
    sign-in, not that the session is saved. Windows Server 2019 resets the second connection at the
    channel create whether its resource policy allowed the target or not, and behind the sample
    plug-ins it says nothing at all (`## Reference behaviour`). So a connection that ends there
    without a code, or the stage timeout there, is `Ok`. The verdict comes on the first connection:
    it goes on, or it closes with the gateway's code. A write of the channel create that fails looks
    the same and is `Ok` too; the session then ends with the gateway's code within its timer.
    Before the channel create, every failure is the host's to see, with its stage and code.
  - How closing the second connection went is only logged, since the sign-in is over by then.
  - `reauthenticate_gateway_over` takes a connection the host dialled, as `open_gateway_over` does
    (#736): a host that could open its tunnel only that way could not answer otherwise.
  - The second connection is a whole sequence with the session's `GatewayConfig`, so the gateway's
    consent message is put to the host again, and the lab gateway does send it again. A service
    message or a request that arrives on the second connection goes to nobody. Its timers end with
    it.
  - The request reaches the host in every stage, and also when the capability was not advertised or
    not negotiated: the lab gateway asks either way.
  - One whose body is shorter than its 8 bytes is logged under `rdg_packet` and skipped, as a
    service message that does not decode is: `packetLength` still says where the next packet starts,
    and before #819 its body was not read at all. FreeRDP fails the connection there (`rdg.c`), and
    ignores a whole one, since it does not advertise the capability.
- **The gateway's idle timeout ends a session in which the host gives no input and makes no request**
  (#818, narrowed by #828). The timer is the client's: `[MS-TSGU]` 3.5.2.1 has the client end the
  protocol when it expires, and a product note says idle timeout "is configured on the RDG server and
  is enforced on the RDG client". The machine has no clock (ADR-0001), so it reports `idleTimeout` in
  `GatewayChannel` and `GatewayStream` runs the timer, from the channel's opening. An `idleTimeout` of
  0, or none, runs no timer.
  - **The host's input and requests restart it, and nothing else does.** The requests are a resize, a
    refresh, suppressing or resuming the output, a shutdown request and closing a dynamic channel. What
    the session sends by itself (a frame acknowledgement, an answer to the server), what the target
    sends and keep-alives do not.
  - **A message on a channel does not count, whatever it holds** (#828): the clipboard, a file copy, a
    sound's Wave Confirm ([Audio output](audio-output.md)), the answers to device requests. The runner
    cannot tell one from another, so they count together or not at all. So a session that is only
    watched ends, one that only plays sound ends, and **a copy that takes longer than the timeout is cut
    where the host sends nothing else**.
  - That a message on a channel does not count is **the maintainer's judgement** (#828), made with that
    last consequence known, on the measurement that `mstsc.exe` ends the session in the middle of every
    kind of copy, and of a sound (`## Reference behaviour`). It replaces #818's, by which a message on a
    channel counted: that one was made to keep a long copy up, before anybody had measured `mstsc.exe`.
    The option of counting every byte sent to the target was refused in #818.
  - **`mstsc.exe` was not measured on any of those requests.** They count as they did under #818, and
    #828 left them alone. Of input, pointer moves were measured and keys were not.
  - **Whether touch and pen input count is not settled** (#15). They travel only on a dynamic channel
    (`Microsoft::Windows::RDS::Input`), so a host that sends them itself with `DynamicChannelData` gives
    input that does not count. What `mstsc.exe` does with touch was not measured. Nothing here sends it yet.
  - The ground against every byte is a measurement (`## Reference behaviour`): on an untouched Windows
    desktop the taskbar clock repaints once a minute and the client acknowledges that frame, so a
    timeout of 2 minutes or more would never pass. Every byte is what `[MS-TSGU]` 3.6.2.1.1 says for
    the RPC transport, where the timer SHOULD restart whenever payload is sent; for HTTP the
    specification gives no rule. Windows' own idle limit counts "without user input" (Microsoft's
    `ADMX_TerminalServer` policy page).
  - **The stream has to be told, since it sees only the target's TLS records.**
    `SessionTransport::host_sends` says that the next write is the host's; the session runners call it
    through `write_host_frame` (`restarts_idle_timeout` says for each `SessionCommand` whether it
    counts). It is a method of the trait the runners take, with no default body, so a host's own wrapper
    around the stream does not compile without it. A host that drives the session without the runners
    calls it itself, and is ended in use if it does not. The write half `tokio::io::split` gives cannot make the call, so
    such a host keeps the stream itself within reach.
  - On expiry the stream sends the close packet, and a read fails with `ConnectionAborted` and a write
    with `BrokenPipe`, each carrying a `GatewayIdleTimeout`. The runners turn it into
    `DisconnectReason::GatewayIdleTimeout`, of class `Timeout` as the server's own idle limit is.
    What the stream had taken from the socket before is read first, and a server attribution in it
    outranks the timeout. The shutdown that follows waits for the close response as any other does.
  - The expiry is seen while the stream is read or written. A write that comes after it is refused,
    and `host_sends` after it does not undo it. A write that sees it before the reader does sends the
    close packet itself and wakes the reader, whose timer goes with it. A shutdown that starts first
    ends the timer, so the target's `close_notify` still goes out.
  - The host gets no warning before the end (left out of #818).
- **A non-zero `errorCode` or `statusCode` ends the sequence**, as `[MS-TSGU]` 3.7.5.2 says.
  FreeRDP ends the handshake, the tunnel create and the channel create on `FAILED(hr)` only, so
  it carries on past a positive non-zero code there; its tunnel authorization admits `S_OK` and
  `E_PROXY_QUARANTINE_ACCESSDENIED`. No server has been seen to send a positive code.
- **The handshake response has to answer version 1.0 and offer PAA, or the cookie is not
  asked for.** `[MS-TSGU]` 3.7.3: "The RDG client MUST match the version and capabilities of the
  RDG server. If no match can be made, the RDG client SHOULD stop further progress on the protocol
  connection." With a cookie the client sends 1.0 and asks for PAA alone, so a response with another
  `verMajor`.`verMinor` fails `gateway-handshake` with `VersionMismatch`, and one whose
  `ExtendedAuth` lacks `HTTP_EXTENDED_AUTH_PAA` fails it with `PaaNotOffered`. Both fail before
  the tunnel create, the request that carries the cookie, is written.
  - What licenses the refusal is ADR-0009 §3(a), as its 2026-08-25 amendment reads it for a
    field whose legal values the spec fixes; §1 and §2 are not a partition. It is not a defence
    against a hostile gateway: the gateway that would receive the cookie is the one that writes
    `ExtendedAuth`, and it passes by setting 0x2. It keeps the cookie from a gateway that does
    not offer PAA.
  - PAA is a bit test, because the response carries what the gateway offers. 2.2.10.11 words
    `ExtendedAuth` as "the extended authentication requested by the RDG client", which reads as
    an echo; 3.3.5.3.2 has the gateway include `HTTP_EXTENDED_AUTH_SSPI_NTLM` when it supports
    NTLM, and the Windows Server 2019 gateway of #613 answered 0x7 (smart card, PAA, NTLM) to a
    request of 0x2. The measurement decides it, and that gateway passes. 3.3.5.3.2 also has the
    same rule for NTLM: a client that negotiated it and gets a response without the bit "MUST
    close the connection".
  - The version and the flag checked are the ones `start` sends (`VERSION`, the machine's
    `extended_auth`).
  - A refusal is checked first, so a gateway that refuses with the version zeroed is reported by
    its code.
  - `serverVersion` is not checked. 2.2.10.11: "This field is not used and MUST be set to
    zero." Nothing acts on it, so a non-zero value changes nothing this client does. Accepting
    one is a divergence, so it is logged under the `rdg_handshake` target with the value seen
    (ADR-0009 §3(b), per-area target as its amendment reads it). The Windows Server 2019
    gateway of #613 sent 0.
  - Prior art: FreeRDP logs both fields and acts on neither (`rdg.c`,
    `rdg_process_handshake_response`); it takes the NTLM path on what it asked for.
    `ironrdp-mstsgu` (`lib.rs`, `handshake`) fails on a version other than 1.0 and on a
    non-zero `serverVersion`, and requires the NTLM bit when it asked for NTLM. The
    maintainer's IronRDP fork also fails when it asked for PAA and the bit is missing (commit
    `12b9822f`).
- **`fieldsPresent` of the tunnel create is 0x1 for a PAA cookie.** The spec contradicts itself:
  2.2.5.3.6 defines `HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE` as 0x1, and 3.7.5.2 step 1 says "set
  fieldsPresent to 2". `mstsc.exe` and FreeRDP send 0x1.
- **The gateway's trust policy and crypto provider are separate from the target's.**
  `GatewayOptions::trust` is applied to the gateway's certificate, `ConnectOptions::trust` to
  the target's inside the tunnel; `GatewayOptions::crypto_provider` and
  `ConnectOptions::crypto_provider` split the same way (#678). A TOFU pin store keys by host
  name, so a host that pins both gives each its own store when the two names could collide. A
  `TrustDecider` is not told which hop it is judging (#682): a host that judges the two
  differently gives each policy its own decider. While the target's decider decides, nothing
  reads the tunnel, so nothing keeps it alive (the next item); how long a gateway waits then is not
  measured.
- **Replies and the client's own keep-alives go out while the stream is read.** A keep-alive or a
  WebSocket ping is answered from `poll_read`, ahead of the bytes it returns, and flushed, since a
  TLS stream can hold a write until the next one. The answer to the gateway's close goes out the same
  way, with the read that saw it, and so does the keep-alive of the client's timer (#623). A session
  that stops reading stops sending all of them. When the gateway does not read the replies, reading
  pauses at 256 KiB of them.
- **The two directions may run on different tasks.** A reader held back by unsent replies and a
  writer waiting for them share the connection's one write registration, and a reader and a shutdown
  that waits for the close response share its one read registration (#623). The stream keeps a waker
  for each, and whichever polls registers one that wakes all that wait (`waking_all`); a pending
  write also wakes a reader that waits for bytes, since replies of its own may be unsent. With a
  registration that wakes only the task that took it last, a reader that is cancelled, or that
  returns and is not polled again, leaves the others asleep: a write then never finished, and a
  shutdown sat out its whole timeout with the response already there.
- **Why the gateway closed is the session's terminal value** (#622). A non-zero close status
  fails every later read with `ConnectionAborted` and every later write with `BrokenPipe`,
  each carrying a `GatewayClosed`. The write can come first: data that arrived with the close is
  read before the close is reported, and the runner may answer it, as it answers a `drdynvc`
  Capabilities Request. The target's TLS stream hands either error on unchanged (`tokio-rustls`
  0.26.6, `common/mod.rs`, `read_io` and `poll_write`; on a read,
  `a_gateway_close_reaches_the_runner_through_the_targets_tls`; on a write,
  `a_reply_written_after_the_gateway_close_ends_the_session_through_the_targets_tls`), and the session runners
  recover it with `GatewayClosed::from_io_error` into `DisconnectReason::GatewayClosed`, so
  they stay generic over the stream. A server attribution that arrived before the close
  outranks it on a read and on a write, the higher layer's word over the lower's
  ([Session loop & dispatch](session-loop-dispatch.md)). A close with status 0 is an orderly end
  and stays an unexpected disconnect. `class()` puts every status in `DisconnectClass::Unknown`:
  mapping HRESULTs to host reactions was left out of #622 at its confirm stop. What a Windows
  gateway sends when its session timeout ends a session (#819) and after the target ended one (#774)
  is in *Reference behaviour*. `GatewayStream::close_status` still returns the
  code.
- **The client runs the keep-alive timer of `[MS-TSGU]` 3.3.3.1 and 3.3.6.4** (#623). The interval
  is `GatewayOptions::keep_alive_interval`, 15 minutes by default, the period 3.3.3.1 gives, and
  `None` turns it off. That it is the host's setting, and on by default, is **the maintainer's
  judgement**. Note <53> lists Windows clients that use 8 minutes, and 1 minute once updated.
  - The timer is `GatewayStream`'s and `GatewayStateMachine::keep_alive` gives the packet
    (ADR-0001). It runs from the channel's opening at a fixed interval, whatever data is sent, as
    `ironrdp-mstsgu` does every 15 minutes (`lib.rs`).
  - A tick that nothing was reading for is sent once, with the next read, and the interval starts
    again there.
- **A keep-alive is neither sent nor answered before the channel is open** (#623), nor after the
  client's close. One that arrives then is skipped and logged under `rdg_packet`. Until #623 the
  core answered in every state, and a Windows gateway fails a tunnel authorization that follows a
  keep-alive (`## Reference behaviour`).
- **The next keep-alive to arrive after one the client sent is not answered** (#623). It may be the
  gateway's answer, and two sides that answer everything would go on without end. The packet is a
  bare header, so an answer cannot be told from a keep-alive of the gateway's own timer.
  - Hence a gateway that originates and does not answer gets every other one of its keep-alives
    answered. `[MS-TSGU]` asks for no answer at all: 3.3.6.4 has each side send on its own timer.
  - FreeRDP answers and sends none of its own (`rdg.c`, `rdg_process_keep_alive_packet`);
    `ironrdp-mstsgu` sends and does not answer. Neither does both, so neither needs the rule.
- **Shutting down waits for the gateway's close response** (#623, `[MS-TSGU]` 3.7.5.4).
  `poll_shutdown` sends the close packet, reads and discards data until
  `PKT_TYPE_CLOSE_CHANNEL_RESPONSE`, then sends the WebSocket close frame and shuts the connection.
  - The whole shutdown is bounded by `GatewayOptions::timeouts.stage`. A gateway that does not
    answer gets the close frame then, and the shutdown succeeds; one that does not even take the
    bytes fails it with `TimedOut`.
  - `SessionStream`'s shutdown is bounded with it. `tokio-rustls` 0.26.6 writes all TLS holds,
    `close_notify` included, before it shuts the stream under it down (`common/mod.rs`,
    `poll_shutdown`), so a gateway that takes no bytes would keep it from ever reaching
    `GatewayStream`. `poll_shutdown_through_tls` starts the same deadline first, and once it has
    passed shuts the tunnel down without waiting for TLS. It does so at once when the tunnel has
    already ended, as after a sign-out, when the gateway closes first: TLS fails to write its
    `close_notify` then and never shuts the tunnel down. A host that takes the TLS stream out of
    `SessionStream::GatewayTls` has no such bound.
  - The wait also ends when the tunnel does: the connection's end, a WebSocket close, a frame or
    packet that does not decode, or a close packet of the gateway's own that crosses the client's,
    which is answered as any other.
  - A read after it, or one waiting on another task, ends as the tunnel did: as the end of the stream,
    also when the gateway never answered; with `GatewayClosed` when the gateway's response, or a close
    of its own that crossed the client's, has a non-zero status (#622, above). The shutdown itself
    succeeds then. `[MS-TSGU]` 3.3.5.5 gives the client's close precedence over a crossing one of the
    server's; the status is still handed on. It ends with `InvalidData` after a frame or packet that
    does not decode.
  - No WebSocket close frame is waited for: the Windows gateway sends none.
- **A text frame is dropped**, as FreeRDP drops what is not binary. A masked frame, a reserved
  bit or opcode, and a malformed control frame end the tunnel (RFC 6455 5.1, 5.2, 5.5).
- **The upgrade request carries what RFC 6455, `[MS-TSGU]` 3.3.5.1 and the observed client
  require**: `Host`, `Connection`, `Upgrade`, `Sec-WebSocket-Version`, `Sec-WebSocket-Key`,
  `RDG-Connection-Id`, `RDG-Auth-Scheme: PAA` for a cookie or `Authorization` for a password, and
  `Accept: */*`, `Cache-Control: no-cache` and
  `Pragma: no-cache`, since 3.3.5.1 has the client disallow caching and accept `*/*`. The
  scheme header is spelled as FreeRDP spells it; #613 records `mstsc.exe`'s as
  `Rdg-Auth-Scheme`, and header names compare without case. FreeRDP
  also sends `User-Agent: MS-RDGateway/1.0`, `RDG-Correlation-Id` and a `Content-Length`
  (`http.c`, `http_request_write`). The Windows lab gateway accepts the request without them
  (#613); one third-party gateway needs `RDG-Correlation-Id` (#666, under Reference behaviour).
- **`RDG-User-Id` is the host's** (#623). `GatewayOptions::user_id` adds it to every request of the
  upgrade; `None`, the default, sends none, although 3.3.5.1 says the request SHOULD carry it. It is
  never filled in from the account that signs in, which is **the maintainer's judgement**: the first
  request goes out before the gateway has authenticated anyone. The value is the base64 of the
  name's UTF-16LE bytes with no terminator. 2.2.3.2.3 says only "in Unicode, encoded using BASE64";
  the gateway's event log settled the form.
- **`RDG-Correlation-Id` is the host's** (#666, ADR-0016). `GatewayOptions::correlation_id` adds it
  after `RDG-Connection-Id`; `None`, the default, leaves the request as it was. FreeRDP sets the
  same header (`rdg.c`, `rdg_new`) from its own per-settings id, and writes its headers in
  hash-table order (`http.c`, `http_request_write`), so no order is copied from it. The adapter
  generates no id: `[MS-TSGU]` 2.2.3.2.2 makes the header, when present, the same id as the
  Connection Request's `RDP_NEG_CORRELATION_INFO`, and `open_gateway` runs before the connect
  config, so only the host holds both. Nothing checks that the two agree.
- **The header's GUID is the 16 bytes in array order** (#666). `[MS-RDPBCGR]` 2.2.1.1.2 calls
  `correlationId` an array of sixteen bytes and holds its *first* byte to the 0x00 / 0xF4 rule.
  `[MS-RDPEUDP]` 2.2.2.8 carries the same id (it SHOULD equal 2.2.1.1.2's) as a `DTYP.GUID`
  "transmitted in big-endian byte order" and holds its *most-significant* byte to the same rule, so
  the first byte is the GUID's most significant. `[MS-TSGU]` 2.2.3.2.2 writes the header as the
  curly-braced GUID string, which `[MS-DTYP]` 2.3.4.3 defines as RFC 4122 section 3's: the octets in
  order. So `f8 1d 4f ae 7d ec 11 d0 a7 65 00 a0 c9 1e 6b f6` is
  `{f81d4fae-7dec-11d0-a765-00a0c91e6bf6}`, the same `guid_text` that writes `RDG-Connection-Id`.
  The other reading, Windows' in-memory `GUID` with `Data1` to `Data3` little-endian (`[MS-DTYP]`
  2.3.4.2), would reverse the first three groups; what `mstsc.exe` puts in each is not captured.
  FreeRDP's client sends no `RDP_NEG_CORRELATION_INFO`, so it does not settle it either (`nego.c`
  reads one in `nego_process_negotiation_request`, server side, and writes none). Pinned by
  `the_correlation_header_names_the_bytes_the_connection_request_carries`.
- **An id the Connection Request would refuse is refused before the gateway is dialed** (#666),
  or, for `open_gateway_over`, before anything is written. `prepared` holds it to
  `justrdp::advertise::check_correlation_id`, the rule
  `advertise::check` applies to `ConnectConfig::correlation_id`, and fails in
  `gateway-tcp-connect` with `GatewayFailureKind::CorrelationId` before any stage is announced:
  the header is sent before the connect config is checked, so a later refusal would come after
  the id reached the gateway.
- **What the tunnel costs, measured** (#613, 2026-11-16, `--release`, 256 MiB in 16 KiB writes
  over an in-memory pipe on one thread, three runs, other work running on the host): the bare
  pipe moved 21,990 to 22,380 MiB/s, a `GatewayStream` read 5,360 to 5,680 MiB/s and wrote
  1,250 to 1,330 MiB/s. Writing is the slower way because every client frame draws a mask from
  the OS and is masked byte by byte. The session's writes are input events.
- **`connect_over_gateway` announces `tcp-connect`**, which completes at once: the core's
  `Action::Connect` says "open the stream", and the tunnel is that stream. The core connect
  machine is unchanged.
- **The cookie is written to the gateway and to nothing else.** `PaaCookie`,
  `GatewayStateMachine`, `GatewayAction` and `GatewayStream` print no cookie byte in `Debug`:
  an action prints the length of the bytes, the consent text or the service message it carries. No
  log line and no error carries a packet's bytes.
- **The cookie is zeroed before any memory it was in is freed** (#658). `PaaCookie::from_token` writes
  into a buffer that never grows, `Packet::encode` writes the header and the body into one buffer
  with the cookie last, and `GatewayAction::WriteBytes` and `GatewayStream`'s write buffer are
  `Zeroizing`. `poll_leave_stage` zeroes the write buffer each time it has drained while the tunnel
  opens, so an open tunnel's writes, one frame for each of the session's, zero nothing. The masked
  frame counts as a copy: the mask is sent in front of it. The buffer never moves with the cookie in
  it, since nothing else is queued until it has drained. A chunk is written into the same buffer, grown
  once before it (#825).
- **The `authnCookie` a channel response carries is zeroed too** (#658; the maintainer's call at its
  review, 2026-12-23): the decoded field, the machine's `inbox`, and the stream's read buffer and
  unmasked bytes. The machine and the stream zero those buffers only in a call that began before the
  channel opened, so reading from an open tunnel zeroes nothing. The stream's unmasked bytes go into
  a buffer as long as the read, which a fragmented message cannot make grow.
- **A string the gateway reads up to its NUL is refused when it holds one** (#708).
  `GatewayStateMachine::new` refuses a `client_name` or `target_host` holding U+0000 with
  `GatewayConfigError::Nul { field }` before it builds a packet; `PaaCookie::from_token` and
  `UnicodeString::from_str_nul` refuse one with `EncodeError::InvalidField`
  ([wire-framing](wire-framing.md)). `PaaCookie::from_bytes` takes a blob as given.
- **A `target_host` holding any other control character is refused too** (#822), with
  `GatewayConfigError::ControlCharacter`, since a server that redirects the client may have written it
  ([Server redirection](server-redirection.md)).
- **A failure names the stage the machine was in when it failed.** One read can carry several
  responses, so `run_sequence` asks the machine after each step, and announces every stage a step
  passed through before it reports the outcome.
- **A host can hand over its own connection to the gateway** (`open_gateway_over`, #736). A relay
  host that checks who owns the far end of its connection before the PAA cookie goes out has to
  dial that connection itself. Everything from the TLS handshake on is the same code
  (`over_transport`). A refused config or correlation id still names `gateway-tcp-connect`, as in
  `open_gateway`, but that stage is never announced and `timeouts.tcp_connect` is not used.
  `TCP_NODELAY`, which `open_gateway` sets on its own socket, is the host's to set. The
  gateway's name and port come from the address given, for the certificate check and the `Host`
  header.

## Code

- `justrdp-pdu/src/tsgu.rs` — `Packet`, `decode_with_unread`, `PacketHeader`, `PaaCookie`,
  `UnicodeString`, `TunnelCreate`, `TunnelResponse`, `SohRequest`, `TunnelAuth`, `TunnelAuthResponse`,
  `ChannelCreate`, `ChannelResponse`, `ReauthMessage`
- `justrdp-pdu/src/error.rs` — `EncodeError`, which `Packet::encode` returns (crate-level since
  #670)
- `justrdp/src/gateway.rs` — `GatewayStateMachine`, `GatewayConfig`, `GatewayConfigError` (#708), `GatewayAction`,
  `GatewayChannel`, `GatewayError`, `GatewayErrorKind`, `ADVERTISED_CAPS`, `MAX_PACKET_LEN`,
  `MAX_DATA_LEN`, `without_cookie`, `keep_alive`, `supply_cookie`, `decline_cookie`, `accept_consent`, `decline_consent`,
  `takes_reauthentication`, `reauthenticating`
- `justrdp/src/server_redirection.rs` — `gateway_targets`, `redirected`: the tunnel after a server
  redirection (#822)
- `justrdp-tokio/src/gateway.rs` — `open_gateway`, `open_gateway_over`, `reauthenticate_gateway`,
  `reauthenticate_gateway_over`, `reauthenticated`, `dial`,
  `dialled`, `dial_in`, `prepared`, `over_transport`, `connection_to`, `open_over`, `signed_in`,
  `over_two_connections`, `Requests`, `out_answer`, `run_sequence`,
  `GatewayTransport`, `Framing`, `Question`, `act`, `host_header`, `guid_text`,
  `announce_up_to`, `GatewayStream`, `close_status`, `tls_key_exchange_group`, `take_events`,
  `GatewayEvent`, `MAX_HELD_EVENTS`, `KEPT_FOR_REAUTHENTICATION`, `GatewayClosed`, `GatewayOptions`, `GatewayFailure`,
  `GatewayFailureKind`, `MAX_PENDING_OUT`, `DEFAULT_KEEP_ALIVE_INTERVAL`, `keep_alive_timer`,
  `GatewayIdleTimeout`, `IdleTimer`, `idle_out`, `send_close`,
  `poll_close_response`, `poll_close`, `poll_shutdown_through_tls`, `waking_all`,
  `GATEWAY_CAPTURE_FILE`, `capture_file`
- `justrdp-tokio/src/gateway_auth.rs` — `GatewaySignIn`, `NeverAsked`, `GatewaySignInError`,
  `channel_binding`, `Account`, `Exchange`, `NtlmClient`, `NtlmGateway` (the tests' gateway)
- `justrdp/src/tls.rs` — `end_point_hash`, `EndPointHash`
- `justrdp-tokio/src/two_connections.rs` — `TwoConnections`, `read_past_seed`, `BodyDecoder`, `ChunkError`,
  `encode_chunk`, `parse_out_response`, `parse_in_response`, and the stand-in gateway of two
  connections (`TwoEnds`)
- `justrdp-tokio/src/gateway_http.rs` — the HTTP of both transports: `gateway_request`, `RequestKind`,
  `UpgradeAuth`, `HttpCookies`, `ResponseHeader`, `parse_unauthorized`, `Unauthorized`, `UpgradeError`,
  `base64`, `base64_decode`, `MAX_UPGRADE_RESPONSE_LEN`
- `justrdp-tokio/src/websocket.rs` — `parse_upgrade_response`, `accept_for`, `encode_frame`, `FrameDecoder`,
  `FrameError`
- `justrdp-tokio/src/lib.rs` — `connect_over_gateway`, `ConnectWire`, `SessionStream`,
  `SessionTransport`, `write_host_frame`, `restarts_idle_timeout`, `gateway_end`, `ended_by`, `settle_session_end`, `relay_gateway`, `relay_gateway_closing`,
  `relay_gateway_closing_with_next_data`, `open_tunnel`, `gated_session_server`,
  `a_real_rd_gateway_reaches_the_target_server`,
  `a_redirection_through_a_real_rd_gateway_reaches_the_target_server`
- `fuzz/fuzz_targets/tsgu.rs`, `fuzz/fuzz_targets/gateway.rs`, `fuzz/fuzz_targets/websocket.rs`
- Stage strings: `gateway-tcp-connect`, `gateway-tls-handshake`, `gateway-websocket-upgrade`,
  `gateway-in-connection` (two connections only),
  `gateway-handshake`, `gateway-tunnel-create`, `gateway-tunnel-auth`, `gateway-channel-create`,
  `gateway-channel-open`
- `justrdp/src/advertise.rs` — `check_correlation_id`, shared with the Connection Request (#666)
- Spec sections cited inline: `[MS-TSGU]` 2.2.3.2.2, 2.2.3.2.3, 2.2.5.3, 2.2.6, 2.2.10, 3.1.2.2, 3.3.3.1,
  3.3.5.1, 3.3.5.2, 3.3.5.3.2, 3.3.6.2, 3.3.6.4, 3.5.2.1, 3.7.3, 3.7.5.2 to 3.7.5.4; `[MS-RDPBCGR]` 2.2.1.1.2; `[MS-RDPEUDP]` 2.2.2.8;
  RFC 6455 1.3, 4.1, 5.1 to 5.5; RFC 5929 4; RFC 6265 5.2 to 5.4, 6.1; RFC 9112 6.3, 7.1

## Reference behaviour

**What `mstsc.exe` sends** (#613, captured with a stand-in gateway, `gatewaycredentialssource:i:5`):
`RDG_OUT_DATA /remoteDesktopGateway/` with a WebSocket upgrade, a `Rdg-Auth-Scheme: PAA` header
and no `Authorization` header; handshake `extendedAuth` 0x2; tunnel create with `capsFlags` 0x3f
and `fieldsPresent` 0x1; the cookie as UTF-16LE with a terminating NUL. No capture bytes are in
the repo: the tests' expected requests are written out from these values and the spec layouts.
This client's requests are those bytes except `capsFlags`.

**A Windows gateway refused `capsFlags` 0** (#613, 2026-11-16, the RD Gateway role on Windows
Server 2019 with Microsoft's sample PAA plugins). The client reached `gateway-tcp-connect`,
`gateway-tls-handshake`, `gateway-websocket-upgrade` and `gateway-handshake`, and failed in
`gateway-tunnel-create` with `Refused { code: 0x800759E9 }`, `E_PROXY_CAPABILITYMISMATCH`. The
gateway sent 36 bytes:

```text
02 00 00 00 12 00 00 00 | 00 00 00 00  01 00  00 00  07 00
05 00 00 00 12 00 00 00 | 00 00  e9 59 07 80  00 00  00 00
```

A handshake response (`errorCode` 0, version 1.0, `serverVersion` 0, `ExtendedAuth` 0x7: smart
card, PAA and NTLM) and a tunnel response (`statusCode` 0x800759E9, `fieldsPresent` 0). Whether
the gateway checked the cookie before it refused is not known. The bytes are replayed by
`the_refusal_a_windows_gateway_sent_names_the_tunnel_create_and_its_code`.

**The same gateway opened a tunnel for `capsFlags` 0x4 and the connect reached session-active**
(#613, 2026-11-16, the gateway relaying to its own listener). Every gateway stage passed, then
`tcp-connect` to `session-active` ran inside the tunnel: X.224, the target's TLS, NLA (NTLM) and
activation, desktop 1280×800. The gateway's MS-TSGU packets before the first data packet:

- tunnel response: `statusCode` 0, `fieldsPresent` 0x3 (tunnel id 2, `capsFlags` 0x4). No
  consent message and no `SOH_REQ`;
- tunnel authorize response: `errorCode` 0, `fieldsPresent` 0x3, `redirFlags` 0x9 (drive and
  clipboard redirection disabled), `idleTimeout` 0;
- channel response: `errorCode` 0, `fieldsPresent` 0x7: channel id 1, UDP port 3391 and a
  1,451-byte `authnCookie`, read in that order.

The refusal of 0 and this run used the role's messaging settings as installed: the lab setup
changed none of them. The run reads its gateway, target and cookie from the environment, so
none is committed:

| Variable | Holds |
|---|---|
| `JUSTRDP_TEST_GATEWAY` | the gateway, `host` or `host:port` (443 when omitted) |
| `JUSTRDP_TEST_GATEWAY_TARGET` | the target as the gateway resolves it, `host` or `host:port` (3389 when omitted) |
| `JUSTRDP_TEST_GATEWAY_COOKIE` | the PAA cookie; unset, the test signs in to the gateway with the target's logon |
| `JUSTRDP_TEST_USERNAME`, `JUSTRDP_TEST_PASSWORD`, `JUSTRDP_TEST_DOMAIN` | the target's logon |
| `JUSTRDP_TEST_SERVER` | the VM whose harness lock the test holds, as for the real-VM tests; optional, but with `JUSTRDP_TEST_GATEWAY_IDLE`, or `JUSTRDP_TEST_GATEWAY_REAUTH` set to `refuse` or `ignore`, it has to name the target's VM, since the test then signs out the account's session there, on .136 when unset |
| `JUSTRDP_TEST_GATEWAY_HOLD` | optional: how many seconds the session stays up before the test signs it out, its pointer moved every 20 s: for a system message set during it, or to pass the gateway's idle timeout in use |
| `JUSTRDP_TEST_GATEWAY_IDLE` | optional: `1` gives the session no input, and the test passes only when the gateway's idle timeout ends it. With `sound`, the client also takes sound and confirms each block, and one has to have arrived in the last 5 s before the end: start a sound in the session once it is active, that lasts past the timeout. Set with `JUSTRDP_TEST_GATEWAY_HOLD` or `JUSTRDP_TEST_GATEWAY_REAUTH`, it stops the test before anything is dialled |
| `JUSTRDP_TEST_GATEWAY_REAUTH` | optional, for a gateway whose session timeout is set to reauthenticate, with a `JUSTRDP_TEST_GATEWAY_HOLD` more than 3 minutes past it: `answer` signs in again at each request and passes when the session outlives them; `refuse` signs in again as an account that does not exist and `ignore` does not advertise the capability, and both pass when the gateway closes the channel |
| `JUSTRDP_TEST_GATEWAY_TWO_CONNECTIONS` | optional: when set, the request leaves the WebSocket upgrade out, so a gateway that takes it answers 200, and the test passes only over two connections. The switch is a `cfg(test)` field, out of a host's reach |
| `JUSTRDP_TEST_GATEWAY_REDIRECTOR` | only for `a_redirection_through_a_real_rd_gateway_reaches_the_target_server`, which also needs the cookie: a server that redirects to the target ([its fixture](../../../crates/justrdp-tokio/tests/fixtures/freerdp_redirector/README.md)), `host` or `host:port` as the gateway reaches it |
| `JUSTRDP_GATEWAY_CAPTURE_FILE` | optional: a file every MS-TSGU byte the gateway sends is appended to, one for each gateway connection opened in the process (#826): the first writes the file named, the next ones that name with `.2`, `.3` and so on after it. A transport of two connections counts as one, since only OUT carries the gateway's packets. An empty value counts as unset |

```sh
cargo test -p justrdp-tokio --lib a_real_rd_gateway_reaches_the_target_server -- --ignored --nocapture
```

The test accepts a consent message and prints it, and prints each service message with the seconds
since the tunnel opened. The capture is server-to-client, after the
WebSocket frames or HTTP chunks are read, so the cookie is not in it. A consent message would be, a channel
response's `authnCookie` would be, and so are the target's bytes (TLS records). Read it before
committing it.

**What the run settled**: a Windows gateway opens a tunnel for `capsFlags` 0x4 alone; with no
logon message configured its tunnel response carries no consent field at all, not an empty one;
it refuses 0 with the messaging settings as installed; and it accepts the upgrade request
without FreeRDP's `User-Agent` and `Content-Length`.

**A consent message, accepted** (#613, 2026-11-16, the same gateway with a logon message set in
its Messaging properties to a file holding `justrdp consent test`). The tunnel response came
with `fieldsPresent` 0x13 (tunnel id, caps, consent message), and the message as 42 bytes:
UTF-16LE with a terminating NUL, the length counting the NUL. The test accepted it and the
connect reached session-active.

**A system message, set before the connect and changed during it** (#817, 2026-12-28, the same
gateway, plugin authentication, with a PAA cookie). The tunnel response's `capsFlags` was 0xC, so
the gateway negotiated service messages, and the consent message came as before. The message was set
through WMI, `TSGStoreAdminMsg` of `Win32_TSGatewayServerSettings`, with a start time an hour past
and an end time a day ahead, not in the RD Gateway Manager.

| The message was | It came |
|---|---|
| set before the connect | once, after the tunnel authorization response and before the channel response |
| changed about 65 s after the tunnel opened | once, within the second the call was made |

- Both reached the host as text, while the session ran for the second. Each was `justrdp 817
  before 점검` or `justrdp 817 during 점검`: 44 bytes of UTF-16LE with a terminating NUL, the length
  counting the NUL, and no byte after it.
- Neither came again: the first in the 66 s before the change, the second in the 257 s after it. So
  the "periodic" of 1.3.2.1.3 was not seen in that time.
- The session went on for those 257 s. It was to be held 600 s, and ended when another test run
  logged on to the target directly with the same account and took the session over (the target's
  LocalSessionManager log, event 25), so this run did not sign out. With no message set, a run on
  the same day was held 20 s and signed out, and no service message came.
- Not measured: a change made in the RD Gateway Manager, a message whose start time comes during a
  session, and one removed during it.

**The cookie given when it is asked for, on the same gateway** (#736, 2026-12-22). The test's host
was asked once `gateway-tunnel-create` was announced, the gateway took the cookie, and the
connect reached session-active, desktop 1280×800. The test ended there without signing out, which
left the session disconnected on the target. Since #774 it waits for the desktop and signs the
session out over the gateway's stream, with the teardown's `sign_out_session`, so it also closes
whatever the account left open on the target. The sign-out it types is the Windows Server VMs'
(`shutdown /l /f`), so the target has to be one. The test passes only when the session ends as a
user logoff: a close by the gateway, or a dropped connection, before that fails it. It holds the
harness lock of the VM `JUSTRDP_TEST_SERVER` names, so set that variable to the target's VM when
other VM tests run in the same process.

**What the gateway sends after the target signs the session out** (#774, 2026-12-22, two runs of
that test in native authentication, by password). The target's Set Error Info
(`ERRINFO_LOGOFF_BY_USER`) and its MCS Disconnect Provider Ultimatum came first. In both runs the
gateway closed the channel 5.0 s after the ultimatum with status `0x800759D8`, which
`[MS-TSGU]` 2.2.6.1 names `E_PROXY_INTERNALERROR`, a generic catch-all. So a nonzero close
status does not by itself mean the session failed. The session ended as the logoff, since a
server attribution that arrived before the close outranks it.

**HTTP NTLM on the same gateway** (#744, 2026-12-22), first as it was, set to pluggable
authentication, then switched to native authentication.
Its 401 to a request that authenticates nothing offers `Negotiate`, `NTLM`,
`Digest` and `Basic`, with `Content-Length: 0`; the 401 that carries the challenge has a 341-byte
body.

| Sent | Answer |
|---|---|
| the right password with the certificate's binding, as `Negotiate` or as `NTLM` | 101 |
| the right password with no binding, or with a wrong one (a probe, not this client) | the TLS connection is reset after the authenticate message |
| a wrong password | 401 |
| after the 101: `ExtendedAuth` 0 and a tunnel create without a cookie | `0x800759F9`, `E_PROXY_UNSUPPORTED_AUTHENTICATION_METHOD`, in `gateway-tunnel-create` |

2.2.6 gives the last code to a client that authenticates natively to a gateway in pluggable mode,
or the other way round: the gateway's configuration takes one of the two. Its
`EnforceChannelBinding` setting (`Win32_TSGatewayServerSettings`) was on, which is what the reset
without a binding is laid to; it was not tried off.

Switched to native authentication (`SetDefaultPluginsAndRecycleRpcApplicationPools` of the same WMI
class, after which both plugin names read `native`):

| Sent | Answer |
|---|---|
| the right password, before any authorization policy existed | the consent message, then `0x800759DB` in `gateway-tunnel-auth` |
| the right password, with a connection and a resource authorization policy for the account's group | the channel opens, `redirFlags` 0x80000000 and no `idleTimeout`, and the same account's connect reached session-active, desktop 1280×800 |
| a PAA cookie | `0x800759F9` in `gateway-tunnel-create` |

The policies are made after the switch: the `RDS:\GatewayServer\CAP` and `RAP` paths of the
`RemoteDesktopServices` PowerShell module do not exist in pluggable mode.
`SetAuthenticationPlugin("RdgTestAuthenticationPlugin")` and
`SetAuthorizationPlugin("RdgTestAuthorizationPlugin")` name the sample plugins again. All three runs used
`Negotiate`; `NTLM` alone was tried to the 101.

**The idle timeout on the same gateway** (#818, 2026-12-28).

First, what an untouched session sends, in plugin authentication with no idle timeout set. The
gateway negotiated `capsFlags` 0xE and sent `idleTimeout` 0. For 240 s the host sent nothing. The
logon had finished painting 18 s in; after that only the taskbar clock repainted, at 42, 102, 161 and
221 s, and each time the client sent one 73-byte acknowledgement and nothing else.

Then the timeout itself, in native authentication, with one connection authorization policy
(`Win32_TSGatewayConnectionAuthorizationPolicy`, `IdleTimeout` 2, for
`BUILTIN\Remote Desktop Users`) and one resource authorization policy (any computer, port 3389), both
made over WMI for these runs and deleted after them. The gateway sent `idleTimeout` 2:

| The session was | Result |
|---|---|
| left alone, the clock in view | ended 120.0 s after the channel opened, as `GatewayIdleTimeout { minutes: 2 }`; its last frame had come 81.3 s into the session |
| given a pointer move every 20 s | still up after 200 s, then signed out by the test |

One run of each. What the gateway does when a client does not end an idle session is not measured; what
`mstsc.exe` counts as activity is below (#827, #828). After the switch to native
authentication the policies #744 had made were not there, so a run like this makes its own.

**The session timeout set to reauthenticate, on the same gateway** (#819, 2026-12-28). In native
authentication, with one connection authorization policy (`SessionTimeout` 2,
`SessionTimeoutAction` 1, which the class describes as 0 to disconnect and 1 to reauthenticate) and one
resource authorization policy (any computer, port 3389), both made over WMI for these runs and
deleted after them. The session was given a pointer move every 20 s. Times are from the channel's
opening:

| The client | What the gateway did |
|---|---|
| advertised 0x1E and signed in again at each request | asked at 120 s, reset the second connection at its channel create with no response, asked again at 300 s and did the same; the session was signed out by the test at 427 s |
| advertised 0x1E and signed in again with a wrong account (401 on the upgrade) | asked at 119.7 s, closed the channel at 179.7 s with `0x800759FA`, `E_PROXY_REAUTH_AUTHN_FAILED` |
| did not advertise the capability (0xE) and did not answer | the same: asked at 119.4 s, closed at 179.4 s with `0x800759FA` |
| signed in again after the resource policy was disabled during the session | reset the second connection at its channel create in the same way, and closed the session's channel in the same second with `0x800759FC`, `E_PROXY_REAUTH_RAP_FAILED` |

- So a client without the capability is asked all the same, and loses the session one minute later.
- 300 s is the 2 minutes of the session timeout, the 1 minute of the reauthentication timer and the 2
  minutes again: the session timeout starts over when the other timer expires (3.3.6.2), not when
  the client has signed in. That is when the gateway logs event 310 in
  `TerminalServices-Gateway/Operational`, "reauthenticated". A failure is event 309, and 202 for the client that had not advertised the
  capability.
- **The session timeout took effect only after the `TSGateway` service was restarted.** Before that,
  with the same policy read back over WMI, a session of 503 s that advertised the capability and one
  of 317 s that did not were neither asked nor ended. `Restart-Service` gave up while the service was
  still stopping and left it stopped, so check it and start it. The service restarted in native
  authentication does not load the plug-ins when their names are set again: a cookie got
  `0x800759D8` in `gateway-tunnel-create` until the service was restarted once more.
- Two runs of the first row, the second asked at 119.5 s and 299.5 s; one of each other.

With the sample plug-ins the timeout is not the gateway's. The authorization plug-in hands it a
session timeout of 0, and `Timeout` and `TimeoutAction` of `RDGPluginPolicy.xml` make a thread of
the authentication plug-in call `ReauthenticateUser` (action 0) or `DisconnectUser` (action 1) after
that many minutes (the sample's source). With `Timeout` 2:

| `TimeoutAction` | The client | What the gateway did |
|---|---|---|
| 1 | advertised the capability, or not | closed the channel at 120.0 s with `0x800704D4` |
| 0 | signed in again | asked at 120.1 s, and never answered the second connection's channel create: 15 s in one run, 150 s in another. The sessions went on to 443 s and 312 s, when the test signed them out |
| 0 | signed in again with a cookie the plug-in refuses | `0x800759F8` in `gateway-tunnel-create`; the session went on to 445 s, when the test signed it out |

What the gateway does there with a client that does not advertise the capability is not measured.
What `mstsc.exe` does with a request is below (#827).

**What `mstsc.exe` does through a gateway** (#827, 2026-12-29, the `mstsc.exe` of Windows 11, which names
itself build 10.0.26100.10248). It refused both gateways' self-signed certificates with `0x80072F8F`
and offered no way past, so each was put in the user's root store for the runs and taken out after.

*With a stand-in gateway*, one run of each except where it says otherwise. The account was made up:

| The gateway answered the upgrade request with | `mstsc.exe` |
|---|---|
| 200 and a 10-byte seed | opened a second connection, sent `RDG_IN_DATA` with no body, then again with `Transfer-Encoding: chunked`, and its handshake and tunnel create in the chunks, `capsFlags` 0x3f |
| 404 | went to `RPC_IN_DATA` and `RPC_OUT_DATA` on `/rpc/rpcproxy.dll?localhost:3388`, 2 s later, with a cookie or a password |
| 401 offering `Negotiate`, `NTLM` and `Basic` | `Negotiate`, a SPNEGO token that lists Kerberos, NTLM and NegoEx and carries an NTLM negotiate message (3 runs, `gatewaycredentialssource` 0, 3 and 4). With a PAA cookie the same, tried again every 2 s |
| 401 offering `NTLM`, or `NTLM` and then `Basic` | `NTLM` |
| 401 offering `Basic` alone | no answer, with and without a `realm`, with `gatewaycredentialssource` 0 and 3 (4 runs): it asks the user again |
| 401 offering `Digest` alone | no answer, with and without a `realm` and a `nonce` |
| 401 offering `Basic` and then `NTLM` | no answer |
| 101 with no authentication asked for | `ExtendedAuth` 0 and a tunnel create without a cookie, so no `SSPI_NTLM` |

Its first request never carries an `Authorization` header. No domain was there, so a Kerberos sign-in was
not seen, only offered. Whether it answers `Basic` over RPC was not tried.

*The idle timeout*, on the lab gateway in native authentication with `IdleTimeout` 2, after a restart of
`TSGateway`. Times are from its connected event:

| The session | `mstsc.exe` |
|---|---|
| left alone (2 runs) | ended it at 180 s |
| given pointer moves every 20 s | was still up at 310 s |
| played a sound throughout, about 18 KB a second arriving | ended it at 120 s |
| printed a line every 0.1 s | ended it at 180 s |

- It told the user that the session ended because nothing was done on the remote computer. So what the
  target sends does not count, and neither do the client's automatic replies to it.
- **It looks once a minute whether the timeout has passed since the last input.** That is a reading, not
  something seen inside it: every end measured here and in #828 fell within about a second of a whole
  minute, 120 s without an input and 180 s with one pointer move about 15 s after the connect. The 180 s above fit an input in the
  first minute, such as the pointer crossing the new window, which was not excluded there.
- Keys were not measured.

*What a copy or a sound does to that timeout* (#828, 2026-12-29), the same `mstsc.exe` and gateway,
`IdleTimeout` 2. UDP 3391 was blocked on the gateway, so everything went over HTTP, and `mstsc.exe` ran on
a desktop of its own, where no pointer or key of the user's reaches it. The copies were started and
throttled by scripts, about 64 KB every 0.1 s, to go on for longer than the timeout. One run of each except
where it says otherwise; the end and the bytes are the gateway's, from its events 302 and 303:

| The session | `mstsc.exe` ended it at | Moved by then |
|---|---|---|
| nothing copied (7 runs) | 120 s | |
| one pointer move about 15 s after the connect | 180 s | |
| a file read from the redirected drive, PC to server | 121 s | 26.0 MB, the last read 1 s before the end |
| a file written to the redirected drive, server to PC | 120 s | 60.8 MB, still being written |
| a file pasted from the clipboard, PC to server | 120 s | 21.9 MB |
| a file pasted from the clipboard, server to PC | 120 s | 56.0 MB |
| a sound playing throughout | 120 s | 2.3 MB received, 0.16 MB sent |

- In six of the seven the copy meant for the run never started, and in one the pointer move was not sent;
  nothing else reached the session, so they are the control.
- **So no copy and no sound keeps it up**: the end came in the middle of each.
- With UDP open and the window on the user's own desktop, a session with drives redirected ended at 181 s
  without a copy and at 180 s in the middle of one from the PC. The copy went over UDP there (88.4 MB of it), and
  the user's own input had reached the window in the first minute.

*This client on the same gateway* (#828, 2026-12-29), `IdleTimeout` 2, given no input while a sound played
in the session and each block was confirmed (`JUSTRDP_TEST_GATEWAY_IDLE=sound`):

| A message on a channel | Result |
|---|---|
| does not count (2 runs) | ended as `GatewayIdleTimeout { minutes: 2 }`, 120 s by the gateway's event: 575 and 534 blocks confirmed, the last one within 0.1 s of the end |
| counts, as under #818 (1 run) | still up after 240 s, when the test gave up: 1207 blocks confirmed |

*Reauthentication*, on the same gateway with `SessionTimeout` 2 and `SessionTimeoutAction` 1. **It never
asked the user**, in any of the three:

| The gateway password was | `mstsc.exe` |
|---|---|
| saved in Windows | signed in again at 120 s and 300 s with no window; the session went on |
| typed at the connect and not saved | the same |
| saved, and removed after the connect | could not read it, sent nothing, and the gateway closed the session at 180 s with `0x800759FA`; the user was told that the periodic authentication failed |

- The gateway reset the second connection of the first two at its channel create, as it does with this
  client, and logged event 310 one minute after the request. `mstsc.exe` took no notice of the reset.
- A user name typed without its computer name (`rdptest`) sent nothing to the gateway and brought the
  prompt up again, each time. With the computer name in front it signed in.

**Keep-alives, the close and the user's name on the same gateway** (#623, 2026-12-22, native
authentication). A probe that is not this client signed in over HTTP NTLM on the WebSocket
transport with `capsFlags` 0x4 and never logged on to the target:

| Sent | Answer |
|---|---|
| three keep-alives on the open channel, 3 s apart | none; the channel stays open |
| a keep-alive while the consent message awaits its answer, then the tunnel authorization | `errorCode` 0x8000FFFF, then a reset (2 of 2) |
| nothing for 5 s, 60 s or 1100 s there, or an unsolicited WebSocket pong, then the tunnel authorization | the sequence goes on; the gateway itself sent nothing in the 1100 s |
| a close channel packet | the close response, status 0, in 1 to 3 ms (4 runs and more); the WebSocket stays open (10 s listened) |
| a WebSocket close frame after that | a TCP reset, no close frame |
| `RDG-User-Id` with the base64 of a name's UTF-16LE bytes, no terminator | the sequence is unchanged; the maintainer found the name in the gateway's `TerminalServices-Gateway/Operational` event log |

**When the target drops the connection** the same gateway sends a close channel packet with status
`0x800759D8` (`E_PROXY_INTERNALERROR`), and resets the connection 25 s later when the close goes
unanswered. The target there was an RDP listener that gave up after 90 s without an X.224 request. After a
sign-out the status is the same (#774, above).

This client then ran against it with a keep-alive every 10 ms and a user name, in the real-gateway
test as it was before #774 had it sign out, ending in a shutdown of the client's own:
nine keep-alives went out between the channel's opening and session-active, desktop 1280×800, and
the shutdown got the close response with status 0 in under 1 ms, and in 18 ms in a later run. Whether the gateway originates
keep-alives on an open channel is not measured, since the probe's idle target ends at 90 s. No other
gateway was measured.

**The two-connection transport on the same gateway** (#825, 2026-12-29). A probe that is not this
client, in plugin authentication with a PAA cookie:

| Sent | Answer |
|---|---|
| `RDG_OUT_DATA` with no upgrade headers | `200 OK` with no length, then a body of 10 bytes, `AB CD` five times; the connection stays open, and the packets follow as they are, in no chunks |
| `RDG_IN_DATA` with `Content-Length: 0` | `200 OK`, `Content-Length: 0` |
| `RDG_IN_DATA` with `Transfer-Encoding: chunked`, then one packet in each chunk | nothing on IN; each packet's answer on OUT |
| the chunked request with no empty one before it | the same (1 run) |
| a close channel packet | the close response on OUT, status 0; both connections stay open |
| the last chunk, after that or on an open channel | both connections are reset within 0.1 s (4 runs) |
| the end of IN on an open channel | OUT is reset within 2 ms |
| the end of OUT on an open channel | nothing on IN in 3 s |

Then the real-gateway test with the upgrade left out:

| Signed in with | Result |
|---|---|
| a PAA cookie (plugin authentication) | 16 runs, each session-active at 1280×800. 15 were signed out, the gateway closing with `0x800759D8` 5 s after the logoff as over a WebSocket; one did not end (below) |
| the password (native authentication, `EnforceChannelBinding` on) | 2 runs, both signed out; the host was asked once, and NTLM signed each connection in |
| the password, with a session timeout of 2 minutes set to reauthenticate | the second of those runs: asked at 119.8 s, `reauthenticate_gateway` answered over two connections, event 310 one minute later, and the session went on to 222 s, when the test signed it out |

- One more run with a PAA cookie, once the cookies set on OUT went with the requests on IN, was
  session-active and signed out in 41 s. This gateway set none (`cookies=HttpCookies(0)` in the log), so
  the requests on IN were those of the runs above.
- In the run that did not end, the target logged `EvDisconnected 0xd0000001` for the logoff and never
  event 24, the disconnect every other run has. The gateway logged its own disconnect only when the
  test gave up at 180 s, so it had nothing to close before.
- The gateway's `TerminalServices-Gateway/Operational` log has event 312 for OUT and 313 for IN,
  more than once with a password, and names the transport `HTTP` for both forms.
- `mstsc.exe` goes on over two connections after a 200 as well (#827, below).
- A gateway that does not take the upgrade by itself was not measured: this one takes it when asked.
  Nor was a gateway behind a proxy, or one that sends its body in chunks.

**Which target the same gateway takes, and what it answers for one it does not** (#822, 2026-12-29). A probe that
is not this client opened a tunnel with a PAA cookie and sent one channel create, with the sample plug-in's
policy file naming one target at a time. One run each, two where it says so:

| The target asked for | The policy allowed | Channel response |
|---|---|---|
| the computer name, in capitals or small letters | that name | 0, in 7 and 14 ms |
| the same server's address, or `localhost` | the name | `0x800759DA` in 2 ms |
| the name | the address | `0x800759DA` in 2 ms |
| the name, on another port | the name on 3389 | `0x800759DA` in 2 ms |
| the address | the address | 0, in 7 ms |
| the name, on a port nothing listens on | that | `0x800759DD` after 2.0 s |
| `no-such-host.invalid` | that | `0x800759DD` in 41 ms |
| a single-label name nobody has | that | `0x800759DD` after 2.3 s (2 runs) |
| an address nobody has, on the gateway's own network | that | `0x800759DD` after 21.0 s |

- `0x800759DA` is `E_PROXY_RAP_ACCESSDENIED`. `0x800759DD` is `E_PROXY_TS_CONNECTFAILED`, which `[MS-TSGU]`
  3.2.6.1.4 writes as `HRESULT_CODE`, 0x000059DD; this gateway sent the whole `HRESULT`. The gateway reset the
  connection after each.
- **Several names in one request.** The plug-in compares the first resource name alone (its source, and the
  runs: address then name was refused, name then address taken). With the first one allowed, a name that does
  not resolve or an address nobody has, and the computer name second, the channel opened in 14 ms, so the
  gateway did not wait for the first to fail. With the computer name as an *alternative* name instead, the gateway did not
  connect to it: `0x800759DD`, in 2 ms and 21.1 s. The plug-in hands the gateway only the resource names, so what a gateway does with alternative
  names its policy passes on is not known.
- **This client gave up first.** With the default stage timeout of 15 s, the address nobody has ended as a
  timeout in `gateway-channel-create`, not with the code (one run of the real-gateway test).
- Native authorization policies were not measured.
- **The gateway tries TLS on the target first**: it connected, sent a ClientHello, and after the FreeRDP server
  closed on it connected again and passed the client's own bytes on (every run through a relay that logged them).
- **What a target sends just before it closes can be lost in the gateway.** The redirecting server ends the TCP
  connection right after its last PDU. Of 44 first tunnels to it, 6 failed: in 4 the gateway sent its close
  with `0x800759D8` and never the redirection the target had sent (in the 2 with a capture of the gateway's
  bytes, the relay had handed over as much as in a good run), and in 2 it reset the connection when the X.224
  request went out. With a relay that passed the target's close on 1 s later, 0 of 30 failed. The host sees such a loss as an I/O
  error of the connect, not as a redirection. Whether a Windows server closes that soon is not known.

**A third-party gateway that authenticates PAA cookies needs `RDG-Correlation-Id`** (#666,
measured by the maintainer with a relay host on `ironrdp-mstsgu`, not with justrdp, on
2026-11-10 and 2026-11-30). Without the header it resets the connection before the first
control response. Leaving one header out at a time, with `Rdg-Auth-Scheme: PAA` always sent:

| Left out | `capsFlags` | Result |
|---|---|---|
| nothing | 0x3f | desktop |
| `User-Agent`, `Rdg-Correlation-Id`, `Rdg-Client-Appbuild`, `Rdg-Client-Generation` | 0x4 | reset before the first control response |
| `User-Agent` | 0x3f | desktop |
| `Rdg-Correlation-Id` | 0x3f | reset before the first control response |
| `Rdg-Client-Appbuild` | 0x3f | desktop |
| `Rdg-Client-Generation` | 0x3f | desktop |
| all but `Rdg-Correlation-Id` | 0x4 | desktop |

The value sent was a fresh GUID per connection, in braces, the same one as `RDG-Connection-Id`.
A value unlike it passes too (#669, 2026-11-30, two runs): with every header of the first row and
`capsFlags` 0x3f, but `Rdg-Correlation-Id` a second fresh GUID, the relay reached the desktop. The
two values were not captured on the wire; that they differ rests on the relay's request code. A
second run paired the unlike id with the last row's request (no `User-Agent`,
`Rdg-Client-Appbuild` or `Rdg-Client-Generation`, `capsFlags` 0x4), the shape justrdp sent until
#817: desktop too. 0xE, which it sends now, was not tried there. So the gateway needs the header
present, not equal to `RDG-Connection-Id`. Why the gateway wants the header is unknown: its code
and logs were not available. One gateway; justrdp has not been run against it, since it is not
reachable from here.

**`Chain` already accepts that gateway's certificate on its relay host** (#667, 2026-11-30,
closed as not needed). The relay's application puts a self-signed certificate in the current
user's root store at login: not a CA, `serverAuth`, its SAN listing `localhost`, `127.0.0.1` and
`127.0.0.2` to `127.0.0.99`. The relay dials the gateway at a loopback address in that range,
through a local tunnel. `rustls-platform-verifier` 0.7.1, which `Chain` uses, accepted both such
certificates in that store for `127.0.0.15` and `localhost`, refused them for `127.0.0.200`
(`NotValidForName`), and refused the same bytes with one bit changed. The verifier was called on
the stored certificates; no handshake with the gateway ran. The relay's own rule (the leaf, byte
for byte, in that store, the name not compared) differs from `Chain` only for a certificate whose
names miss the address dialed, or one issued by a certificate in the store. The gateway there
presents neither.

**Still open after it**:

- **the nonce length of the tunnel response.** `[MS-TSGU]` 2.2.10.21 says 16 bytes (a GUID) and
  `tsgu` follows it; FreeRDP's `rdg.c` skips 20 and IronRDP's `ironrdp-mstsgu` reads a `u16`,
  neither with a reason. It is present only under `fieldsPresent` 0x4
  (`HTTP_TUNNEL_RESPONSE_FIELD_SOH_REQ`), which a gateway should not set for a client that did
  not advertise `HTTP_CAPABILITY_TYPE_QUAR_SOH`. If the capture shows that bit, keep the bytes:
  they settle it. The run's tunnel response did not set it.

## Cross-cutting invariants

- [Freed memory holds no secret](../invariant/freed-memory-holds-no-secret.md) — the cookie, in clear and
  masked.
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) — the parsers
  that read the gateway's bytes: `tsgu::Packet::decode`, `GatewayStateMachine::receive`,
  `FrameDecoder::feed`, `parse_upgrade_response`, `parse_unauthorized`, whose challenge `base64_decode`
  reads (#744), and for two connections `parse_out_response`, `parse_in_response`, `BodyDecoder::feed` and `HttpCookies::collect` (#825). Each has a property and a fuzz target.
  **`tsgu`'s undirected property reaches only the header** (#612): random bytes rarely form a
  `packetLength` that covers a body, so the bodies are reached by its corrupted-packet property,
  which overwrites and truncates valid packets. The properties here are built the same way, from
  well-formed packets and frames with fields overwritten.
- [What we advertise, we must implement](../invariant/what-we-advertise-we-must-implement.md) —
  `ADVERTISED_CAPS`, which is why it is the idle timeout, consent signing and service messages alone,
  and why `HTTP_CAPABILITY_REAUTH` waits for the host to say that it answers the requests (#819).
  The idle timeout was advertised while #613 was written, on the reading that the gateway enforces
  it, and taken out by its review: the timer in 3.3.6.1 is the server's session timeout, and the idle
  one is the client's. #818 put it back with the timer.
- [A decoded field with no reader is an unstated decision](../invariant/a-decoded-field-with-no-reader-is-an-unstated-decision.md)
  — the tunnel response's `nonce` and `serverCert`, the tunnel authorization's
  `SoHResponse`, and the channel response's `udpPort` and `authnCookie` are decoded and not
  read. Each belongs to a capability that is not advertised or a transport that is not built.
  The tunnel response's `serverVersion` is decoded and not read for another reason: 2.2.10.20
  calls it the version of the RDGHTTP protocol and fixes no value, so no value it carries is a
  divergence, and none is logged. `redirFlags`, `idleTimeout`, the ids and the negotiated
  capabilities reach the host in `GatewayChannel`, `consentMsg` in `on_consent`, and a service
  message's text and a reauthentication request's context in `GatewayEvent`.
  The handshake response's version and `ExtendedAuth` are enforced, and its `serverVersion` is
  recorded on `HandshakeResponse::server_version` as unchecked and logged when non-zero; all
  three are under `## Design model`.

## Blast radius

- [TLS transport security & server trust](tls-transport-security.md) — `tls_handshake` and
  `TrustPolicy` now serve two handshakes, the gateway's and the target's.
- [Adapter drive loop](adapter-drive-loop.md) — `connect_inner` is generic over the wire it
  dials, and `SessionStream` has two variants for a session inside a tunnel.
- [X.224 negotiation](x224-negotiation.md) — the first bytes inside the tunnel, and the correlation
  id: `advertise::check_correlation_id` refuses the same ids for the Connection Request and for
  `RDG-Correlation-Id`, so a change to that rule moves both (#666).
- [NLA / CredSSP authentication](nla-credssp.md) — runs over `TlsStream<GatewayStream>`. The
  gateway's sign-in takes the same `Credentials` and the same `ntlm_only_negotiate`, so an `sspi`
  bump or a change to either moves both (#744). `waking_all` also serves the OS CredSSP stream
  (`OsCredSspStream::poll_channel`, #733).
- [Session loop & PDU dispatch](session-loop-dispatch.md) — the session runners read and write a
  `SessionStream`, and what goes out only while the stream is read stops with them. Which
  commands of the host restart the gateway's idle timeout is theirs to say
  ([Adapter drive loop](adapter-drive-loop.md), #818, #828).
- [Wire framing primitives](wire-framing.md) — `tsgu` reads through `ReadCursor`.
- [Server redirection](server-redirection.md) — a redirected connection's next tunnel: which names the gateway
  is asked for, and in what order (#822).
- [Verification harness](verification-harness.md) — the stand-in gateway (`StandIn`,
  `relay_gateway`) and the `JUSTRDP_TEST_GATEWAY*` variables.
- [Supply chain and gates](supply-chain-and-gates.md) — the fuzz crate now depends on
  `justrdp-tokio`, through its `fuzzing` feature.

## Known holes / open

- **Not built**: Kerberos to the gateway (#45), Basic and Digest HTTP authentication, `SSPI_NTLM`
  extended authentication, the RPC transport, UDP, and HTTP proxies.
- **Random bytes on OUT that come in two parts can fail the tunnel** (#825). What arrives after the
  first 10 or more were skipped is read as a packet, and `gateway-handshake` fails with `PacketTooLong`.
  They would have to come later than IN's dial, TLS handshake and sign-in take. The Windows gateway
  sends its 10 with the response; a gateway that sends the 100 of 3.3.5.1 was not measured.
- **No proxy that picks the server by a cookie was at hand** (#825), so only the stand-in gateway has
  set one. A reauthentication carries cookies between the two connections of its own pair, but its first
  request has none of the session's, so such a proxy may send it to another gateway than the one that
  holds the tunnel.
- **The status of an answer to the chunked `RDG_IN_DATA` request is not read** (#825). A gateway that
  refuses that request and keeps the connection shows as a timeout of `gateway-handshake`, and one that
  closes it as an I/O failure there; the length of the answer is in the debug log.
- **`Ok` from `reauthenticate_gateway` is not the gateway's verdict** (#819), which reaches the client
  only on the session's own connection (`## Design model`).
- **What still waits in the socket when the idle timeout passes is not read** (#818). A host that had
  stopped reading by then gets `GatewayIdleTimeout`, also where data, a server attribution or the
  gateway's own close had arrived before it. A session runner reads all the time, so it meets this
  only when the host holds it up. Reading the socket first would need a limit, or a target that goes
  on sending would put the end off.
- **A write that fails on the gateway's close ends the session before the rest of the data
  that came with it is read.** A runner reads at most 16 KiB at a time. When that data is
  longer and the answer to its first part fails, a server attribution further on is never fed,
  and the end is `GatewayClosed`. Traced, not tested.
- **Only a TLS-only connect reaches session-active through a tunnel in a loopback test.**
  `through_a_gateway_each_hop_reports_its_own_group` (#679) connects through `relay_gateway_with`
  to `session_active_server`, so `ConnectWire::tls_session` for a `GatewayStream` runs there and
  in the real-gateway test; `plain_session` runs in neither (the next item). The NLA loopback
  connects through a tunnel still end after CredSSP, where the mock target hangs up. A session
  runner over `SessionStream::GatewayTls` is tested (`a_session_runs_inside_a_gateway_tunnel`).
- **Standard RDP Security through a tunnel is untested.** `SessionStream::Gateway` exists
  because `connect_inner` is generic; the server's refusal of that protection is recognised by
  a reset or an end of the socket, which a tunnel may report differently.
- **A gateway may end the connection while the host is asked for the account.** Nothing is read then,
  so it shows as an I/O failure of `gateway-websocket-upgrade` after the answer. How long a Windows
  gateway keeps the connection after its 401 is not measured.
- **Only the real-gateway test runs a whole connect after an accepted consent message.** The
  stand-in gateway of the adapter's unit tests sends one and opens the tunnel; `relay_gateway`,
  which the loopback connect runs through, sends none.
- **`RDG-Correlation-Id` is sent only when the host gives an id, and no run has carried it.**
  The third-party gateway that needs it is not reachable, and the Windows lab gateway accepts the
  request without it. Which byte order `mstsc.exe` uses is derived from the specifications, not
  captured ([X.224 negotiation](x224-negotiation.md)).
- **No test closes a real gateway's tunnel from the client's side.** The real-gateway test signs the
  session out, and the gateway then closes first (#774). The close response was measured before that
  (`## Reference behaviour`); the loopback tests cover the order.
- **No test covers that a stream writes to the capture file of its own**, only how the files are named
  (`each_gateway_connection_is_captured_in_a_file_of_its_own`). Measured with the variable
  set (2026-12-30, #826): `cargo test -p justrdp-tokio --lib reauthenticat` ran 8 tests and wrote 13
  files, each opening with a handshake response.
