# justrdp

A pure-Rust RDP client library that owns every RDP-native protocol layer, so the host holds every
policy flag ([ADR-0017](docs/adr/0017-rebuild-so-the-host-holds-every-policy-flag.md)).

## Language

### Connecting

**Connection**:
One attempt to establish an RDP session with a server, from the TCP dial until it becomes a
Session or fails.

**Connect Stage**:
A labelled step of the Connection, shared by diagnostic logging and the host's progress UI. There
are seven, entered in order:

1. **tcp-connect**: the TCP dial to the server.
2. **x224-negotiate**: the X.224 Connection Request/Confirm that selects the security protocol
   (SSL / HYBRID / HYBRID_EX / RDSTLS).
3. **tls-handshake**: the TLS upgrade.
4. **nla-credssp**: Network Level Authentication over CredSSP, or, at the target of a server
   redirection, the RDSTLS sign-in in its place. Skipped when the server selects TLS-only security
   (SSL).
5. **capability-exchange**: client/server advertise and negotiate feature flags and desktop size.
6. **activation**: synchronize, control and font exchange that finalize the session.
7. **session-active**: entered on successful activation; lasts until disconnect.

**Gateway Stage**:
A labelled step of opening a Gateway Channel, announced like a Connect Stage and named in a
failure. There are nine, entered in order: **gateway-tcp-connect**, **gateway-tls-handshake**,
**gateway-websocket-upgrade**, **gateway-in-connection**, **gateway-handshake**,
**gateway-tunnel-create**, **gateway-tunnel-auth**, **gateway-channel-create**, and
**gateway-channel-open**, after which the Connect Stages run inside the tunnel.
**gateway-in-connection** is entered only where the gateway does not take the WebSocket upgrade and
is used over two connections.
_Avoid_: counting these among the Connect Stages

**Session**:
A live RDP session after activation, lasting until disconnect or a fatal error.

**Administrative session**:
What mstsc's `/admin` asks for, and a host asks for through `ConnectConfig::cluster`: the Client
Cluster Data's `REDIRECTED_SESSIONID_FIELD_VALID` with session 0. A server with the RD Session Host
role opens a remote administration session that needs no client access licence; one without it
treats the connection as a plain one.
_Avoid_: console session (Windows Server 2008 and later connect `/admin` to no physical console)

**Server redirection**:
A server's instruction to end the Connection and connect to another server, or to the same one with a
Routing token. The core reports it and stops; the host decides whether to follow it.
_Avoid_: redirection alone (drives, printers and ports are redirected too), reconnect (which goes back to
the same Session after a break)

**Routing token**:
Bytes in front of the X.224 Connection Request that tell a load balancer or a broker which server takes
the Connection. They come from a Server redirection or from the host and go out unchanged. justrdp compares
one that begins with `tsv://` with the `TsvUrl` a Server redirection answers with, and reads nothing else in
them.
_Avoid_: cookie (`mstshash`, the user name in the same place, and the auto-reconnect cookie are others)

**Restricted Admin mode**:
A Connection in which NLA authenticates the user and then hands the server empty credentials, so the
password does not reach it. A host asks for it through `ConnectConfig::restricted_admin`.
_Avoid_: administrative session (mstsc's `/restrictedAdmin` asks for both; here each is asked for on
its own)

**Deactivation**:
The stretch of a Session from the server's Deactivate All until the capability exchange and
activation it starts complete again, during which input and share-bound requests are not sent.
_Avoid_: pause, suspension (a server suspending virtual channel traffic is a different thing)

**Reactivation**:
The end of a Deactivation: the Session is live again on the newly negotiated capabilities, most
often a new desktop size.
_Avoid_: reconnect (a new Connection, not the same Session)

**Server Announcement**:
What the server's Demand Active capability sets tell the Session it may do: the input transport
(`inputFlags`) and whether Refresh Rect and Suppress Output are invited. Read by one rule at
connect and at every Reactivation.
_Avoid_: server capabilities (the full set list, most of which the Session never reads)

### Shape of the library

**Sans-IO Core**:
The protocol logic as pure state machines: bytes and events in, actions and outputs out, with no
socket, runtime or async in it.

**Host Adapter**:
The layer that makes the Sans-IO Core real: it owns the socket and runtime, runs the TLS handshake
and CredSSP loop, and forwards outputs to the host.

**Policy flag**:
A value the client sends that a host may legitimately want different for its own reasons, such as
`earlyCapabilityFlags` or the EGFX versions. The host owns it.
_Avoid_: feature flag, policy-bearing field

**Relay host**:
A host that is the server to an unmodified RDP client, such as `mstsc.exe`, and the client to the
target. `justrdp-pdu` decodes what such a client sends and encodes the answers for the
connection-setup PDUs it relays; that is wire codecs, not a server role
([ADR-0021](docs/adr/0021-a-relay-host-reads-what-a-client-sends.md)). A host whose own tests run
an RDP server in its process uses the same codecs in both directions, and is not a server role
either (ADR-0021 Amendment 2026-12-09).
_Avoid_: server, acceptor (no state machine accepts a connection)

**Implementation flag**:
A value that only tells the server what the core handles, such as rdpdr's `ioCode1`. The core owns
it.
_Avoid_: capability flag (both kinds travel in capability sets)

### Graphics

**Frame Update**:
A rectangle of the **Virtual Desktop** and its new pixels in RGBA8888, the unit justrdp hands the
host during a Session.

**Virtual Desktop**:
The one rectangle that encloses every monitor of the session's **Monitor Layout**; a **Frame
Update**'s rectangle is measured from its top-left corner.
_Avoid_: desktop (alone, when more than one monitor is meant), screen

**Monitor Layout**:
The client's monitors as the server is asked to see them: each one's position relative to the one
primary monitor, size, scale and orientation. A single-monitor session has a layout of one.
The layout the server applied, which it tells back, is the server's Monitor Layout: each monitor's
position and size in the **Virtual Desktop** and which one is primary, nothing else.
_Avoid_: display configuration, monitor list

**Open frame**:
A frame the server started and has not yet ended: a drawing-order Frame Marker start, or a Graphics
Pipeline `StartFrame`. It holds back the Frame Updates of what it painted until its end, or until
the host releases it.

**Frame acknowledgement**:
The client's report that a Graphics Pipeline frame has ended, by the frame's ID. The server keeps
the frames it sent and has not had acknowledged, and that list is its flow control. By default
justrdp acknowledges a frame as it ends; a host that takes acknowledgement over acknowledges each
frame once it has presented it.

**Offscreen bitmap**:
A surface the server creates on the client and draws on out of sight, then copies onto the screen
with a MemBlt. Drawing orders paint the current target, the screen or one offscreen bitmap, and
only paint on the screen becomes a Frame Update.
_Avoid_: offscreen surface (the spec's "surface" is the target, either kind)

**Legacy graphics**:
The graphics path of a session without the Graphics Pipeline: bitmap updates and surface commands
decoded straight into the framebuffer.
_Avoid_: slow path (MS-RDPBCGR's name for the non-fast-path PDU framing)

**Graphics Pipeline**:
The production graphics path on modern Windows (MS-RDPEGFX, "EGFX"): codec-compressed updates to
Surfaces, carried over a Dynamic Virtual Channel and enabled by `SUPPORT_DYN_VC_GFX_PROTOCOL`.

**Surface**:
An off-screen pixel buffer in the Graphics Pipeline that the server creates, draws into, caches
from and maps onto the visible desktop.

**Differential Oracle**:
A reference decoder (`ironrdp-graphics`) fed the same encoded input as a justrdp codec so their
outputs can be compared; scaffolding with a retirement condition, never the definition of a
correct picture.

### Channels

**Virtual Channel**:
A named side-band stream multiplexed over the Connection for features beyond the desktop image,
such as clipboard, audio and drive redirection.

**Static Virtual Channel**:
A Virtual Channel negotiated at GCC from the client's channel list.

**Dynamic Virtual Channel**:
A Virtual Channel the server opens on demand over the `drdynvc` channel.

**Host-terminated Channel**:
A Virtual Channel whose protocol the host runs to its end, such as clipboard, device redirection,
Easy Print, audio output, audio input, location and WebAuthn; the core carries its messages without
interpreting them.
_Avoid_: host channel, channel helper

**Core-terminated Channel**:
A Virtual Channel whose protocol the core runs to its end, such as the Graphics Pipeline and
Display Control.
_Avoid_: internal channel, DVC processor

**Gateway Channel**:
The connection an RD Gateway opens to the target server inside a tunnel and relays the RDP bytes
over (MS-TSGU `HTTP_CHANNEL_PACKET`). It is what `tsgu::ChannelCreate` and `tsgu::ChannelResponse`
name, and it is not a Virtual Channel.
_Avoid_: calling it a Virtual Channel, or a Virtual Channel a gateway channel
