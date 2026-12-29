<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logo/readme/justrdp-readme-dark.png">
    <img alt="justrdp" src="logo/readme/justrdp-readme-light.png" width="600">
  </picture>
</p>

<p align="center">
  <b>A pure-Rust RDP client library, built as a sans-IO state machine.</b>
</p>

<p align="center">
  <a href="https://github.com/kihyun1998/justrdp/actions/workflows/test.yml"><img alt="test" src="https://github.com/kihyun1998/justrdp/actions/workflows/test.yml/badge.svg"></a>
  <a href="https://github.com/kihyun1998/justrdp/actions/workflows/fuzz.yml"><img alt="fuzz" src="https://github.com/kihyun1998/justrdp/actions/workflows/fuzz.yml/badge.svg"></a>
  <a href="rust-toolchain.toml"><img alt="rust toolchain" src="https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fkihyun1998%2Fjustrdp%2Fmaster%2Frust-toolchain.toml&query=%24.toolchain.channel&label=rust&color=orange"></a>
  <img alt="license" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue">
</p>

---

justrdp is an RDP client written from scratch in Rust. It owns every RDP-native layer — X.224,
MCS, GCC, capability exchange, the session loop, virtual channels, codecs and surfaces — and
delegates only security-critical work that is not RDP: TLS to [`rustls`](https://github.com/rustls/rustls)
and NTLM, for NLA and for signing in to an RD Gateway, to
[`sspi`](https://github.com/Devolutions/sspi-rs).

## Why

- **The host decides every policy flag.** Nothing in justrdp hardcodes a choice that is the
  host's to make, and nothing advertises what the core cannot handle (ADR-0016). In particular,
  all `earlyCapabilityFlags` reach the wire as the host sets them, including
  `SUPPORT_DYN_VC_GFX_PROTOCOL`, the flag that turns on the Graphics Pipeline (EGFX) on modern
  Windows servers.
- **The core does no I/O.** The connect sequence and the session loop are pure transitions:
  bytes in, actions and bytes out. There are no sockets, no async runtime and no TLS policy in the
  core, so it can be tested deterministically without a network and driven from any runtime.
- **Every codec is our own.** RemoteFX, RemoteFX Progressive, ClearCodec, NSCodec, Planar,
  interleaved RLE and zgfx are all implemented in this repository. No `ironrdp` crate is in the
  runtime dependency graph.

## Crates

| Crate | Role | Depends on |
|---|---|---|
| [`justrdp-pdu`](crates/justrdp-pdu) | RDP wire-format PDUs: encode what a client sends and decode what it receives, and the reverse for the connection-setup PDUs a relay host needs | `zeroize` |
| [`justrdp-security`](crates/justrdp-security) | The legacy RDP cryptography, usable without the rest of justrdp | `justrdp-pdu`, `zeroize` |
| [`justrdp-codecs`](crates/justrdp-codecs) | Bitmap and surface codecs, decoding to RGBA8888, and the RDP6 planar encoder a relay host's test server sends bitmaps with | `justrdp-pdu`, `zeroize` |
| [`justrdp`](crates/justrdp) | The sans-IO core: connect and session state machines, virtual channels, framebuffer | `justrdp-pdu`, `justrdp-security`, `justrdp-codecs`, `x509-cert`, `tracing`, `zeroize` |
| [`justrdp-tokio`](crates/justrdp-tokio) | The Tokio adapter: socket, TLS handshake and trust, CredSSP, per-stage timeouts, session runner | `justrdp`, `tokio`, `rustls`, `sspi` |

`tokio`, `rustls` and `sspi` may appear only in `justrdp-tokio`.

## What it does

**Connection**
- X.224 negotiation of TLS, HYBRID (NLA), HYBRID_EX and, at a redirection's target, RDSTLS
- NLA through CredSSP with NTLM, and Restricted Admin mode, which hands the server no password
- Server certificate checking against the OS trust store, with trust-on-first-use pinning
- Licensing, client info and capability exchange through to an active session
- A timeout for each stage; a failure names the stage it happened in (`tcp-connect`,
  `x224-negotiate`, `tls-handshake`, `nla-credssp`, …)
- Typed disconnect reasons and auto-reconnect cookies
- For a relay host, which is the server to an unmodified client: decoding the client's X.224
  Connection Request, MCS Connect-Initial, Send Data Request and Client Info, and encoding the
  Connection Confirm and Send Data Indication it answers with. This is not a server role
  (ADR-0021)
- For a host whose own tests run an RDP server in its process: encoding the session PDUs that
  server sends (Bitmap Update, pointer updates, Set Error Info, Deactivate All, Shutdown Denied)
  and decoding the client's fast-path input, Refresh Rect and Shutdown Request; on the dynamic
  channels, encoding the DRDYNVC, Display Control and EGFX PDUs it sends (AVC420 framing included,
  the H.264 bitstream being the host's) and decoding what the client answers (ADR-0021 Amendment)

**Graphics**
- Slow-path and fast-path bitmap updates (interleaved RLE, Planar)
- The Graphics Pipeline (EGFX) over a dynamic virtual channel: surfaces, cache and blits, with
  RemoteFX, RemoteFX Progressive, ClearCodec and NSCodec, compressed with zgfx
- Pointer shapes and the pointer cache; shapes up to 384×384 when the host adds the Large Pointer
  capability set
- Output as a `FrameUpdate`: a dirty rectangle plus RGBA8888 pixels
- Asking the server to redraw a region or to pause and resume graphics (Refresh Rect, Suppress
  Output)

**Server Redirection**
- The host is told when a server sends the client to another one, while connecting or in a session, with
  the target's addresses, names and certificate. The host reconnects:
  `justrdp::server_redirection` builds the next configuration, and `ConnectOptions::dial_address` dials an
  address while the certificate is checked against a name. Behind an RD Gateway,
  `server_redirection::gateway_targets` and `GatewayConfig::redirected` name the next tunnel's target
- RDSTLS sign-in at the target with the encrypted password the server sent, only to the server whose certificate the
  redirection names
- Tested against a server on FreeRDP's library, directly and through a Windows Server 2019 RD Gateway, and against
  GNOME's remote login. RDSTLS through a real RD Gateway and a Windows farm with a connection broker are untested

**Input and channels**
- Keyboard (scancodes), mouse and lock-key sync, sent fast-path when the server supports it
- Static and dynamic virtual channels. Any static channel the core does not handle is passed to
  the host as raw messages
- Display Control (resize)
- Sans-IO helpers for clipboard (`justrdp::cliprdr`), drive, printer, serial port and parallel port
  redirection (`justrdp::rdpdr`), printers whose driver the server lacks (`justrdp::rdpexps`), audio output
  (`justrdp::rdpsnd`), audio input (`justrdp::audin`), the client's location
  (`justrdp::location`) and WebAuthn requests (`justrdp::webauthn`). The host drives them, so the
  session itself interprets none of these protocols

## Usage

justrdp is not on crates.io yet. Depend on it by git:

```toml
[dependencies]
justrdp = { git = "https://github.com/kihyun1998/justrdp" }
justrdp-tokio = { git = "https://github.com/kihyun1998/justrdp" }
```

The Tokio adapter drives the whole sequence. The host builds the `ConnectConfig` (GCC data,
capability sets, licensing entropy): every flag is the host's choice.

```rust
use justrdp::{ConnectConfig, SessionConfig, SessionStateMachine};
use justrdp_tokio::{connect, run_session, Credentials, ServerAddr};

let config: ConnectConfig = /* your GCC, capability and license settings */;
let credentials = Credentials {
    username: "user".into(),
    password: String::from("secret").into(),
    domain: None,
};

let mut outcome = connect(
    ServerAddr::new("rdp.example.com", 3389),
    config,
    credentials,
    |stage| println!("stage: {stage}"),
)
.await?;

let session_config: SessionConfig = /* channel IDs and desktop size from `outcome` */;
let mut machine = SessionStateMachine::new(session_config, outcome.activation.leftover)?;

let reason = run_session(
    &mut outcome.stream,
    &mut machine,
    |frame, framebuffer| { /* copy `frame.rect` from `framebuffer` to your surface */ },
    |cursor| { /* update the pointer */ },
)
.await?;
```

`run_session_with_input` adds an input channel, and `run_session_with_commands` adds resize,
redraw and pause requests, virtual channel writes, frame acknowledgement by the host and
cancellation.

## Design

The core never touches a socket. It returns `Action`s (open a socket, write these bytes, start
TLS), and the adapter carries them out and feeds the results back as `Event`s. Because the TLS
handshake and the CredSSP token loop are state machines of their own, they run in the adapter,
and the core never sees a TSRequest.

What stays with the host: the socket and runtime, TLS trust, credentials, the frame sink and how
it is presented, input device semantics, clipboard and redirection policy, reconnect strategy and
every policy flag.

More detail:

- [`GLOSSARY.md`](GLOSSARY.md): vocabulary and the core/adapter boundary
- [`docs/adr/`](docs/adr/): architecture decision records
- [`docs/map/`](docs/map/README.md): what moves when each area changes
- [Issues](https://github.com/kihyun1998/justrdp/issues): unbuilt work, as `epic` issues

## Testing

- **Differential and corpus tests.** Codecs are checked against byte streams captured from a real
  Windows Server and against expected output derived independently of the decoder.
- **Property tests and fuzzing.** Every decoder of untrusted input has `proptest` properties
  ("never panics") and a `cargo-fuzz` target run in a weekly CI lane (`fuzz/`, outside the
  workspace).
- **A 32-bit overflow lane.** Dimension overflow guards are proven on a 32-bit target.
- **Real VM runs.** Connect and session behaviour is verified against a real Windows Server 2019
  VM.

The merge gate is [`.github/workflows/test.yml`](.github/workflows/test.yml): run its steps
locally to reproduce it.

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
