# Verification harness

## What it is

How this project knows it is right: a differential oracle against
`ironrdp-graphics` / `ironrdp` for codecs and crypto, a corpus of real Server 2019
captures for ClearCodec, property tests that assert decoders never panic, a weekly
libFuzzer lane, a coverage discovery job, and a real Windows Server 2019 VM for the
things only a server can prove. Verification is a territory because it is something
the system does — and because a claim about correctness here is load-bearing
everywhere else.

## Governing decisions

- [ADR-0003](../../adr/0003-phased-codecs-differential-oracle.md) — the oracle
  strategy and the phase-out condition.
- [ADR-0007](../../adr/0007-stage-boundary-codec-verification.md) — stage-boundary
  verification where no assembled oracle exists; the #118 amendment adds
  assembly-layer independence.
- [ADR-0008](../../adr/0008-robustness-testing-fuzz-and-property.md) — proptest on
  stable in the PR gate, coverage-guided fuzzing on a weekly CI lane.
- [ADR-0011](../../adr/0011-zero-ironrdp-terminal-state.md) — the oracle is scaffolding
  with a **retirement** condition, keyed on **role** since its 2026-08-26 amendment. It
  narrows ADR-0003 (phase 3's exit criterion is no longer sufficient on its own) and
  ADR-0007 (which keeps its method and loses its permanence). This list omitted it until
  #225, while the Design model below had cited it since it landed — the governing record
  for the instrument this whole territory is about.

## Design model

- **Byte-identical output or it is not proof** (codecs). A visual check or a demo is
  a smoke test.
- **The corpus encodes tolerances that no spec states** — `clearcodec_corpus`
  fixtures are real Server 2019 streams, and the divergences from FreeRDP they force
  are requirements, not bugs (#127). ClearCodec's pixel-count rule is not one of them: no
  corpus stream over- or under-fills a residual or RLEX region, so refusing the first and
  accepting the second rest on FreeRDP and the spec (#587, #643,
  [bitmap codecs](bitmap-codecs.md)).
- **The oracle is scaffolding with a retirement condition, not a standing gate**
  (ADR-0011). A codec's oracle dev-dependency drops once its correctness rests on an
  owned basis: a real-server corpus plus expectations derived independently of our
  implementation. Progressive is the worked example (#194) — there the oracle decoded
  **2 of 52** real payloads, so a green diff against it would have measured nothing. 0.11
  decodes all 52 (#576); the corpus stays the gate.
- **An owned basis has two halves, and a corpus is only one of them.** A capture proves
  *acceptance* — that nothing a real server sends is rejected. It cannot prove *values*
  without independently-derived expectations, because the pixels a stream should produce
  are the very thing in question. `progressive_srl_freerdp.rs` is the second half:
  hand-computed from FreeRDP with its bit-level derivation written out.
- **Robustness is a property, not a vector**: "decode never panics on arbitrary
  bytes" covers an input space hand-written vectors cannot reach.
- **A hang is not a red, so a no-panic property is silent on half the fact it automates**
  (#262). [The invariant](../invariant/untrusted-decode-never-panics.md) says *panic, over-read,
  **or loop unboundedly***, and only the first two make a property fail — non-termination makes
  it *run*. Three of this territory's instruments go with it: nothing shrinks, so nothing lands
  in `proptest-regressions/`; the mutation methodology asks whether removing a guard turns a
  property **red** and a missing loop bound turns it **silent**; and the fuzz lane, which
  ADR-0008 names as the answer for hangs, has no target for ADR-0012's consumption sites
  because its roster is `ls fuzz/fuzz_targets/` and those functions parse nothing. **The only
  structural backstop is a job timeout**, which is a gate fact rather than a harness one — see
  [supply chain & gates](supply-chain-and-gates.md).

  **The "parse nothing" half is narrower than it reads, as of #267.** `egfx_processor` targets
  `justrdp::egfx::GraphicsProcessor`, which parses nothing itself — it drives
  `justrdp_pdu::egfx::decode_all` and then consumes every field — so the roster's shape was
  never the obstacle for that one. What was, was **reachability**: the module is private and
  the processor is core mechanism, so a target could not be written until a seam existed (a
  `fuzzing` cargo feature; #273 owns the host-facing question). Read the sentence above as
  what it is — a statement about targets nobody has *written* — and check whether the subject
  is unreachable before concluding it is unfuzzable.
- **The VM proves what only a server can** — the full connect sequence, licensing's
  "error means proceed", the graphics caps a real host advertises.
- **Coverage is a discovery tool with no threshold**, scoped to the sans-IO core;
  the adapter is excluded because its tests need the VM.

## Code

- `crates/justrdp-codecs/tests/`, `crates/justrdp-pdu/tests/`, `crates/justrdp/tests/`,
  `crates/justrdp-codecs/tests/fixtures/`, `crates/justrdp-pdu/tests/fixtures/connect/` — **the
  oracle-consuming files are not enumerated here on purpose**, for the same reason the fuzz
  targets below are not; the derivation is in Known holes and ADR-0011's #225 amendment names it
- `fuzz/fuzz_targets/` — **not enumerated here on purpose**; the list below is the
  derivation and this file kept a copy of it that was already four targets stale by #200
  and would have gone stale again with #189's `zgfx.rs`
- `justrdp-tokio/src/lib.rs` — the `#[ignore]`d VM tests and the loopback CredSSP
  test; `reaching_a_desktop` and `LogonWatch`, which end a VM test whose sign-in reached no desktop
- `justrdp/tests/codec_corpus.rs` — carves the codec-level corpora of
  `justrdp-codecs/tests/fixtures/` from session captures (#554), and checks the ones carved from
  `justrdp/tests/fixtures/session/` against a fresh carve; `justrdp-codecs/tests/real_server_corpus.rs`
  replays them
- Target list derivation: `ls fuzz/fuzz_targets/` — and since #200 this is not just how
  a reader derives it but how `.github/workflows/fuzz.yml` builds its matrix, so the
  roster has one home

## Reference behaviour

**No verified external-fact store** — which is a pointed absence *here*: the
oracle compares behaviour at test time and records nothing, so a divergence
adjudicated once (say, in #127) leaves no citable artifact behind, only a fixture.

**A second client against the same VM** (#305, 2026-09-22). FreeRDP connected to
`192.168.136.136` shows what the server sends a client that advertises what FreeRDP
advertises, so it is the check to run before any *"the VM never sends X"* is recorded
([capture coverage follows what we advertise](../invariant/capture-coverage-follows-what-we-advertise.md)).
Its first two runs overturned two such records at once: the VM sent Set Keyboard Indicators
(0x29), which five justrdp runs never received, and set `LOGON_EX_AUTORECONNECTCOOKIE`, which no
justrdp logon ever has (#306).

```sh
# WSL Ubuntu 24.04; FreeRDP 3.31.0 from apt. WSLg supplies the display.
sudo apt install -y freerdp3-x11
WLOG_FILTER=com.freerdp.core.rdp:DEBUG \
  xfreerdp3 /v:192.168.136.136 /u:<user> /p:<password> /cert:ignore 2>&1 | tee fr.log
grep -o 'recv [A-Za-z ]* Data PDU (0x[0-9A-F]*)' fr.log | sort | uniq -c
grep 'client_common_save_session_info' fr.log   # Logon Info, and whether a cookie arrived
```

- **`WLOG_FILTER`, not `/log-filters`.** The command-line filter is parsed after the
  `com.freerdp.core.rdp` logger exists (`rdp.c` creates it with the context), so it never takes
  effect there: the first run logged no `Data PDU` line at all, and read as *"no 0x29"* until
  that was noticed. The environment variable is read when WLog initialises.
- **Check the log could see before reading an absence.** The same run must show the
  finalization replies (`0x1F`, `0x14`, `0x28`) and Save Session Info (`0x26`); if they are
  missing the log is blind, and a missing `0x29` means nothing.
- **Manual and unscripted.** A person drives the session. Note what was done and roughly when,
  because the log has timestamps and nothing else — the #305 run caught one 0x29 during a
  session where Caps Lock was pressed and the on-screen keyboard used, and which one caused it
  was not recorded.
- `/cert:ignore` is for this lab VM only.
- **`-gfx` turns the graphics pipeline on, not off** (FreeRDP 3.31.0, #150). `gfx` takes a value
  rather than a `+`/`-` sign, so the form is undocumented, and the parser accepts it anyway.
  `client/common/cmdline.c` routes the `gfx` switch to `parse_gfx_options`, whose first statement
  sets `SupportGraphicsPipeline` to TRUE whatever the switch's sign. For a legacy session omit
  `/gfx` and pass `/network:lan`, since an unset connection type autodetects and enables the
  pipeline too. The tell is `gdi_ResetGraphics` in the log, which only the pipeline calls.
- **Drawing orders log under `com.freerdp.core.update`, not `core.rdp`** (#22, FreeRDP 3.32.1,
  which apt had moved WSL to by 2026-10-15). Every received order is a DEBUG line
  `Primary|Secondary|Alternate Secondary Drawing Order [0xNN] Name`, so the census filter is
  `WLOG_FILTER=com.freerdp.core.update:DEBUG,com.freerdp.core.rdp:DEBUG`; a primary order logs
  two lines (its name, then its ROP), so count one of them. For an order session also pass
  `-nsc -rfx` (at 32 bpp the VM otherwise paints NSCodec Set Surface Bits) and
  `/cache:bitmap:on`, without which the server sends no order at all. **At 24 and 32 bpp that
  cache gets the connection reset** right after activation; `/bpp:16` works. justrdp's own
  advertisement is not reset at 32 bpp (#463), so a 32 bpp order session needs justrdp, not
  FreeRDP.
- **Notepad remembers where its window was**, in `HKCU\Software\Microsoft\Notepad`, for the
  next logon too (#461). A test that moves its window moves every later test's: two runs that
  moved it right and down left it opening off screen, and
  `keyboard_and_mouse_input_drive_the_real_vm` failed with *"typing into Notepad painted no
  frame"* until `reg delete HKCU\Software\Microsoft\Notepad /f`, run from the Start search, reset
  it. Maximize instead of moving, or reset the key afterwards.
- **The Windows key does nothing on a connection that does not enable it.** `test_config`'s Client
  Info flags leave out `ENABLE_WINDOWS_KEY`, so Win+R opened nothing (#461); that is why a test
  launches its program through the Start button. Every other key class worked in that state: plain
  scancodes, the extended-flagged Apps and arrow keys, all mouse paths; and the ironrdp byte
  differential pins the encoding of a key. `Launcher::enable_keys_in` sets the flag for a
  connection that types into the Run dialog: the Windows 11 teardown, and the logoff and tsdiscon
  tests when they run there (#790). With it Win+R works, on a session the teardown reattaches to
  as well (#781). justrdp was not measured on WS2019 with the flag set. FreeRDP 3.33.1 always sets
  it, and the sign-out by Win+R recorded for it below (#770) does not say which VM it was on.
- **`wsl.exe` re-parses its arguments, so `$` inside them is expanded by the WSL shell first.** A
  script written with `wsl -- bash -lc '… cat > f <<"EOF" … $tag …'` lost every `$` variable
  and wrote its log to `.log`. Write the script on the Windows side and `cp` it from `/mnt/c`, and
  quote `~` (`bash -lc '~/x.sh'`) when calling it from Git Bash, which otherwise expands it to
  the Windows home.

**A second server: xrdp in WSL** (#22, #474; set up 2026-10-16). It is xrdp 0.9.24 with
xorgxrdp, openbox and a few X clients in WSL Ubuntu 24.04, listening on port 3390 so it does not
collide with Windows' own 3389. The account is local and lab-only. Its login screen is the only
measured source of OpaqueRect, PatBlt and the glyph orders, and its 8 bpp sessions of Cache Color
Table (the census is in [Drawing orders](drawing-orders.md)). The census runs FreeRDP against
it from WSL (WSLg shows the window), as for the VM above:

```sh
apt-get install -y xrdp xorgxrdp xterm openbox x11-apps   # as root; then port=3390 in xrdp.ini
WLOG_FILTER=com.freerdp.core.update:DEBUG,com.freerdp.core.rdp:DEBUG \
  timeout 40 xfreerdp3 /v:127.0.0.1:3390 /u:<user> /p:<password> /cert:ignore /bpp:16 \
  /network:lan -nsc -rfx /cache:bitmap:on,glyph:on,offscreen:on,brush:on > fr.log 2>&1
grep -o '\(Primary\|Secondary\|Alternate Secondary\) Drawing Order \[0x[0-9a-f]*\] [A-Za-z0-9 ()]*' \
  fr.log | sort | uniq -c
```

A failing logon (`/u:nobody /p:wrong`) leaves the session on the login screen, which is the
screen that carries the orders. Traps, each measured once:

- **Windows reaches it at the WSL IP, not `127.0.0.1`.** On this host `127.0.0.1:3390` is refused
  from Windows while `wsl hostname -I`'s address connects. That address can change when WSL
  restarts, so the test reads it from `JUSTRDP_XRDP_ADDR`.
- **WSL shuts down when idle**, and xrdp with it. A connect in the same second as WSL's restart
  was refused. A test run just after the background command keeping WSL up had ended failed, and
  passed once WSL was kept up again; that failure's message was not kept, so the cause is
  presumed. Keep WSL up with a background `wsl -d Ubuntu-24.04 -- sleep 3000` while testing.
- **xrdp refuses Client Info without `0x33` in its flags**: `INFO_MOUSE`,
  `INFO_DISABLECTRLALTDEL`, `INFO_UNICODE` and `INFO_MAXIMIZESHELL` all set
  (`xrdp_sec_process_logon_info`, logged as *"received wrong flags, likely decrypt not
  working"*), and answers with a Disconnect Provider Ultimatum. `test_config` leaves out two of
  them, so `a_tls_only_session_paints_the_xrdp_login_screen` sets its own.
- **xrdp draws in orders only for a client advertising DstBlt, PatBlt, ScrBlt and MemBlt** all
  four (`xrdp_caps.c`); a client missing one gets bitmap updates. And it sends Cache Glyph and
  GlyphIndex whatever the client advertises, so a FreeRDP census needs `/relax-order-checks` when
  the glyph cache is off.
- **No password reaches it**, because the core holds none, so xrdp shows its login screen with
  the user name filled in. With no orders advertised it paints that screen in 42 slow-path Bitmap
  Updates (and 2 fast-path New Pointers), measured from a session capture on 2026-10-16. That is
  the screen the order slices compare against.

**A server that redirects** (#820). No Windows VM here sends a Server Redirection PDU, so
`justrdp-tokio/tests/fixtures/freerdp_redirector/` holds a small server on FreeRDP's server library that does,
and that reports what the redirected client then connects with. `run.sh` builds and serves it in WSL; its
README has the ports, the commands and the variables (`JUSTRDP_REDIRECTOR`, `JUSTRDP_REDIRECTOR_LOG`, and
`JUSTRDP_TEST_GATEWAY_REDIRECTOR` for the run through the RD Gateway, #822). What it
proved is in [Server redirection](server-redirection.md).

GNOME's remote login in system mode sends them too (#821), from a Linux VM the `JUSTRDP_GNOME_*` variables name
([dev-environment](../../dev-environment.md)). The desktop account has to be the first one the greeter lists, with a
password of lower-case letters and digits, and with GNOME's first-login wizard done or switched off by empty
`~/.config/gnome-initial-setup-done` and `~/.config/gnome-initial-setup/upgrade-26.04-done` (Ubuntu 26.04).

**What FreeRDP sends, not only what it receives** (#306). `/dump:record,file:<path>` writes every
PDU **before TLS**, in both directions, as records of `u64` tick, `u8` direction, `u32` CRC,
`u64` length and the bytes. For a client the direction byte reads inverted: `1` marks what the
client sent. That is how #306 read FreeRDP's GCC core data, Client Info and Confirm Active and
found the one capability bit that gates the cookie. **The dump holds the Client Info password
in clear**, so delete it once read.

**FreeRDP with nothing on the screen** (#770, 2026-12-22, FreeRDP 3.33.1). Under Xvfb it takes neither
the screen nor the keyboard, and the server gets the same connect. Xvfb needs no installation:

```sh
apt-get download xvfb && dpkg -x xvfb_*.deb x        # in a folder of its own
x/usr/bin/Xvfb :77 -screen 0 1280x900x24 -nolisten tcp &
export DISPLAY=:77
WLOG_FILTER=com.freerdp.core.autodetect:TRACE,com.freerdp.core.state:DEBUG timeout 240 xfreerdp3 \
  /v:<vm> /u:<user> "/p:$PW" /cert:ignore /network:auto /size:1024x768 -heartbeat -multitransport > fr.log 2>&1 &
sleep 40                                             # an idle desktop
xdotool windowfocus "$(xdotool search --onlyvisible --name <user> | head -1)"
xdotool key super+r; sleep 3; xdotool type --delay 60 'shutdown /l /f'; xdotool key Return
```

- The sign-out is confirmed by `ERRINFO_LOGOFF_BY_USER` in the log and exit code 12.
- **`-multitransport` still sends the Multitransport block**, with `flags` 0.
- **WSL empties `/tmp` when it shuts down idle**: read a `/dump:record` file in the same `wsl` call that
  wrote it, and delete it there.

**A FreeRDP auto-reconnect on demand** (#306). WSL's kernel has no `INET_DIAG_DESTROY`, so
`ss -K` cannot cut a socket; a proxy can. Run
`socat TCP-LISTEN:13389,bind=127.0.0.1,fork,reuseaddr TCP:192.168.136.136:3389`, connect
`xfreerdp3 /v:127.0.0.1:13389 +auto-reconnect /dump:record,…`, and `kill -9` the socat child
that carries the session. FreeRDP logs `Network disconnect!`, reconnects through the proxy, and
its reconnect Client Info carries its `ARC_CS_PRIVATE_PACKET` — the independent verifier #306
was checked against.

**What `mstsc.exe` sends, through a TLS-only listener** (#745, 2026-12-21). The Connect-Initial
travels inside TLS, so a capture of mstsc against a real server shows nothing of it. A throwaway
listener does: it reads the X.224 Connection Request, answers a Connection Confirm selecting
`PROTOCOL_SSL` alone, so no CredSSP runs, completes TLS with a self-signed certificate, and saves
the next TPKT, the Connect-Initial, whole. Python's `socket` and `ssl` are enough, with the
certificate from `openssl req -x509` (`MSYS_NO_PATHCONV=1` in Git Bash, or `-subj` is rewritten
into a path). The listener sat on 127.0.0.2:33899 (127.0.0.1 was not tried). A person must be at the screen: mstsc asks for credentials first (anything will do,
since the listener stops before the Client Info PDU) and then shows a certificate warning. In both
runs mstsc reset its first connection during the TLS handshake and connected again, so the
listener has to accept twice. Neither run left an MRU entry under
`HKCU\Software\Microsoft\Terminal Server Client` or changed `Default.rdp`. Plain and `/admin` runs,
diffed byte for byte, gave the measurement in [MCS / GCC channel setup](mcs-gcc-channel-setup.md),
Reference behaviour.

### End-to-end baseline against FreeRDP

Measured once (#556, 2026-10-26), by hand, never a CI gate. **A change to any validity condition
below expires the numbers; re-measure only for a change that claims an end-to-end effect.** The
scripts are [`bench/e2e/`](../../../bench/e2e/).

| Milestone, ms from TCP connect (median of 10; min–max) | justrdp | FreeRDP |
|---|---|---|
| NLA starts | 7 (6–20) | 16.5 (12–315) |
| MCS starts | 9 (8–26) | 18.5 (14–320) |
| finalization starts | 38.5 (35–100) | 51.5 (43–434) |
| session-active | 39 (35–101) | 70 (60–471) |
| first graphics update **arrives** | 63.5 (58–164) | 100 (87–523) |

| Per session (median of 10; min–max) | justrdp | FreeRDP |
|---|---|---|
| CPU s, whole session (~84 s) | 1.00 (0.74–2.29) | 9.13 (3.96–50.70) |
| CPU s, before the animation (logon + office) | 0.10 (0.05–0.16) | 0.52 (0.37–3.53) |
| CPU s, the animation (sampler's 47–80 s) | 0.83 (0.62–2.17) | 8.58 (3.58–46.91) |
| peak RSS, MB | 39.2 (37.9–41.1) | 117.8 (116.7–120.1) |

justrdp alone: wire arrival → `FrameUpdate`, P50 1.2 ms (1.0–1.3) and P95 3.9 ms (3.2–4.9),
over ~16,000 `FrameUpdate`s a session (medians over the sessions' own percentiles). FreeRDP has no
point to compare it with.

**Method.**
- **Workload.** The VM account `rdpbench` runs `run.ps1` at every logon: 5 s idle, then Notepad
  typing and 50 page-downs through a 2000-line file (office), then a maximized WinForms form
  repainting 12 ellipses every 16 ms for 30 s (heavy), then `shutdown /l /f`. The server ends
  every session, so both clients see the same stream and need no input. The test takes the suite
  lock through `with_self_ending_vm_session`, which skips the teardown, since a tidying
  connection would log on and start the workload again. A probe that never passes CredSSP
  (#682) uses it too: it opens no session to tidy; so do the test of a redirection
  through the gateway (#822), which signs its own session out, and the real-gateway test (#774), which
  does too, except with `JUSTRDP_TEST_GATEWAY_IDLE` (#818), or
  `JUSTRDP_TEST_GATEWAY_REAUTH` set to `refuse` or `ignore` (#819): the gateway ends that session, and
  the teardown signs it out. The CPU windows are cut
  where the median per-second series shows the animation start (`parse.py`'s `HEAVY_FROM_S`).
- **Both clients from the same WSL install**, alternating justrdp and FreeRDP, 10 s apart.
  `campaign.sh` runs the 20 timing sessions, then the 20 CPU sessions; timing and CPU are
  separate runs because FreeRDP's TRACE logging costs CPU.
- **justrdp** is `end_to_end_baseline_session_on_the_real_vm` in `justrdp-tokio`, a `--release`
  test binary run with `JUSTRDP_NO_LOG_CAPTURE=1`, so no log is captured. The harness's `LogonWatch`,
  added after these runs, listens there for the logon notification alone. Milestones
  are its `try_connect` stage callbacks; first graphics is the arrival of the read that produced
  the first `FrameUpdate`. Under any other account it returns at once: `rdptest`'s logon
  runs no workload and never signs out, and an idle desktop's frame a minute keeps resetting the
  test's 180 s read timeout, which stalled a full `--ignored` run for 170 minutes (#582).
- **FreeRDP** milestones are its `"%s --> %s"` state transitions (`connection.c`, DEBUG on
  `com.freerdp.core.rdp`) from `INITIAL --> NEGO`; first graphics is the first
  `RecvStartFramePdu`, which 3.32.1 logs at **TRACE** on `com.freerdp.channels.rdpgfx.client`.
- **CPU** is `utime + stime` from `/proc/<pid>/stat` and RSS from `VmRSS`, sampled every second
  (`bench.sh`).

**The CPU rows do not compare like for like.** FreeRDP decodes into GDI and presents to an X
window through WSLg; justrdp composes the `FrameUpdate` and presents nothing. The spread is wide
for both: justrdp's first four CPU sessions took 1.6–2.3 s and the last six 0.7–1.1 s, and one
FreeRDP session took 50.7 s against a median of 9.1. The host was ~40% busy with other work.

**Validity conditions.**
- VM: WS2019 Standard 10.0.17763 at `.136`, Korean UI, account `rdpbench` (Remote Desktop Users),
  `run.ps1` sha256 `621F40E5B637CFA87968EEE9FB537769CFF614CCF5E33DB02D0E0F4247664CB1`.
- FreeRDP 3.32.1 from apt; WSL 3.0.3.0 (kernel 6.18.54.1-microsoft-standard-WSL2, WSLg 1.0.79),
  Ubuntu 24.04.2. justrdp at `00e315d` plus #556, Rust 1.99.0.
- Host: i7-14700K, 28 threads, 64 GB.
- Advertised: 1280×800 at 32 bpp, connection type LAN, performance flags 0x7 asked for on both
  (FreeRDP's resulting value was not read off the wire). EGFX: both advertise 8, 8.1, 10, 10.2,
  10.3 and 10.4, flags 0 on 8.x and `AVC_DISABLED` on 10.x, and the server confirmed 10.4 to
  both. justrdp opens `cliprdr` and `drdynvc`; FreeRDP opens its defaults with `-sound
  -microphone +clipboard`, which were not enumerated.

**Traps, each met once.**
- **FreeRDP's default EGFX advertisement gets a different stream.** It offers up to 10.7 with
  `SMALL_CACHE`, and the server confirmed 10.6. `/gfx:mask:1928,small-cache:off` drops 10.1 and
  10.5–10.7: each mask bit filters one entry of `rdpgfx_is_capability_filtered`'s list, which
  has no AV1 entry in this build. A first campaign without it was discarded.
- **A shell function run with `&` is a subshell**, so `$!` named a waiting bash (0 s CPU,
  2 MB) and not the client. `bench.sh` makes the client `exec` in its place.
- **The `rdpbench` account's first logon creates its profile** and is not a sample. Its
  setup, as an administrator on the VM, is
  `New-LocalUser -Name rdpbench -Password (ConvertTo-SecureString '<password>' -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires`
  and `Add-LocalGroupMember -SID S-1-5-32-555 -Member rdpbench`. Then, signed in as
  `rdpbench`: `run.ps1` goes to `%USERPROFILE%\bench\`, and the Startup folder gets `bench.cmd`
  holding
  `@powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%USERPROFILE%\bench\run.ps1"`.
  From then on every logon runs the workload and signs out, so the account is no use for anything
  else.
- **The campaign dies with its WSL session.** Once the VM went off mid-run, and once the WSL
  session ended and FreeRDP took `SIGHUP`. Read the CPU files' line counts (~85 per session)
  before parsing.

## Interop matrix

Which server a claim was measured on (#428). `JUSTRDP_TEST_SERVER` (`ws2019`, the default;
`ws2019-131`; `ws2008r2`; `win11`) points the main suite at that VM; its address, lock and sign-out follow,
so the run serialises with that VM's own tests. `interop_matrix_row_probe_against_real_vm`
(`--nocapture`) prints a row's protocol, desktop, colour depth, Bitmap Codecs and EGFX
version. The build is read from the NTLM CHALLENGE `Version` (sspi's TRACE log), so it needs no
in-session query.

| Row | Build | Selected | Desktop, bpp | Bitmap Codecs advertised | EGFX confirmed | Main suite |
|---|---|---|---|---|---|---|
| WS2019 Standard, .136 | 10.0.17763 | HYBRID_EX | 1280×800, 32 | NSCodec, RemoteFX, Ignore, Image RemoteFX | 10.4 (`0x000A0400`) | 52/53 (2026-10-21) |
| WS2008 R2 Standard, .167 | 6.1.7601 | HYBRID | 1280×800, 16 | NSCodec | none | 23/55 (2026-10-22) |
| Win11 Ent eval 24H2, .163 | 10.0.26100 | HYBRID_EX | 1280×800, 32 | NSCodec, RemoteFX, Ignore, Image RemoteFX | 10.4 (`0x000A0400`) | 47/54 (2026-10-23) |
| Win11 Ent eval 26H2, .163 | 10.0.26100 (NTLM); 26300.9974 (registry) | HYBRID_EX | 1280×800, 32 | NSCodec, RemoteFX, Ignore, Image RemoteFX | 10.4 (`0x000A0400`) | not re-run (row probed 2026-12-08) |
| WS2019 Standard, .131 (`ws2019-131`) | not read | HYBRID_EX | 1280×800, 32 | NSCodec, RemoteFX, Ignore, Image RemoteFX | 10.4 (`0x000A0400`) | 71/72 (2026-12-21) |

- **.131 is a second WS2019 main target**, a clone of .136 that is also the RD Gateway lab
  (gateway on 443, the PAA sample plugins). It answers on 3389 directly, and `rdptest` reaches
  session-active and signs out there through the harness (2026-12-21). It exists so two runs can
  each hold a WS2019 VM: the per-VM lock is a static in one test process, so it never serialises
  two processes, and two processes on one VM take each other's session.
- **.131 has no RD Session Host role, so it cannot tell an administrative session from a plain
  one** (#745, 2026-12-21; the measurement is in [MCS / GCC channel
  setup](mcs-gcc-channel-setup.md), Reference behaviour). Proving that `/admin` opens a remote
  administration session needs a server with the role.
- **The main suite on .131: 71 of 72 at `8fbb531`** (#681, 2026-12-21, one `cargo test` run of
  4,773 s). The two OS CredSSP memory tests were left out: their child process then connected to
  .136 whatever the variable named. The four tests one full WS2019 run failed on 2026-12-07
  (audio without `drdynvc`, announcing while holding a server lock, both file copies) all
  passed, after #751 and #757. The one failure,
  `persistent_key_list_sessions_on_the_real_vm`, compared two sessions the server had drawn
  differently, in the *Activate Windows* watermark (2,974 px) or the wallpaper (968,250 px). Run
  alone it failed 5 times in 6. .136 draws them differently too; since #768 the test repeats its
  pair and passes on both (*A reattached WS2019 session is not drawn the same twice*, below).
- **The two OS CredSSP memory tests pass on .131** (2026-12-21, run on their own with
  `ws2019-131`, 92.6 s). Their child now dials the address of the VM the parent holds. Before
  that change, the saved-credential test failed on .131: the child dialled .136, which has no
  saved credential, and the OS CredSSP TLS handshake failed with `0x8009035E`. After it, every
  connect named .131 only. The password test's dumps found the password `(1, 0)` before the
  connect and `(0, 0)` after it. The saved test found the password `(0, 0)` and the user name
  `(10, 3)` (UTF-8, UTF-16LE). `cmdkey /list` named no `TERMSRV/192.168.136.*` entry afterwards.

- **The 26H2 row carries two builds** (2026-12-08, #680's ask-it). The NTLM CHALLENGE `Version`
  still reads 10.0.26100 (`0A 00 F4 65`), while the VM's registry reads CurrentBuild 26300, UBR
  9974, DisplayVersion 26H2 (the maintainer's read on the console). So the method above names the
  servicing base, not the feature update. Every probed column matches the 24H2 row.
- **WS2019's one failure**, `a_drive_added_and_removed_mid_session_comes_and_goes_on_the_real_vm`,
  is the test's own: the `late seen` clipboard text arrives twice, and the second removal of the
  same drive returns `UnknownDrive`. It predated the switch; since #519 the test removes the
  drive once, and passes on WS2019 (`device-redirection.md` has the measurement).
- **A row's failures are data, not defects.** Most of them are a test asserting what WS2019
  does. On 2008 R2:
  - no EGFX, Display Control or 32 bpp. The server answers 32 bpp with 16, so the 32 bpp
    order tests stop at their depth check.
  - no audio: 0 blocks in 60 s for every format.
  - the desktop arrives as bitmap updates where the order tests wait for orders, and the
    Start menu does not slide, so there is no ScrBlt.
  - the scripted tests get no verdict. Their scripts use cmdlets newer than 2008 R2's
    PowerShell 2.0 (unverified).
  - `frame_markers_bracket_what_a_redraw_paints_on_the_real_vm` differed from the redraw by
    647013 pixels, every run. The test took its snapshot before the logon had finished (#524).
    The redraw holds the Initial Configuration Tasks window and the tray icons; the snapshot
    had neither. Two probes, 2026-10-22, show justrdp paints what the server paints:
    - wait 30 s after the Start click before the snapshot, and the whole test passes;
    - wait 20 s after the redraw and send a second Refresh Rect, and it matches what the
      session painted to 0 px.

    **The 2008 R2 logon goes quiet mid-way** (#537). Four runs, 2026-10-23, timed every
    frame update from the end of the connect. The logon paints, then stops for 2.9–5.1 s
    while the shell starts. The taskbar, tray and ICT window follow, and the last of them lands
    at 6.3–6.7 s. After that only the clock repaints, once a minute. A 2 s quiet window
    therefore ended inside the pause (at 2.3–3.5 s). No protocol message marks the shell as
    up: Save Session Info arrives before it. So the three tests that compare a snapshot with
    a Refresh Rect redraw now settle the logon on `LOGON_QUIET`, 15 s, about 3x the longest
    pause. A clock tick can only restart that wait, never end it early. Set back to 2 s, the
    test reddens with the same 647013 px; at 15 s it passes on 2008 R2, and all three pass on
    WS2019. Each of the three pays about 13 s more per run.
- **2008 R2 pads every cliprdr PDU by four bytes; Win11 does not** (#522). Seen three times:
  - a Capabilities PDU with `dataLen` 16 in 28 bytes. Win11 sends the same PDU in 24.
  - a first PDU of 8 + `dataLen` + 4.
  - image Format Data of 2048064 bytes where WS2019 sends 2048060.

  The receive path has taken this since #324: what follows `dataLen` is padding (`padding`),
  and the 2008 R2 Capabilities bytes are now in its unit test. What failed was the image
  test's own sum, which left the padding out. It now adds the padding of the Format Data
  Response that was delivered. On 2008 R2 (2026-10-23) the sum holds: 2048064 = 8 + 2048052
  + 4. 2008 R2 sends the screenshot as a 16 bpp `BI_BITFIELDS` DIB (RGB565 masks). Since
  #543 the test's DIB reader takes every channel through its mask and widens it by repeating
  its top bits, the rule the comparison at the session's depth uses. With that, the whole
  test passes on 2008 R2 (2026-10-23).
- **Win11's own differences, and how the tests take them** (#525, 2026-10-23).
  - The server sets skip-channel-join and is answered with no Channel Join.
    `connect_reaches_session_active_against_real_vm` therefore expects no `rdp_channel_join`
    record when the attach-user record says `skip_channel_join=true`, and allows none.
  - Notepad is the new app, and its edit area is (249, 249, 249). `vm::edit_area_point`
    takes any one-colour square whose channels are all at least `0xF0`. The uniformity is what
    keeps a separator line from joining two light blocks.
  - In `display_control_resize_against_real_vm`:
    - a Clipboard Capabilities PDU arrives on the granted cliprdr channel mid-resize, and the
      test lets that one channel through. Every other unexpected event still fails it.
    - Win11 takes a Monitor Layout sent before the logon is announced and never applies it. The
      resize therefore waits for both Display Control and a Save Session Info.
    - Win11's Input set is 0x03F5, where WS2019's is 0x0375, so the reactivated set is compared
      to the set at connect.
  - On 2008 R2 the resize test still fails: it has no Display Control.
  - **A reattach can wait 60 s for its first paint** (#540). `connect_reaches_session_active_against_real_vm`
    dropped its connection about 0.1 s into the logon until #774. The teardown connected 0.13 s
    later, and Win11 then sent nothing at all for 60.0 s, followed by 478 frame updates, every one handed
    to the host. A 45 s wait gave up with "0 frames", and the frames that came after are what
    painted the dump. So the teardown waits up to 90 s for its first paint
    (`TEARDOWN_DESKTOP_DEADLINE`), and its overall budget is 180 s.
  - **A desktop that paints but never goes quiet is signed out blind** (#547, 2026-10-23).
    Every step of `start_menu_run` waits for a quiet desktop. An application that repaints
    without pause therefore left the session signed in: Win11 Paint with a floating paste, at
    about 300 frames a second. The next tests inherited the session, and its clipboard state
    broke later runs too (#539). `sign_out_drive` now tells the cases apart:
    - a desktop that settles gets the acknowledged steps of `start_menu_run`, as before;
    - one that never paints gets nothing;
    - one that paints but never settles gets the same keystrokes at `BLIND_STEP` (3 s)
      intervals: Esc, a Start click (Win+R on Windows 11, #781), the command, Enter.

    The session ending is still the proof that the sign-out took, so a blind step that misses
    shows up as the same 180 s failure. Measured on Win11 with the image test's Esc removed:
    the teardown typed blind and the session signed out, 154 s in all against 229 s before.
    The next run started clean. Choosing this over Ctrl+Alt+End, whose secure desktop is not
    painted by applications but whose menu order differs by Windows version, was the
    maintainer's call.
- **The Win11 VM's default terminal is the Windows Console Host** (#523). This is set for
  `rdptest` under Settings > System > For developers > Terminal; none of it is in the repo.
  - Why: out of the box, `powershell` opens in Windows Terminal, and its cursor blinks a frame
    every ~560 ms forever. `vm::await_desktop` waits for 2 s with no frame, so it never sees
    the desktop settle. A scripted test then types nothing. Teardown cannot reach Start, and
    the next test reattaches to the session left behind.
  - conhost is what WS2019 opens. Its caret stops repainting once idle: the sound tests open
    it and wait for a settled desktop, and they pass there.
  - Measured after the change, 2026-10-22: each of the 18 rerun tests signed out
    (`LogoffByUser`), and nothing cascaded.
  - Ignoring small updates does not lose a keystroke's acknowledgement on WS2019 (#732, the
    caret entry under Interop matrix): on 2026-12-17 every acknowledgement still arrived, Notepad
    typing 2121 → 2483 frames, the slow-path Apps key 1466 → 1498, the Start click in both
    output-control tests. Whether Windows Terminal's cursor on Win11 is narrow enough to be
    dropped was not measured.
- **Win11 24H2's console drops Unicode keyboard events, from any client** (#529, 2026-10-22).
  So the harness types every console line as scancodes (#533, below).
  - Into one console, scancodes typed `scan ok ` and landed; the Unicode text typed right after
    them did not appear. Fast-path and slow-path behaved the same. Text pasted through the
    clipboard displays, so the font is not the cause.
  - FreeRDP 3.32.1 from WSL with `/kbd:unicode:on` does the same. Its Unicode reached the Start
    search and launched PowerShell, and Ctrl+C and Return reached the console, but none of
    `echo ascii → Hé 한글` did. With `/kbd:unicode:off`, `echo abc` lands.
  - The new Notepad takes Unicode, but not all of it, and not the same way twice: `→` dropped,
    `é` as `e`, the emoji broken, the Hangul intact.
- **The harness types console lines as US-layout scancodes on every row** (#533, the
  maintainer's call, 2026-10-23).
  - `vm::type_ascii` sends each character as its US-layout key, wrapped in Shift where the
    character needs it. It refuses a whole line with a character the layout lacks, before
    sending anything: a half-typed line would run another command.
  - `vm::console_line` turns a line with non-ASCII text into `powershell -NoProfile
    -EncodedCommand <base64 of its UTF-16LE>`, which is all ASCII. Four tests carry Hangul in
    their scripts.
  - What still types Unicode, on purpose: the Run dialog line of the audio-input tests (the Run
    dialog takes it on Win11), the Notepad text of
    `text_crosses_the_clipboard_both_ways_on_the_real_vm` (it is the test's data), and the
    2008 R2 GDI script (that console takes it).
  - So the VMs must keep the US layout. A scancode is a key position, and the server's layout
    decides its character.
  - Measured: WS2019 passes all 15 scripted tests through the new path. On Win11, 13 of 15 pass,
    and Win11's audio output works for every format.
- **Two scripted tests failed on Win11; neither is a justrdp defect**:
  - `images_cross_the_clipboard_both_ways_on_the_real_vm`. Print Screen put nothing on the
    clipboard ("no message was dropped within 30 s"), and the server sent no Format List
    after it. Turning off "Use the Print screen key to open screen capture" for `rdptest`
    (2026-10-23) did not change it. **Windows 11 24H2 copies nothing on Print Screen while
    the desktop itself has the focus, from any client** (#538). FreeRDP's Print Screen, on a
    fresh session:
    - 0 of 5 Format Lists from the bare desktop, pressed 30–90 s after the logon;
    - 2 of 2 with a cmd window in front, each `CF_DIB` + `CF_DIBV5` within 0.7 s.

    WS2019 copies from the bare desktop. A 20 s wait, or press and release 100 ms apart, did
    not change it on Win11. The test now opens Paint before Print Screen, and both Print
    Screens reach the host on Win11; WS2019 still passes. The test then stopped at the paste.
    While a pasted selection floats, Win11 Paint repaints without pause, so the desktop never
    settles (4604 frames in 15 s). Teardown then cannot settle the desktop to sign out either.
    A FreeRDP session left running is only disconnected, and the next test reattaches to it.
    So since #546 the paste counts as done once Paint has asked the host for the `CF_DIB`.
    Esc then sets the selection down before the test waits for a quiet desktop. Without the
    Esc it reddens (4639 frames in 15 s). With it, the whole test passes on Win11, WS2019 and
    2008 R2 (2026-10-23).
  - `a_clipboard_without_file_transfer_is_offered_no_files_on_the_real_vm`: the server fails the
    host's request for the text a `Set-Clipboard` put there. The same line passes on WS2019.
    **The test is sound; the failure is a Win11 session state that another test leaves
    behind** (#539, 2026-10-23). Measured with the same code on both sides:
    - Bad state: it fails 4 of 4 right after the image test ended with Paint open and the
      session was forced to sign out. Each `Set-Clipboard` is announced by one Format List
      (`CF_UNICODETEXT`, `CF_LOCALE`, `CF_TEXT`, `CF_OEMTEXT`), and the request for it fails.
    - Clean state: a few runs later it passes 7 of 7, and also after a FreeRDP session that
      only connects and signs out. Each `Set-Clipboard` is announced twice.
    - No effect in the bad state: setting the text from the console's own process rather than
      an `-EncodedCommand` child, or advertising the file-transfer flags.

    The mechanism inside Windows is not known; the clipboard user service `cbdhsvc` is
    running. So the trigger is the dirty teardown (#546, #547). Run this test before the image
    test on Win11, or after a clean sign-out.
    Whether this one-list shape is the cut-off #741 measured on WS2019 is not known: this test
    also ends on its first failed answer, before a second announcement can be read.
- A tracing-test `PoisonError` after another test's panic failed both EGFX tests; run alone,
  they pass. The cascade is closed since #535; see Known holes, *tracing-test*.
- **The host's memory is not the suite's.** The 2008 R2 run was reaped four times. A 5 s
  sampler showed the test process at 30–62 MB while another workload took the host from
  13.8 GB free to 0.1 GB. Check the host before a long VM run.
- **A blinking text caret keeps `vm::await_desktop` from settling** (#719, 2026-12-16). On a
  fresh WS2019 logon the server sent a 1x19 ClearCodec glyph hit about every 0.5 s, 79 of the
  first 132 payloads, so the 45 s settle wait failed at 223 frames and the teardown's 90 s one
  at 1295; the blind sign-out still logged off. What held the caret was not found. Since #732
  `await_desktop` and `painted_since` read a `vm::Frames`, whose only way to count is
  `Frames::count`, and it leaves out an update at most 2 px wide. The #719 run sent Win+D, which
  reached Notepad as a typed "d", as the Windows-key entry above predicts (#461).
  - On 2026-12-17 four sessions did not reproduce the continuous blink, and the #719 reset
    capture settled with the filter turned off as well (256 s, 3091 payloads). With it on, the
    capture dropped 73 updates: a few 1x21 updates the size of a caret, most of them 1 px
    wide window-border slivers 64 to 448 px tall. "At most 2 px wide" is an approximation of a
    caret, not a definition.
- **The DPI tests' clipboard reading failed after a forced sign-out** (#741, 2026-12-21). Right
  after a session that was not a justrdp teardown's was forced to sign out (`shutdown /l /f`), the
  WS2019 VM failed the request made on the first of a `Set-Clipboard`'s two announcements in 6 of
  10 measured runs. In the three of them that re-requested (runs 17, 19 and 20), it answered the
  request on the second in 4 of 4 readings. `vm::ClipboardReader` now reads only the answer
  on the latest announcement; the measured runs and FreeRDP's rule are in
  [Virtual channels](virtual-channels.md), Reference behaviour. After the change the connect test
  passed 8 of 8 and the resize test 9 of 10 under the same trigger.
  - The tenth resize run failed before the reading: the Start button drew nothing after 6 clicks
    (*"the shell never came up"*), its connect 2 s after the FreeRDP session's sign-out ended, as
    in every run of the 18. Seen once in them; run 4 on 2026-12-20 and run 23 on 2026-12-17 also
    failed early right after a FreeRDP session, their output lost, so whether they were the same is
    not known.
- **Every clipboard VM reader shares that rule since #757** (2026-12-21): the text, file,
  drive and image tests read through `vm::ClipboardReader`, and all but
  `announcing_while_holding_a_server_lock_keeps_the_server_working` (its own `Seen` loop) wait
  through `vm::next_reading`. Before it, `a_clipboard_without_file_transfer_is_offered_no_files`
  failed 3 of 3 runs right after a forced sign-out, two of them on the server's failed answer and
  one with its output lost; after it, 11 of 11 runs of the nine readers passed under the same
  trigger ([Virtual channels](virtual-channels.md), Reference behaviour).
  - The trigger is reproduced from WSL: `xfreerdp3 /v:<vm> /u:<user> /p:… /cert:ignore +clipboard
    /size:1024x768` in the background, 30 s, then `xdotool` clicks the Start button at (18, 755)
    in the window, types `shutdown /l /f` and presses Return; FreeRDP exits 12 within about 11 s.
    In 4 of 29 tries FreeRDP had not exited after 120 s; in the one whose screen dumps were read
    (before run 18) the Start menu was open and its search box empty, so the typing never reached
    the window, and the next test reattached to that session. Check the exit code before counting
    a run as one after a forced sign-out, and try the click and the typing again when it is not 12.
    In #745's probe (2026-12-21, a 1280×800 window) the typing missed three times in a row; clicking
    Start (24, 780), the user icon (24, 544) and *Sign out* (38, 488) signed out within seconds, so
    that menu route is the fallback when the typing keeps missing.
- **A full VM answers a sign-in with a list of users, not a desktop** (found by #824, 2026-12-30).
  WS2019 takes two remote sessions at once. With both places taken, the next sign-in gets Winlogon's
  "Session Contention" dialog, a row for each signed-in user, and Enter there disconnects the user on the
  focused row. That day 4 of 6 tests passed on .136 on that screen. What the runs sent into it was one Esc
  and a click where Start is, and no Enter. The server says so in a logon notification
  ([Logon & Save Session Info](logon-session-info.md), Reference behaviour).
  - `vm::with_vm_session`, `vm::with_vm_session_on` and `vm::with_self_ending_vm_session` now run the
    body inside `vm::reaching_a_desktop`, which ends it as soon as such a notification arrives and
    fails the test with the reason. The teardown does not run then: the account has no session to sign
    out, and a second sign-in would meet the same screen. Where only the teardown meets it, the
    teardown types nothing, says why, and the test keeps its own verdict.
  - **The watch reads the core's `rdp_logon_error` record, not a `SessionEvent`.** `run_session` and
    `run_session_with_input` hand the host no Save Session Info, and a test that drives the socket
    itself has no event sink, but every session goes through `log_save_session_info`.
    `LogonWatch` is the thread's tracing subscriber while the body runs and passes everything on to the
    log capture. So a VM test keeps to a current-thread runtime, as `#[tokio::test]` gives it: a session
    on another thread would not be seen.
  - **Which notifications mean no desktop** follows `[MS-RDPBCGR]` 2.2.10.1.1.4.1.1: the five types it
    describes as a dialog Winlogon displays, `ERROR_CODE_ACCESS_DENIED`, and an NTSTATUS unless its data is
    `LOGON_WARNING`. `LOGON_MSG_SESSION_CONTINUE` is an ordinary logon. `LOGON_MSG_SESSION_TERMINATE` is
    left out because the session then ends by itself, and a test sees that already.
  - The OS CredSSP memory tests' child process has no harness around it, so `os_credssp_child` calls
    `reaching_a_desktop` itself. The tests against xrdp, a server with only Standard RDP Security, the
    FreeRDP redirector and GNOME remote login do not go through the harness and are not watched.
  - *What was shown.* The prompt is played by a scripted server in the tests beside `LogonWatch`; the
    changed harness has not met it on a VM, which would take filling both places. On .136 (2026-12-30) one painting
    test, one driven and one driven by hand passed, each with `0xFFFFFFFE`, and their teardowns signed out.
- **A session that ended under a driver still typing hung the test** (#746, 2026-12-23). Another
  run's connect displaced the session; the driver task went on sending input into a full queue nobody
  read any more, and the test waited for the driver without a limit (stopped by hand after about
  10 minutes). `probe_session` was made to drop the queue's receiver before it waits, so the
  next send fails and the driver ends. Since #779 (2026-12-28) that order is in one place,
  `vm::run_with_driver`. A dropped receiver ends only a driver that sends: one waiting for a reading
  went on to its own limit, 60 to 180 s, and one waiting for a flag never ended. The helper gives
  a driver 5 s after the session, then stops it, and a driver's failure names how the session
  ended. A session the server closes ends as `Ok(UnexpectedDisconnect)`, so an `expect` on it does
  not notice. A VM test that waits for its driver runs through the helper; the exceptions are
  `keyboard_and_mouse_input_drive_the_real_vm` and `slowpath_input_fallback_works_on_the_real_vm`,
  which fail on an ended session before they wait.

## Cross-cutting invariants

- [Oracle agreement is not independence](../invariant/oracle-agreement-is-not-independence.md)
  — the limit on what this harness can prove.
- [Untrusted decode never panics](../invariant/untrusted-decode-never-panics.md) —
  the property this harness automates.
- [Decoder dimension overflow on 32-bit](../invariant/decoder-dimension-overflow-32bit.md)
  — the class x64 CI structurally cannot observe.
- [Capture coverage follows what we advertise](../invariant/capture-coverage-follows-what-we-advertise.md)
  — a corpus is evidence about a server *and* a client config, never the server alone.
- [A later stage can hide an earlier defect](../invariant/a-later-stage-can-hide-an-earlier-defect.md)

## Blast radius

- [RD Gateway](rd-gateway.md) — a stand-in gateway is scripted in tests (`StandIn` in
  `justrdp-tokio/src/gateway.rs`, `TwoEnds` in `two_connections.rs`, `relay_gateway` in `lib.rs`), and the run against a real one
  reads the `JUSTRDP_TEST_GATEWAY*` variables that note lists.
- [Bitmap codecs](bitmap-codecs.md) — every correctness claim there routes through
  here.
- [Logon & Save Session Info](logon-session-info.md) — `LogonWatch` reads its `rdp_logon_error` record.
- [EGFX graphics pipeline](egfx-graphics-pipeline.md) — the phase-2 rewrite's exit
  criterion is an oracle pass.
- [Licensing](licensing.md) — the differential crypto test is its only proof.
- [Supply chain & gates](supply-chain-and-gates.md) — which of these run in CI, and
  which are weekly-only or VM-only.
- [Adapter drive loop](adapter-drive-loop.md) — hosts the VM and loopback tests.

## Standard RDP Security needs a reconfigured server

`a_server_that_accepts_only_standard_security_paints_its_logon_screen` (#599) and
`a_standard_security_session_logs_on_uses_a_channel_and_outlives_key_updates` (#600) read their server from
`JUSTRDP_STANDARD_SECURITY_SERVER` (`host:port`). On the WS2019 VM the registry values under
`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp` are `SecurityLayer=2`,
`UserAuthentication=1`, `MinEncryptionLevel=2` normally; the test wants the first two at 0, and every
other VM test fails until they are restored. `rdptest` is not an administrator there (its
`Administrators` group holds `Administrator` alone, 2026-11-06), so the console changes them. The VM
has no VMware Tools, so `vmrun` cannot run anything in the guest. Restart `TermService` after changing
them: on 2026-11-09 a Windows server still refused `PROTOCOL_RDP` with failure code 5 after the values
were set, and selected it once the service had restarted. The restart can hang: on the same day
`net start TermService` answered that the service was starting or stopping, and RDP stayed unreachable.
Recover from the VM console, rebooting if the service stays stuck.

xrdp logs `received wrong flags, likely decrypt not working` for a Client Info without the `0x33` bits
(`RDP_LOGON_NORMAL`, `libxrdp/xrdp_sec.c` at v0.9.24). That check reads the flags. `legacy_graphics_config`
sets neither `0x02` nor `0x20`, so pointing these tests at xrdp fails there whether or not decryption is
right (2026-11-09).

## Known holes / open

- **Every owned codec that decodes server bytes has a real-server corpus, with two gaps** (#554). The
  codec-level corpora sit in `justrdp-codecs/tests/fixtures/<codec>/`, one record container for
  all of them, and prove acceptance only, except RemoteFX and Progressive: their payloads are
  also checked against FreeRDP's pixels, tile by tile (`remotefx_freerdp_pixels.rs`, #560;
  `progressive_freerdp_pixels.rs`, #566), and two 1 bpp pointer shapes, whose ink is held to the
  rows it belongs in (`real_server_corpus.rs`, #782). Nothing else in them asserts a pixel or a
  sample value.
  - **Interleaved RLE at 24 bpp is the one with none.** Asked for 24, the WS2019 VM answers 32
    and the WS2008 R2 VM answers 16, to justrdp and to FreeRDP 3.32.1 alike (2026-10-26). WS2019
    also answers 32 to 15 and 16 to 8, so RLE at 8 and 15 bpp comes from WS2008 R2 alone.
  - **MPPC-8K** has none either: the server compresses nothing at type 0.
  - **The biggest corpora are prefixes.** Planar, RLE at 8 bpp and RemoteFX keep the records
    from a session's first that fit 512 KB, the maintainer's call (2026-10-26) against ~5 MB for
    whole sessions. Planar holds 1016 of 2639 records, RLE 8 bpp 97 of 497, RemoteFX 41 of 162.
    ClearCodec's `replay-reset.bin` (#719) is a whole session at 954 KB, the maintainer's call
    (2026-12-16): its four Display Control resizes are what it is evidence of, and a 512 KB
    prefix keeps two of them; the prefix rule was set against sessions of about 5 MB.
  - **The corpora carved from a committed capture cannot drift from it**, because
    `codec_corpus.rs` re-carves them in CI. The ones from uncommitted captures (planar, RLE at 8
    and 15 bpp, pointer, zgfx, RemoteFX) rest on their README's procedure; regenerating one
    yields a different session.

- **The xrdp server is not a fixture.** It lives in one WSL install on one machine, set up by
  hand. Nothing in the repo rebuilds it, and the xrdp test is skipped wherever
  `JUSTRDP_XRDP_ADDR` is unset.

- **A mutation restored by moving its backup back is not restored for cargo** (#306). `move`
  keeps the backup's older mtime, cargo's fingerprint then calls the source unchanged, and the
  mutated build stays in `target/`. It surfaced as a VM run advertising `extraFlags = 0x0405`
  from a source that said `0x040d`. Restore by writing the original content, or `touch` the
  file, before trusting any later result.

- **tracing-test's capture is installed before `main`** (#535). Two defects were behind one
  intermittent red under `cargo test --workspace`:
  - **Missing records.** `#[traced_test]` registers its subscriber, then sets it as the global
    default. A callsite first reached on another test thread in between caches
    `Interest::never` (`tokio-rs/tracing` 2874, 3611). It drops its records for the whole run,
    so a log assertion sees only part of the log. Both test binaries that use tracing-test
    (`justrdp` and `justrdp-tokio`, lib tests) therefore install the same capture from a
    `#[ctor::ctor]` before the harness starts a thread. The macro's own `call_once` then finds
    it done. With no second thread there is no race at all. Measured with 12,000 callsites
    under 24 concurrent loops on 28 cores: 21 of 18,000 runs lost records the macro's way, and
    0 of 18,000 with the installer.
  - **The cascade.** `logs_assert` runs its closure with the log buffer locked, so a panic
    there poisons the buffer for every later traced test. So the record checks return `Err`
    (`records_in_order`) rather than panic inside the closure.

  The hazards of the installer, and what pins each:
  - It runs before `main`, where a panic may be UB (`ctor`'s `LIFE_BEFORE_MAIN.md`), so it has
    no panic path.
  - A linker can strip a ctor's registration. The test `the_log_capture_is_installed_before_main`
    in each binary reddens if it never ran.
  - It reads tracing-test's `#[doc(hidden)]` `internal` items and copies the macro's init with
    the `no-env-filter` value `"trace"`. A tracing-test bump that changes them fails to
    compile, or reddens that test.
  - In `justrdp-tokio` it captures one target lower, `"trace,sspi::credssp::ts_request=debug"`,
    for the reason [NLA / CredSSP](nla-credssp.md)'s credentials bullet gives. Every other target
    stays at TRACE; in a loopback CredSSP exchange that target's only records are
    `write_ts_credentials` and `write_password_credentials` (measured 2026-12-21), so nothing else
    the harness reads is lost. `credssp_writes_no_password_to_the_captured_log` reddens if the
    filter stops covering it.
  - A new test binary that uses `#[traced_test]` needs its own installer.

- **A VM test must not let go of the session before the desktop has painted and settled
  (#307).** Measured on 2026-09-22: when #307's channel test ended its session within 1–2 s
  of logon, as soon as the channel messages it waited for had arrived, the Windows session was
  left black. Every later connection, including the harness's own sign-out, got one colour, so
  every later test failed, master `ff97721` included. That happened 4 of 4 times. With the test
  waiting on `await_desktop` first, it happened 0 of 3 times, with the same half-finished
  `rdpdr` handshake in both runs. So the early disconnect is the cause, and the protocol state
  was not.

  **Measured again with another test (#774, 2026-12-22, WS2019 at .136).** Before every run a
  check test had to paint and end with `LogoffByUser`, so no run inherited a black session. The
  third column counts from session-active:

  | Test | Let go | At | Left black |
  |---|---|---|---|
  | `display_control_resize_against_real_vm` | at the resized full frame | 0.89 to 1.33 s | 2 of 5 (at 1.14 and 1.24 s) |
  | the same | after `await_desktop` | 7.0 to 12.8 s | 0 of 10 |
  | `connect_reaches_session_active_against_real_vm` | at the first PDU | 2 to 13 ms | 0 of 6 |

  - **It is intermittent**, so a test that passes without the wait shows little. 2 of 5 against
    0 of 10 is too few runs to rule out chance on their own; they point the same way as #307's.
  - **Why letting go within 13 ms left no black session is an inference from the log order, not
    shown.** In the 53 runs on .136 that day whose connection lasted long enough, the server's
    first logon announcement (Save Session Info) came 0.35 to 1.57 s after session-active. A
    connection dropped within 13 ms was gone by then, so the logon finished on the connection the
    teardown opened. The resize test let go 0.24 to 0.30 s after the announcement that names the
    account, in its black runs and its clean ones alike.
  - **Eight tests let go early**, found by reading how each `#[ignore]`d VM test ends; since #774
    each waits. Those that only connect use `run_until_settled`. A test that reads for a fixed
    8 s or more was left as it is, and was not measured.
  - **`await_desktop` does not notice a black session it inherits.** A black session sends
    full-screen black updates and goes quiet, which is what it waits for. The sign-out is what
    fails.

  **Recovery needs the VM console** (`query session` → `logoff <id>`): the harness cannot sign
  out of a shell that does not paint, and the VM's RPC is not reachable from the host
  (`Error 1722`). `vmrun` does not replace the console on .136: VMware Tools does not run there,
  so it cannot run a guest command (#774). Connecting again 3 minutes later found the session
  still black. The 2026-09-21 occurrence in memory `test_environment` has the same symptom and an
  unknown trigger.

- **A reattached WS2019 session is not drawn the same twice** (#768, .136, 2026-12-29). A test
  that compares the pixels of two sessions has to expect it. Measured with
  `legacy_orders_config` (16 bpp, `performanceFlags` 0x7), one logon and then reconnects to it,
  sampled every 100 ms:
  - **The wallpaper comes back when the reconnect follows the drop at once.** 7 of 54 reattached
    sessions with no pause showed the default wallpaper, faded in from the welcome screen, where
    the others showed black: the server ignored `PERF_DISABLE_WALLPAPER` for that session. With
    3 s between the drop and the next connect it was 0 of 40. `VALID_CONNECTION_TYPE` with
    `CONNECTION_TYPE_LAN` does not prevent it (1 of 6). Why the server does it was not looked
    into.
  - **The *Activate Windows* text gets brighter each time the server draws it again**, because it
    is translucent and drawn over itself without the background being erased first. The same 2,974
    px step through the same few levels, and an erase takes them back to the first. How many
    times it is drawn differs per session: of 36 reattached sessions with the 3 s pause, read for
    6 s, 23 ended at the first level, 1 at the second, 2 at the third and 10 at a brighter one. It
    does not settle on one level by waiting: a session held 30 s stayed at the first.
  - **A reattach can take longer than 10 s to reach the desktop** (13.4 s once), showing the
    welcome screen until then.
  - `persistent_key_list_sessions_on_the_real_vm` therefore pauses 3 s after each session and
    repeats its pair, up to 10 times, until a session that announced keys (B) equals one that did
    not (C). Only the taskbar's 40 rows are left out, since its clock may tick between B and C; the
    watermark is compared. B announces what the last session without a list was sent. A pair counts
    only where:
    - C shows a desktop: 400 colours or more on the whole screen, where the welcome screens had at
      most 95 and the desktops 687 or more (.136 and .131). A B that painted nothing equals a C that
      has drawn only its black first screen, which the test before #768 would have passed;
    - at least half of the bitmaps C was sent were among those B announced. Equal pixels alone do
      not say that the announced bitmaps painted them: on .131, with Server Manager in front, a pair
      was equal with 7 of C's 191. The first session of that run had cached 142 bitmaps, where those
      of the next two runs had 893 and 870. In the passing runs' other equal pairs the share was
      44 % or more; one below half costs another round.

    It passed 12 runs of 12 on .136 and 5 of 5 on .131, in 64 to 117 s: 9 needed one pair, 7 two
    and 1 three. Server Manager was no longer in front on .131 in the last run's pictures.
  - **What the repeat cannot see**: one right pair is enough, so a B painted wrong passes where a
    later B is right. That hides a fault that comes and goes, and also a bitmap that is always wrong
    but that only some sessions use; both show as a pair that differs. Entries off by one are wrong
    in every session.

- **The oracle roster is derived, never listed — and the obvious derivation is wrong.** This
  file's `## Code` section named seven files under `justrdp-codecs/tests/` when there were ten;
  the three it never gained arrived over #168/#169/#171 with the map gate **green throughout**,
  because that gate checks everything *named* exists and structurally cannot see what exists and
  is *not* named. So it rotted exactly the way the fuzz roster two bullets down had already
  rotted, in the same file, after that one was converted to a derivation. The derivation, which
  ADR-0011's 2026-08-26 amendment also names:
  `grep -rln "ironrdp_[a-z]*::\|use ironrdp" --include=*.rs crates/` — **15** files on
  2026-08-26. Matching the bare name instead answers **42** and is wrong 27 times: this crate
  family discusses the oracle in its doc comments throughout, so two dozen `src/` modules match
  while linking nothing, and so do `progressive_assembly_corpus.rs`,
  `progressive_multipass_corpus.rs` and `real_server_connect.rs`. Match on the **path** — a `use`
  or a `::` — never on the name. **Three of the fifteen live in `src/` inside `#[cfg(test)]`**,
  which is what any `tests/`-scoped roster misses by construction, #225's own included.
- **Two records in this territory assert an obligation lives in an issue, and neither one does.**
  [ADR-0011](../../adr/0011-zero-ironrdp-terminal-state.md) §Consequences said *"Each codec's issue
  states which basis retires its oracle"* — #194, the example its own Decision names, says the
  opposite (*"keep the oracle as a cross-check ... not as the exit criterion"*), and #127, #189
  and all seven of #158's children state none. [ADR-0007](../../adr/0007-stage-boundary-codec-verification.md)
  §Consequences said the CAVIDEO ceiling *"is stated in the issue"* — #58 is that issue and does
  not state it. Both were struck through while working #225.
  **This is a harder drift than the one [ADR-0004](../../adr/0004-sspi-contribute-and-bridge.md)
  records**, and worth separating from it: there, three artifacts named a tracker item and the item
  closed, so the check was one click. Here the sentence *is* the claim and there is nothing to
  click — the assertion reads as the evidence that it happened. **Two instances, both inside this
  territory**, which is why this is a territory fact and not an `invariant/` note; a third outside
  it promotes. The test, when writing one: *if this record says the work lives elsewhere, open
  elsewhere before merging.*
- **Fuzz coverage was codec-shaped and is now parser-shaped.** #200 gave the
  connect-sequence framing layer targets and no-panic properties and #203 added `gcc` and
  `mcs`, so the connect sequence is covered end to end. The enumeration of what is left is
  **owned by** [untrusted decode never panics](../invariant/untrusted-decode-never-panics.md),
  which carries the two commands that derive both lists — deliberately not copied
  here, because a second hand-kept list is what diverges. This bullet said "ten
  targets" until #200, having been written when that was true and left alone when
  `progressive` landed: a *count* is a hand-kept list with one entry, and it rots the
  same way.
- **The two derivations match by name, and #203 found a name that lies — then #230 found the
  form with no tell.** `pointer` and `rfx` appear in both lists, so both read as covered; both
  targets drive `justrdp-codecs`, and the identically-named `justrdp-pdu` modules are different
  code. `rfx` is covered anyway (the codec calls the PDU parser), `pointer` is not —
  `decode_pointer` takes dimensions and masks already parsed, so the `TS_POINTERATTRIBUTE` header
  parse behind them is driven by nothing. Same shape as the count above one level up: the roster
  answers *"is there a file called X"* and the question is *"is this function driven"*.
  **`license` is the harder case, and it is the one to remember**: same crate, same module, no
  twin to be suspicious of, and four of its five live-path parsers had neither artifact because
  the target and the property both named `ServerLicenseRequest::decode`, which calls none of
  them. #230 closed `pointer`, `client_info` and `license`; the enumeration and the mechanical
  cross-reference that finds the next one are
  **owned by** [untrusted decode never panics](../invariant/untrusted-decode-never-panics.md),
  not copied here.
- **A capture is a seed only if something else reads it.** #203's Connect-Response fixture is
  the `gcc`/`mcs` seed corpus *and* is asserted by `justrdp-pdu/tests/real_server_connect.rs` in
  the stable gate, because the lane that consumes it is weekly and would report a stale fixture
  as a corpus that merely decodes badly — indistinguishable from one doing its job. It is also
  the first server-to-client connect bytes in the repo that no encoder of ours produced, which
  is what makes it an acceptance proof rather than a round-trip.
- **"Undirected bytes barely reach it" is not "the fuzz lane barely reaches it", and #203 spent an
  A/B learning the difference.** `gcc.rs` takes 11.98% of its regions from 200k random inputs and
  **515 `cov:` from an empty corpus on the lane** — coverage guidance climbs a magic prefix on its
  own, because a comparison against a byte string feeds libFuzzer's auto-dictionary. The seed is
  still worth its capture (699 vs 515 `cov:`, 1987 vs 1207 `ft:`, in 4x fewer executions) but it
  is an improvement, not a rescue. `progressive`'s wall was **nested lengths that must agree**,
  which no dictionary can synthesise, and that is the distinction to test before predicting a wall
  from a coverage percentage. The derivation to run is the A/B on the lane, not the local
  llvm-cov number: the second one measures proptest's reach, which is a different automation.
- **"The target runs" and "the target covers anything" are separate claims, and for one
  format the gap was total.** `fuzz/corpus/` is not committed — corpora live as Actions
  cache entries — so a new target starts from nothing. Measured across two runs of the
  same target at the same 300s budget (#200): from empty, `progressive` ended
  `cov: 62 corp: 6/29b` after **149M executions** with coverage flat from the 8M mark,
  never having assembled a valid block header; seeded from the real-VM capture it ended
  `cov: 425 corp: 198/1153Kb` in **8M** executions. `nscodec`, cold in the same first run,
  reached `corp: 85/9477b` — so the wall is the input grammar (magic plus nested lengths),
  not cold starts as such. The lane now seeds from committed fixtures where one exists,
  which is a **derivation, not a second corpus**: `.github/scripts/seed_fuzz_corpus.py`
  splits the fixture at run time rather than duplicating ~900 KB into `fuzz/`.
- **A slow target keeps its inputs short, and a faster one still does not lengthen them soon**
  (#777). `egfx_processor` ran 56 inputs a second in the lane and ended at 25-byte inputs, too
  short for a sequence of commands. Measured in WSL on 2026-12-28: each run, two an input, took
  9.1 ms, of which 8.4 ms filled and freed a 1280×800 `Framebuffer` under libFuzzer's
  instrumentation; making and freeing a `GraphicsProcessor` took 1.6 ms, most of it ClearCodec's
  empty caches. The target now uses 256×160. That alone gave 1.2 commands an input after 60 s,
  since libFuzzer raises its length limit slowly from the longest input it holds, so `fuzz.yml`
  passes this target `-len_control=0`, which allows 4096 bytes from the start; a local run needs
  the flag too. Both together, 300 s from an empty corpus, before and after at the same time on
  one machine:

  | | runs | length limit | commands an input, average and most | `cov:` | `ft:` |
  |---|---|---|---|---|---|
  | before | 7,329 | 17 bytes | 1.0, 2 | 1313 | 2144 |
  | after | 18,876 | 4096 bytes | 19.8, 284 | 1560 | 5604 |

  The commands are counted over the corpus each run kept.
- **One VM is one server, and there are three.** The audio input VM (#404) drives the audio
  input tests and the few others that need Windows 11, and the GDI orders VM (#484) only the drawing-order tests; see their bullets among
  the VM-configuration dependencies. The WS2019 box advertises a fixed cap set; paths it does
  not advertise have never been exercised against anything.
- **A test can pass on pixels another test's session painted, and only a working teardown
  exposes it.** `progressive_assembles`' live-framebuffer floor (≥ 1/8 of the screen
  non-black) asserts that the client paints a desktop over a WireToSurface2 path. That test
  connects with `connectionType = MODEM`, which it needs — LAN gives the server bandwidth to
  spare and it sends `TILE_FIRST` at `quality = 0xFF` with **zero** upgrade passes, so half
  the codec goes unexercised. But MODEM also makes the server strip the wallpaper, and
  `performanceFlags = 0` does **not** override it (measured: MODEM+0 → 10 322 lit,
  LAN+0 → 1 023 477, MODEM+0x7 → 11 574). A MODEM desktop is icons, taskbar and clock on
  black — about 7 400 lit — so the floor is unreachable by construction.
  It nevertheless passed for a long time, on **borrowed pixels**: while teardown was
  unreliable the session survived between tests, so this one reattached to a desktop another
  test's session had already painted with a wallpaper. #198 made teardown reliable, every
  test now gets a fresh logon, and the borrowing stopped. The finding is the shape, not the
  number: **a correctness proof was resting on another test's leftovers, and the thing that
  revealed it was fixing the isolation.**
- **The suite has a named VM-configuration dependency, and it is not in the repo.** The
  teardown signs out through the Windows UI, and Server 2019 answers a sign-out with the
  **Shutdown Event Tracker** — a dialog whose description field is *mandatory*, so its OK
  button stays disabled and no blind keystroke clears it. It is raised on the **next
  logon**, not at the shutdown, so a single occurrence poisons every later test exactly the
  way #182's leftover window did. Any VM this suite drives needs the policy off:
  `ShutdownReason` ("Display Shutdown Event Tracker"), key
  `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Reliability`, value `ShutdownReasonOn` = 0
  — verified against `C:\Windows\PolicyDefinitions\Reliability.admx` rather than inferred
  from a support article, which gives only the Group Policy path.
  This is the honest shape of the fix and worth stating as such: it is **not** a guard the
  harness can hold. #198 tabulated four blocking modals, this work found a fifth, and each
  fix revealed the next — which is the signal that the set is not enumerable from inside a
  client driving a UI it does not own. The alternative that *is* enumerable is out-of-band
  (WinRM), and it was declined because it moves the configuration burden onto every machine
  that runs the suite instead of onto the one VM.
- **A second VM-configuration dependency, for a different reason: the colour-depth policy**
  (#150). The VM's *Limit maximum color depth* (Remote Session Environment; the Korean UI files
  it under 터미널 서비스) was set to 32 bpp on 2026-10-01. Below that the server caps every
  non-EGFX session at 16 bpp and sends no Surface Bits, so
  `nscodec_surface_bits_paint_the_desktop_on_the_real_vm` loses its subject on a rebuilt VM; its
  assertion names the policy. The same change moved every legacy-graphics test: those sessions
  now paint in NSCodec Set Surface Bits instead of bitmap updates, and
  `captured_bitmap_rectangles_decode_identically_in_ironrdp` strips the two capability sets to
  keep bitmap updates as its subject. `images_cross_the_clipboard_both_ways_on_the_real_vm` had
  hard-coded the 16-bpp session into its pixel comparison and failed on master too once the policy
  moved; it now reads the depth from the Demand Active and strips the same two sets, since NSCodec
  is lossy and its comparison is exact.
- **Audio input cannot be proven on this VM, and the VM is Windows Server 2019** (#400,
  2026-10-07). An in-session `Win32_OperatingSystem` read *Microsoft Windows Server 2019 Standard*.
  Until #405 the repository called it WS2022, a label first written with the ClearCodec corpus
  (2026-06-11) and never measured. The box was rebuilt on 2026-08-10 from the same WS2019 image
  (the maintainer's account, 2026-10-12; no OS reading predates 2026-10-07), so records from before
  the rebuild, that corpus among them, are WS2019 as well. The probe was FreeRDP 3.31 with
  `/microphone:sys:pulse` (which sets `INFO_AUDIOCAPTURE`, `client/common/cmdline.c` 3.31.0) and a
  winmm MCI `record` in the session, its WAV read back over `/drive`. In every configuration tried,
  the server opened no `AUDIO_INPUT` channel for the whole session and the WAV held a 44-byte
  header and no data:

  | VM state | MCI `record` |
  |---|---|
  | as built: Remote Desktop for Administration (`TerminalServerMode` 0, `RDS-RD-Server` Available) | 328 `MCIERR_WAVE_INPUTSUNSUITABLE` (no capture device) |
  | + *Allow audio recording redirection* (`fDisableAudioCapture` 0, and 0 on `RDP-Tcp`), reboot | 328 |
  | + the RD Session Host role | 322 `MCIERR_WAVE_INPUTSINUSE`; the server now also opens `RDCamera_Device_Enumerator` and sends a Server License Request |
  | + *Do not allow supported Plug and Play device redirection* = Disabled, reboot | 322; the server now also opens `PNPDR` |

  With the role, the session lists a remote recording device, but opening it hangs (*Listen to
  this device* never applies) and no TerminalServices or audio event log records why; the only
  warning is `TerminalServices-PnPDevices` 36, which the PnP policy then cleared. mstsc from the
  host also got 322. The host has no microphone, but its Realtek microphone jack reports an
  active capture endpoint; that it did so during the mstsc run is inferred, not measured, and
  **going ahead without that check was the maintainer's call (2026-10-08)**. The role was
  installed on a snapshot and the VM was reverted to it, so the suite still runs against the
  administration-mode server, whose licensing short-circuits with `STATUS_VALID_CLIENT`.
- **A second VM, for audio input: Windows 11 Enterprise evaluation at `192.168.136.163`**
  (#400, #404), and for [Easy Print](easy-print.md), which WS2019 without the role does not use (#784, #785, #786). The main VM cannot open `AUDIO_INPUT`; this one does out of the box. Tests reach
  it through `with_vm_session_on(Target::AudioInput, …)`: its own address, its own lock (a
  different VM is a different Windows session, so the two suites run side by side) and the same
  `JUSTRDP_TEST_*` credentials. **That shape was the maintainer's call (2026-10-08)**, shown the
  alternative of the address in an environment variable. Its configuration, none of it in the
  repo:
  - Remote Desktop on, and `rdptest` in *Remote Desktop Users*: without it NLA passes and the
    Early User Authorization Result is `0x5`, ACCESS_DENIED.
  - For `rdptest` (per-user settings): taskbar alignment **Left** and **Widgets off**.
    `start_menu_run` clicks the bottom-left corner, where a centred taskbar puts the weather
    widget.
  - The evaluation **expires around 2027-01**; after that a connect fails in TCP or the session,
    not in the client. The `#[ignore]` reasons say so.
  - The hybrid TLS group first (#680): `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`,
    system-wide, kept as the VM's baseline; `Disable-TlsEccCurve -Name "X25519_MLKEM768"` reverts
    it. Without it `connect_negotiates_the_hybrid_group_against_the_real_win11_vm` fails
    ([TLS transport security](tls-transport-security.md)).
  - `DisableRestrictedAdmin` = 0 (`REG_DWORD`, `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`), set by
    the maintainer on 2026-12-24 (#801), for the two `restricted_admin_mode_reaches_the_desktop_*`
    tests. That they fail without it is inferred from the probe before it was set, in which neither
    path signed in ([NLA / CredSSP](nla-credssp.md), Known holes); they were not run without it. They
    also need `rdptest` in Administrators and `ConsentPromptBehaviorAdmin` = 0, since they read the
    Security log elevated.
  - Location on (#20, 2026-12-23, the maintainer's call), kept as the VM's baseline. Without it
    `the_hosts_position_is_where_windows_says_the_session_is_on_the_real_vm` fails with
    `NoData;Denied` ([Location redirection](location-redirection.md)).
    - *What turned it on.* Settings > Privacy & security > Location, from `rdptest`'s session:
      *Location services* and *Let apps access your location* were switched on. *Allow location
      override* (use the location a remote connection gives) and *Let desktop apps access your
      location* showed on once *Location services* was. All four had shown off, the last three
      locked by the first. No consent prompt appeared, and no restart was needed after it.
    - *The registry values alone did not*, on this build (26H2, 26300.10251), not after a restart
      either, although Microsoft's guide for session hosts sets them: the page still showed
      *Location services* off. Three were written first:

      | value | before | written |
      |---|---|---|
      | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location`, `Value` | `Deny` | `Allow` |
      | the same path under `HKCU\Software`, `Value` | `Deny` | `Allow` |
      | `HKCU\Software\Microsoft\Windows\CurrentVersion\CPSS\Store\UserLocationOverridePrivacySetting`, `Value` (DWORD) | no such key | 1 |

      Not known: whether the third one's parent key `CPSS\Store` existed before, whether that value
      is why *Allow location override* showed on, and what the values are since the switches
      were used.
    - *To undo it*, turn off *Allow location override*, *Let apps access your location* and
      *Location services* on that page, set the first two values back to `Deny` and delete the
      `UserLocationOverridePrivacySetting` key. *Let desktop apps access your location* was already
      allowed in the registry (`NonPackaged`, `Allow`), so it stays.

  What the harness does differently there, each measured on it:
  - **It signs out through the Run dialog (Win+R), not the Start search** (#781). `Target::session_end_launcher`
    picks the way in, `Target::sign_out` the command. Without `ENABLE_WINDOWS_KEY` (the Windows key
    entry above) no dialog opened and the teardown timed out (1 run, 2026-12-23).
    - *What failed.* `logoff` typed into the Start search sometimes opened an Edge search for
      "logoff shutdown" instead of running. The session stayed signed in and the teardown timed out
      after 180 s: once in #770's runs, once in #773's.
    - *Why the search can do that.* While it resolves, the search first makes the web suggestion
      "logoff shutdown" its Best match, the entry Enter opens, and replaces it with the command
      `logoff` when the local result arrives. Screens saved after the last letter (2026-12-23, 12
      searches over 4 logons) showed the web suggestion as Best match in 8, for up to about
      0.5 s; the list was still changing 2.5 s after the last letter in one. That suggestion and the
      web entry `logoff` carried a clock icon where the others had a magnifier, which reads as
      this account's own search history, so the 8 of 12 holds for that state; whether the history
      left by a failure makes the next one likelier was not measured. The harness pressed
      Enter once the screen had been quiet for 2 s, which does not say which of the two is
      highlighted.
    - *What was not shown.* No failing sign-out was caught: 20 of 20 by the Start search signed out
      on 2026-12-23, each with `logoff` as Best match just before Enter. That the two failures were
      a local result later than the 2 s wait is inferred from the above and from their final
      screens.
    - *The Run dialog runs what is typed.* It opens with its last command selected, so typing
      replaces it. Measured on 2026-12-23: 20 sign-outs in a row, each on a session
      the teardown reattached to; 3 of 3 on a fresh logon; 3 of 3 typed blind.
    - *The command is still `logoff`.* The Start search needed a bare command, because it offers one
      with arguments as a "Run command" result that Enter does not run. The Run dialog would take
      `shutdown /l /f`, but on this VM clipboard readings failed right after a forced sign-out (#539),
      so the command was kept.
    - *The logoff and tsdiscon tests use the Run dialog there too; the other tests keep the Start
      search* (#790, the maintainer's call, 2026-12-23, on these counts). How often a web suggestion
      was the Best match at any moment in the 3.5 s after the last letter, 12 searches for each name
      over 4 logons, 2026-12-23, Enter never pressed:

      | typed | web suggestion as Best match |
      |---|---|
      | `logoff` | 5 of 12, replaced by the command within 0.17 s |
      | `tsdiscon` | 1 of 12, replaced within 0.21 s |
      | `powershell`, `notepad`, `mspaint`, `run` | 0 of 12 each |

      The harness waits for 2 s of quiet before Enter, so a suggestion seen here is not a failed
      launch, and no test failure from one is recorded. Why the names differ is inferred: the four
      have an app entry in Start, which was already the Best match before the whole name was typed
      in some searches (Paint for `mspaint`), while `logoff` and `tsdiscon` match only as a command.
      Through the Run dialog the two tests passed once each (2026-12-23).
  - **It never leaves a terminal open.** Windows Terminal repaints continually, about 120 frames
    a second while a PowerShell window is up, so `await_desktop` never sees the desktop go quiet
    and both the test and the teardown time out, leaving a session the next run reattaches to.
    The audio input test opens the Run dialog from the Start menu (`run`, a bare command) and
    starts PowerShell hidden from it.
  - **A probe of several lines is pasted, not typed** (#746, 2026-12-23). `probe_session` offers it
    on the clipboard and types `iex(gcb -Raw)`. Typed as console lines, the WebAuthn probe took about
    three of the four minutes a probed session may last on WS2019 and more than that here.
  - **No `performanceFlags` of its own.** `PERF_DISABLE_CURSORSETTINGS` (`[MS-RDPBCGR]`
    2.2.1.11.1.1.1, "Disable cursor blinking") did not stop the terminal's repaints, and with no
    terminal open the audio input test passes without it (measured, #404). A reattached session
    keeps the settings of the logon that created it.
  - **The Shutdown Request PDU is denied** here as on Server, so a session left open is
    recovered by signing out from inside it: a connect, a click on whatever window repaints,
    then the teardown.
  - **The audio input pusher keeps real time by a running count, on its own thread**: each 10 ms
    tick it pushes up to `ticks × rate ÷ 100` frames, since 22,050 frames are no whole number of
    hundredths and pushing `rate ÷ 100` a tick fell 50 frames a second behind at A-law's rate
    (#402). It sleeps to each tick's deadline on an OS thread: a tokio interval on Windows ticks to
    a 15.6 ms quantum and now and then missed two or three ticks, and the burst that followed lost
    audio on the server (#411). Every run that gets past connecting prints its timing
    (`pusher_report`) once the pusher stops, whether the session ended well or not: how many ticks
    woke more than 15 ms late; the slowest tick, with how late it already was when it went to sleep
    (`inherited`); summed over the late ticks, how long the sleep ran past what it asked, the waits
    on the `recording` and `input` mutexes, the encoding and `blocking_send`, and the `inherited` of
    each late stretch's first tick only, since every later tick of a stretch inherits the same delay
    again; and, for each late stretch that started behind, the tick before it, with what it carried
    in and its own waits, encoding and send, which is where a harness stall such as one long send
    shows (#606). A late tick's lateness is its `inherited` plus its `sleep past asked`. Ticks stop
    being counted once the server closes `AUDIO_INPUT`, so the report covers the recording only.
  - **The audio input tests fail often, and most failures follow late pusher ticks**
    ([Audio input](audio-input.md), Reference behaviour, holds how often; #606). In most failures,
    ticks woke late just before the failure point, their time in `sleep past asked`, meaning this
    host did not run the pusher thread on time, and the ticks it owed went out as a burst. That the
    burst caused the loss is an association, not a shown cause: a host stall can starve the guest's
    vCPU at the same moment, and no such failure was traced with ETW. Host CPU level does not
    predict it, so a quiet host is no guarantee. A failure with no late tick looks like the guest's
    audio engine overrunning the endpoint buffer, which ETW inside the VM showed as `Audio` event
    35, "Read Pointer Overwrite", for PCM (#416); none of #606's was traced. Rerun before reading
    either as a regression.
  - **Tracing inside the audio input VM needs an elevated process**: `rdptest` is in
    Administrators and the VM's `ConsentPromptBehaviorAdmin` is 0, so a script started from the
    Run dialog can `Start-Process -Verb RunAs` without a prompt (#416, the maintainer's change,
    2026-10-12). Killing a test mid-session once left the VM's next logons on a black screen
    with no rdpdr "User Logged On"; a reboot cleared it, so stop a VM test only between runs.
- **A third VM, for drawing orders: Windows Server 2008 R2 Standard at `192.168.136.167`**
  (#484, set up by the maintainer 2026-10-16). It is the only measured server that sends
  MultiOpaqueRect, FastGlyph, the offscreen orders, Cache Brush and Polyline
  ([Drawing orders](drawing-orders.md), Reference behaviour). Tests reach it through
  `with_vm_session_on(Target::GdiOrders, …)`, the audio input VM's shape: its own address and
  lock, the same `JUSTRDP_TEST_*` credentials. Its tests capture tracing and fail on a skipped
  paint (`SKIPPED_PAINT_LOGS`, #494).
  - **Driving a window there (#493).** The theme is classic, so the active window's caption is a
    run of `0x08246B`, and `active_caption` finds it in the framebuffer. The maximise button is
    28 px left of its right end.
  - **Server Manager is a fixed taskbar button**, at x 88.
  - **The comparison leaves out only the taskbar's clock**, the bottom 40 px from 88 px left of
    the desktop's right edge, because it can tick between the two sessions. The tray icons end
    at x 1191 at 1280 wide, so they stay in the comparison.
  - **A maximise click can miss** while the window is still coming up. That happened once in
    four runs, so the test clicks up to three times until the caption spans the desktop.
  - **A program of the test's own (#500).** `start_search_run` types `powershell` into the
    Start search as VK taps; the console then takes a command line of any length as Unicode
    keyboard events. PowerShell 2.0's `Add-Type` compiles C# 2.0 there, so a form can call gdi32
    directly. The console stays open behind the form until the sign-out closes both.
  - **A reattached session gets a shorter Initial Configuration Tasks window** (#513, measured
    2026-10-21 with justrdp only, three sessions with the same advertisement and no input).
    After a fresh logon its bottom edge lies under the taskbar; after a reattach it ends at
    y 755, just above the taskbar, and gains a vertical scrollbar, so its content reflows. The
    caption (y 12, x 132 to 1147) stays put. The first session and the second differ in 51,144
    px, all inside that window. The second and third differ in 21 px, all in the clock. So a
    comparison between a fresh logon and its reattach leaves that window out or covers it, as
    #493 (Server Manager maximised) and #500 (its own window only) do.

  Its configuration, none of it in the repo:
  - Remote Desktop allows connections from **any version** of the client, so a TLS-only connect
    is accepted. `rdptest` is in Administrators, its password does not expire, and the monitor
    and standby timeouts are off. Windows is **not activated**, so the grace period runs out on
    its own.
  - **Out of the box it speaks TLS 1.0 only**, and rustls speaks 1.2 and up. The installation
    image is RTM (build 7600), so the fix runs in order: SP1 (KB976932, whose installer wants
    KB2533552 first), then KB3080079 (TLS 1.1 and 1.2 for Remote Desktop), then the SCHANNEL
    `Protocols\TLS 1.2\Server` (and `Client`) keys `Enabled = 1`, `DisabledByDefault = 0`, and
    a reboot. The updates came from the Microsoft Update Catalog, each checked against the SHA-1
    in its file name, and reached the VM on an ISO, since it has no VMware Tools.
  - **That TLS 1.2 shared no cipher suite with rustls**, which offers ECDHE key exchange with
    AES-GCM or ChaCha20 only. A probe that sends the X.224 request itself and then handshakes
    found only CBC suites and RSA key exchange; every GCM suite was reset. KB3042058 adds the
    GCM suites, but Windows 7's list (`TLS Cipher Suites in Windows 7`) pairs ECDHE with GCM only
    for an ECDSA certificate. So the RDP certificate was replaced by a self-signed ECDSA P-256
    one (`certreq`, Microsoft Software Key Storage Provider), bound to `RDP-Tcp` through
    `Win32_TSGeneralSetting.SSLCertificateSHA1Hash`, with `NETWORK SERVICE` given read on its
    key file. The suite measured since is `ECDHE-ECDSA-AES128-GCM-SHA256`; AES-256-GCM is still
    reset, as the list offers it only on P-384. The VM's only snapshot, `justrdp-ok`
    (2026-10-19), holds this state.
  - **It selects `HYBRID`** for the default `SSL|HYBRID|HYBRID_EX`: it predates HYBRID_EX, so
    there is no Early User Authorization Result.
  - **Its Demand Active asks 16 bpp** and carries Share, General, Virtual Channel, Draw Nine
    Grid Cache (0x16), Font, Bitmap, Bitmap Codecs, Order, Color Cache, Bitmap Cache Host
    Support, Pointer, Large Pointer, Input, Draw GDI+ (0x17), RAIL, Window, Multifragment
    Update and Surface Commands (`the_gdi_orders_vm_paints_its_desktop_in_orders` prints them).
    It has no Frame Acknowledge set, which the main VM sends.
  - **It signs out with `shutdown /l /f`**, typed into the Start menu's search box as on the main
    VM; `Target::sign_out` shares it. Measured: the teardown after every #484 test run, a dozen
    of them on 2026-10-19, signed the session out within its 150 s budget.
  - Its Initial Configuration Tasks window opens at every logon. The logon screen, before any
    credential, is the comparison screen: a TLS-only session sends no password, and the screen
    holds no caret or clock, so two sessions paint it identically
    (`the_gdi_orders_vm_logon_screen_is_the_same_in_two_sessions`).
  - FreeRDP from WSL (OpenSSL 3.0.13) failed the TLS 1.0 handshake even at `/tls:seclevel:0`,
    so the 2026-10-16 census ran with `/sec:rdp`. Since the certificate changed, `/sec:tls`
    connects.
- **Driving a desktop by synthesised keystrokes is open-loop, and the acknowledgement
  the harness needs is the one it already receives.** Every VM test that has to make
  something happen *inside* Windows — sign out, launch an app, run `tsdiscon` — types
  into whatever happens to be on screen and finds out much later that it was not what it
  assumed (#198). We are the RDP client, so the screen answers: a Start click that opened
  the menu repaints, one that landed on a shell still loading does not. `start_menu_run`
  waits for that repaint and re-clicks, and its three frame counts *are* the assertions
  the input test makes — the check that keeps the step reliable and the check that makes
  the test meaningful are one measurement rather than two that can drift apart. The
  specific shape it cost: **"the frame count stopped changing" is trivially true of
  `0 == 0`**, so a settle loop written without a `> 0` guard falls through *before the
  first frame arrives*; three of five copies had the guard, and the two that did not
  included the one test #197 measured red.
- **Closing a loop on the wrong edge is its own defect, and the first closed-loop
  version of `start_menu_run` had it.** *"Something drew"* answers **it started**; the
  step needs **it finished**. Typing on the first frame of the opening Start menu loses
  the leading character — measured, the search box read `hutdown /l /f`, Windows
  answered "no results", the command never ran, and the only evidence was the PPM. Every
  typed step now waits for the repaint to *quiesce*, and so does the Enter that commits
  whichever result is highlighted. The blind `sleep(2s)` that preceded all this happened
  to cover exactly this case and missed the cold logon: **a fixed sleep is not wrong
  about everything, it is unfalsifiable**, and that is the argument for quiescence rather
  than for a longer sleep.
- **A repaint cannot say which way a toggle went, so `start_menu_run` fixes the starting
  state instead of reading it.** The Start button toggles, and every `?` in `start_menu_run`
  returns *after* its click with nothing to close the menu again, so a run that fails midway
  leaves the menu open for the next caller. That caller's click then **closes** it — which
  repaints, and so passes the click's acknowledgement — and focus falls back to whatever window
  was under the menu; the typed command lands there and draws there, so the typing
  acknowledgement passes too. Both closed loops close on a true signal about the wrong thing.
  Measured on 2026-09-18 when a #297 probe left the menu open over Notepad: the teardown's
  `shutdown /l /f` went into the Notepad buffer, the sign-out never ran, the 150 s timeout
  fired, and the session was then sitting at the **lock screen**, which failed every later VM
  test — reconnecting did not clear it, and it took typing the password in to recover. So the
  cost of one failed step is #182's cascade again, arriving through an error path.
  **Esc before the click** is the fix, and it holds in every state the menu can be in: it
  closes an open menu, is swallowed by a session with no focus, and does nothing to the
  application behind a closed one. The wait after it is not padding — a menu that is still
  animating shut draws frames a click's acknowledgement would read, and swallows the click
  that was meant to open it (`start_menu_run_does_not_assume_the_menu_starts_closed` models
  both, and reddens without the wait). It costs one quiet window, `DESKTOP_QUIET`, per run.
  Choosing Esc over reading the framebuffer for the menu's state, over closing the menu on the
  error path and over an out-of-band logoff was the maintainer's call (2026-09-18); the
  framebuffer read is the named fallback if Esc turns out not to reach an open menu in a
  reattached session.
- **One dump path is one dump.** The teardown wrote every timeout to
  `%TEMP%\justrdp-vm-teardown-timeout.ppm`, so a run with three failures kept only the
  **last** screenshot — and the first is the root cause while the others are its
  dominoes. The name now carries the test's thread name. #182's whole lesson is that
  this image is the difference between one diagnosis and three investigations, and a
  fixed filename quietly converts a cascade back into three unrelated bugs.
- **Session isolation is fixed and the numbers that described it are dead** — kept here
  because the shape recurs, not as current state. Until #197 the suite shared one Windows
  session across all its tests and never tore it down, so each connect reattached to the
  previous test's *disconnected* session and windows accumulated:
  `keyboard_and_mouse_input_drive_the_real_vm` left Notepad open,
  `logoff_inside_the_session_yields_the_typed_reason` then stalled on Windows' *"close N
  apps and sign out"* confirmation — **N tracked the number of input tests that had run
  before it** — and that modal swallowed every later test's input, so one leftover window
  read as three or four independent bugs and the failing set moved between runs. #197 gave
  the suite `with_vm_session`, which owns the VM address, the credentials and the
  serialisation lock and signs the session out afterwards *even when the body panicked*.
  The suite no longer needs `--test-threads=1`, and **15 of 15 pass in parallel** (measured
  2026-08-19; PLACEHOLDER_RUNS). Most of that run is teardown: a single-test run
  (`connect_reaches_session_active_against_real_vm`, whose body was then a connect and three
  assertions) measured **28.8 s end to end**, so the sign-out is ~26 s of it — and it runs
  after *every* test, including the twelve that dirty nothing. That is the price of #182's
  actual lesson, which is that "whichever test makes a mess cleans it up" is the property
  that failed.
- **A vendor document read correctly off its primary source still lost to a
  measurement (#198).** The teardown types `shutdown /l /f`, and Microsoft's reference
  states verbatim that `/l` *"works independently and can't be combined with any other
  parameters. Attempts to combine /l with any other parameter is ignored."* #198 was
  filed on that sentence — the flag is dead text, so the comment crediting it with
  forcing applications closed must be false. **It is not.** A/B against this VM, same
  test, same clean starting session, one variable:

  | command | slice-7 leaving Notepad holding `aaa` (what it did at the time) |
  |---|---|
  | `shutdown /l /f` | teardown signs out, 63 s |
  | `shutdown /l` | teardown **blocked** on Notepad's *"save changes?"* prompt, 150 s |

  The full-suite runs agree at the other scale: 15/15 with the flag, and a failure at
  exactly that test without it. So the `/f` force-closes an application holding unsaved
  work before it can veto the sign-out. Same discipline as [ADR-0009](../../adr/0009-tolerant-negotiation-posture.md)
  one layer out — **for what a real system does, the real system is the authority** — and
  the reason it is knowable at all is the PPM the teardown dumps on timeout: it showed
  Notepad's *own* save dialog, not the *"close N apps and sign out"* screen #182 had
  trained everyone to expect. Two different modals, two different causes, and only the
  screenshot tells them apart.

  **The obvious alternative was tried and the VM priced it.** #198 briefly removed the
  veto instead of forcing past it — slice-7 launching a console and closing it with `exit`,
  so nothing in the suite would hold unsaved work at all. It cost an assertion nothing else
  can make: a console's client area carries the **same arrow as the desktop**, so the
  server never pushes a *decoded* pointer shape and slice-7's `shapes >= 1` (issue #41) saw
  60 cursor events without a single `Set`. The I-beam over Notepad's edit area is the only
  surface in this suite that produces one. So the unsaved buffer stays and the `/f` handles
  it, which also keeps the A/B above reproducible from the suite as it stands.
  Worth keeping as a shape: **"remove the hazard" and "handle the hazard" are not
  interchangeable when the hazard is also carrying a proof.** The console looked strictly
  safer right up to the point where a real server was asked.
- **Closed in #310: slice-7's I-beam proof was satisfied by a shape the hover never caused.**
  The hovers went to the desktop centre `(640, 400)`, and Notepad, restored at the same place on
  every measured run (window y 364–760), has its **menu bar** there: an arrow, so no shape. Over
  five measured runs of the committed test, the hovers produced **zero** shapes each time. Pass
  or fail was decided by the logon cursor alone, which this server sends either as one
  `New bpp=32` pointer at t ≈ 0.2 s (green) or as a stream of `SYSPTR_DEFAULT` at ~20 Hz (red).
  That was the "1, then 0, then 1" once blamed on a late Notepad launch; the instrumented runs
  refuted that (Notepad was up and holding `aaa` before the first hover). Two changes, one per
  failure: the hover target is **read from the framebuffer** (`edit_area_point`: the midpoint of
  every pure-white 120-px square, which the menu bar at 48 px cannot hold, and the
  `(247,243,247)` separator under it keeps apart from the edit area), and only a `Set` that
  arrives **after the first hover** counts. Maximising Notepad was the alternative and was
  rejected: the system-menu accelerator is locale-dependent, and on an already-maximised window
  it leaves the menu open. The PPM is now written before the assertions, since the failing runs
  were the ones that left no screenshot. Measured after: 3/3 green, each with the I-beam as
  `New` then `Cached`. With the target forced back to the centre: red, `[Hidden, Default]` after
  the hover.
  **The late-launch race is still open in principle and was measured narrow.** `await_desktop`
  answers "quiet for 2 s", not "Notepad is up". On three warm runs, everything the Enter caused
  painted in a single burst (0.13–0.26 s after Enter, 314 frames), with the edit area already
  on screen at its end. The largest gap between frames was 0.09 s, about 22 times below the
  quiet window. So a launch has to stall mid-paint for over 2 s to slip through, and a cold
  launch was not measured. If it does slip through, `edit_area_point` finds no edit area and
  the test fails with that message. It no longer turns green on the logon cursor.
- ~~**32-bit guards need an i686 run** that no CI job performs.~~ **Closed** —
  `.github/workflows/overflow-32bit.yml` builds `justrdp-codecs` + `justrdp` for
  `i686-pc-windows-msvc`, so the class closed in #151/#155 is now gated rather than
  remembered. The residue is local, not CI: a rustup target is per-toolchain, so after every
  toolchain bump the local run needs its own `rustup target add` (it silently stopped working
  a day after ADR-0013's pin landed).
- No captured-stream replay harness exists for the connect sequence: a VM run is the
  only end-to-end proof, and it is not reproducible offline. **Narrowed by #252**, which
  captured the finalization leg via `JUSTRDP_CONNECT_CAPTURE_FILE` and walks it offline
  (its session-leg sibling is `JUSTRDP_SESSION_CAPTURE_FILE`, added by #308 — see
  [logon-session-info](logon-session-info.md))
  through `tpkt` → `x224` → `mcs` → `share` → `finalization`. That is a PDU-level replay,
  not a state-machine one — the machine still never sees the bytes.
- **The most expensive thing this harness has ever done is run green for six hours** (#262).
  `color::tests::to_rgba_is_total_over_arbitrary_dimensions` — a property this territory's own
  #238/#241 pass had just added, mutation-checked and green — hung on ~43% of seeds, because its
  `dimension()` generator has a `1 => any::<usize>()` arm and `to_rgba` looped `height` times at
  `width == 0`. **10 cancelled jobs, ~56.4 runner-hours in one day**: `test` 6 jobs
  (140/360/360/360/360/361 min = 32.4 h) and `coverage` 4 jobs at 360 each (24.0 h), the latter
  because `cargo llvm-cov --workspace --exclude justrdp-tokio` runs the same property on a lane
  that reports and does not gate, so nobody was watching it. Two things worth keeping:
  **the generator arm stayed** — narrowing it would have restored the green by removing the
  reach, and this file's whole *"a property that never reaches its subject asserts nothing"*
  position forbids that; and **the fix that bounds the class is not in this territory at all**,
  it is a `timeout-minutes` on every CI job.
- **The census the no-panic obligation is derived from was scoped by crate until #241/#238,
  and both halves of it were blind in different ways.** `rg --files crates/justrdp-pdu/src`
  could not see a parser in the core (`tls::extract_subject_public_key`), and both commands
  were *byte*-scoped so neither could describe a consumption site at all. `justrdp` now carries
  `proptest` and a fuzz target for the first time, and the derivations live in
  [the invariant](../invariant/untrusted-decode-never-panics.md). What remains open is that
  derivation ③ is an **over-approximation adjudicated by hand** — it lists ~56 candidate
  `pub fn`s and the membership judgement is ADR-0012 §1's, so it bounds the work rather than
  deciding it. **And the judgement was the half that failed, not the list** (#262): ③ named
  `color::to_rgba`, the pass gave it an artifact, and the adjudication question (*does the
  signature admit a value the arithmetic has no meaning for*) answers **no** for a zero extent
  — correctly, and beside the point, because the defect was a loop bound. The question now has
  a second half and the note carries a fourth derivation (④) that matches loops rather than
  signatures.
