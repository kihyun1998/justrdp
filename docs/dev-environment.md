# 다른 컴퓨터에서 justrdp 개발을 이어 가려면

새 컴퓨터에서 개발 환경을 맞출 때 보는 체크리스트입니다. 각 항목은 이 저장소의 워크플로, 지도(`docs/map/`), 2026-12-11 기준 유지보수자 PC의 설치 상태에서 가져왔습니다. 새 컴퓨터에서 처음부터 설치해 확인한 목록은 아닙니다.

비밀번호는 이 저장소에 없습니다. 테스트 VM 계정 비밀번호는 유지보수자가 따로 가지고 있습니다.

## 1. 빌드와 게이트

모든 작업에 필요합니다. 게이트는 `.github/workflows/*.yml`이고, 각 파일 머리말에 무엇을 지키는지 적혀 있습니다.

| 필요한 것 | 왜 | 출처 |
|---|---|---|
| `git`, 저장소 clone | | |
| rustup | 컴파일러는 `rust-toolchain.toml`이 정확히 고정합니다. `rustup toolchain install`(인자 없이)이 그 버전을 설치합니다 | ADR-0013, `test.yml` |
| `rustup target add i686-pc-windows-msvc` (Windows) | 32비트 게이트입니다. target은 toolchain마다 따로라서 고정 버전이 바뀌면 다시 추가해야 합니다 | `overflow-32bit.yml` |
| NASM (Windows, i686) | `justrdp`의 dev-dependency `rcgen`이 aws-lc-sys를 빌드하는데, 32비트 Windows용 미리 빌드된 객체가 없습니다 | `overflow-32bit.yml`, ADR-0022 |
| Python 3 | `.github/scripts/check_map.py`, `check_fuzz_roster.py` (지도 게이트, fuzz 목록 게이트) | `test.yml` |
| nightly toolchain, `cargo install cargo-fuzz --locked` | fuzz lane입니다. libFuzzer는 Windows에서 사실상 돌지 않습니다. 유지보수자 PC의 Windows에서는 ASan 런타임 문제로 실패했고, WSL(Ubuntu)에서 돌립니다 | `fuzz.yml` |
| `cargo install cargo-llvm-cov --locked` (선택) | coverage 측정입니다. 게이트는 아닙니다 | `coverage.yml` |
| `gh` CLI, `kihyun1998` 계정 로그인 | issue, PR, merge | `docs/agents/issue-tracker.md` |

게이트를 로컬에서 돌리는 명령은 `CLAUDE.md`의 *Crate structure*와 *CI gates*에 있습니다.

## 2. 실측 환경 (VM과 두 번째 클라이언트)

인코더와 디코더 작업(단위 테스트, property, `ironrdp` 대조)에는 필요 없습니다. 서버의 실제 동작을 확인하는 작업에만 필요합니다. 실측 테스트는 `justrdp-tokio`의 `#[ignore]` 테스트이고, 절차와 함정은 [Verification harness](map/territory/verification-harness.md)에 있습니다.

### VM

유지보수자 PC에서는 VMware Workstation이 VM을 돌리고, 192.168.136.x 대역의 가상 네트워크에 있습니다. 다른 컴퓨터에서 쓰려면 VM을 옮기거나, 그 네트워크에 원격으로 닿아야 합니다.

| VM | 주소 | 무엇을 증명하는지 | 그 VM에서만 해 둔 설정 |
|---|---|---|---|
| Windows Server 2019 Standard (주 VM) | 192.168.136.136 | 연결 전체, EGFX, NSCodec, 입력, 오디오 출력, 대부분의 실측 테스트 | 최대 색 농도 32비트 정책(#150), `Audiosrv`와 `AudioEndpointBuilder` 자동 시작(#386) |
| Windows 11 Enterprise 평가판 | 192.168.136.163 | 오디오 입력(`AUDIO_INPUT`), 위치 전달(#20), WebAuthn 요청 전달(#746), Win11 동작 | `rdptest`를 Remote Desktop Users에 추가, 기본 터미널을 Windows Console Host로 변경, 위치 켜기(#20). 위치는 레지스트리 값만 바꿔서는 켜지지 않아 설정 화면의 스위치로 켜야 하고, 방법은 [Verification harness](map/territory/verification-harness.md)에 있습니다. 평가판은 2027-01 무렵 만료됩니다 |
| Windows Server 2008 R2 | 192.168.136.167 | WS2019가 보내지 않는 GDI order (MultiOpaqueRect, offscreen, Polyline 등) | SP1과 TLS 1.2 업데이트, GCM suite, ECDSA P-256 인증서. 정품 인증은 하지 않았습니다 |
| RD Gateway (WS2019 복제) | 192.168.136.131 | RD Gateway 경유 연결 | Microsoft 샘플 PAA plugin, 로그온 메시지. 비밀번호 로그인(#744)은 기본 인증으로 바꿔야 끝까지 시험할 수 있고, 그동안 쿠키 로그인 테스트는 실패합니다. 방법은 [RD Gateway](map/territory/rd-gateway.md)에 있습니다 |
| xrdp (WSL 안) | WSL IP, 포트 3390 | xrdp 로그인 화면의 GDI order, TLS-only 연결 | `apt-get install xrdp xorgxrdp xterm openbox x11-apps`, 포트를 3389에서 3390으로 변경, 로컬 사용자 `xrdptest` |

VM에 맞춘 설정은 저장소가 담을 수 없습니다. VM을 새로 만들면 위 설정을 다시 해야 하고, 빠뜨려도 테스트가 실패하지 않고 증명 대상만 조용히 사라지는 경우가 있습니다(색 농도 정책, 오디오 서비스).

### 실측 테스트에 쓰는 환경 변수

| 변수 | 용도 |
|---|---|
| `JUSTRDP_TEST_USERNAME`, `JUSTRDP_TEST_PASSWORD`, `JUSTRDP_TEST_DOMAIN`(선택) | VM 계정 |
| `JUSTRDP_TEST_SERVER` | 주 테스트 묶음을 다른 VM으로 돌림 (`ws2019`, `ws2019-131`, `ws2008r2`, `win11`) |
| `JUSTRDP_TEST_GATEWAY`, `JUSTRDP_TEST_GATEWAY_TARGET`, `JUSTRDP_TEST_GATEWAY_COOKIE`(선택) | RD Gateway 테스트. 쿠키가 없으면 VM 계정의 비밀번호로 게이트웨이에 로그인합니다. 끝날 때 대상 서버에서 그 계정의 세션을 로그오프합니다 |
| `JUSTRDP_TEST_GATEWAY_HOLD`(선택) | RD Gateway 테스트가 로그오프하기 전에 세션을 유지할 시간(초). 그동안 20초마다 포인터를 움직입니다. 세션 도중에 설정한 시스템 메시지가 오는지, 사용 중인 세션이 게이트웨이의 유휴 시간을 넘겨도 끊기지 않는지 볼 때 씁니다 |
| `JUSTRDP_TEST_GATEWAY_IDLE`(선택) | `1`이면 RD Gateway 테스트가 세션에 입력을 보내지 않고 기다립니다. 게이트웨이가 정한 유휴 시간으로 세션이 끝나야 통과합니다. `sound`이면 소리도 받아 재생 확인을 보냅니다. 이때는 세션이 열린 뒤 그 안에서 유휴 시간보다 긴 소리를 틀어야 하고, 끝나기 직전 5초 안에 소리가 와 있어야 통과합니다. `JUSTRDP_TEST_GATEWAY_HOLD`나 `JUSTRDP_TEST_GATEWAY_REAUTH`와 함께 설정하면 테스트가 연결하기 전에 멈춥니다. 게이트웨이의 연결 권한 부여 정책에 유휴 시간이 있어야 합니다. 이때는 `JUSTRDP_TEST_SERVER`를 대상 서버의 VM으로 맞춰야 합니다. 테스트가 끝난 뒤 그 변수가 가리키는 VM(비어 있으면 .136)에서 세션을 로그오프하기 때문입니다 |
| `JUSTRDP_TEST_GATEWAY_REAUTH`(선택) | 게이트웨이의 세션 제한 시간이 "다시 인증"으로 설정돼 있을 때 씁니다. `answer`는 요청이 올 때마다 다시 로그인하고, 세션이 끝까지 이어져 로그오프하면 통과합니다. `refuse`는 없는 계정으로 다시 로그인하고, `ignore`는 재인증을 지원한다고 알리지 않습니다. 이 둘은 게이트웨이가 세션을 끊어야 통과합니다. `JUSTRDP_TEST_GATEWAY_HOLD`를 제한 시간보다 3분 넘게 길게 주고, `refuse`와 `ignore`에서는 `JUSTRDP_TEST_SERVER`를 대상 서버의 VM으로 맞춰야 합니다. 정책을 만든 뒤 `TSGateway` 서비스를 다시 시작해야 제한 시간이 적용됩니다 |
| `JUSTRDP_TEST_GATEWAY_TWO_CONNECTIONS`(선택) | 설정하면 RD Gateway 테스트가 WebSocket 업그레이드를 요청하지 않습니다. 게이트웨이가 200으로 답하고, 연결 두 개로 세션이 열려야 통과합니다 |
| `JUSTRDP_TEST_GATEWAY_REDIRECTOR` | RD Gateway를 거친 Server Redirection 테스트에서, 게이트웨이가 접속할 리디렉션 서버의 `주소:포트`. 이 테스트에는 `JUSTRDP_TEST_GATEWAY_COOKIE`도 꼭 있어야 합니다. 서버와 게이트웨이 정책을 준비하는 방법은 `crates/justrdp-tokio/tests/fixtures/freerdp_redirector/`의 README에 있습니다 |
| `JUSTRDP_XRDP_ADDR` | xrdp 주소. WSL IP가 WSL을 재시작할 때마다 바뀝니다 |
| `JUSTRDP_STANDARD_SECURITY_SERVER` | Standard RDP Security 테스트 |
| `JUSTRDP_REDIRECTOR` | Server Redirection 테스트가 접속할 서버의 `주소:포트`. 서버는 저장소의 `crates/justrdp-tokio/tests/fixtures/freerdp_redirector/`에 있고, 실행 방법은 그 폴더의 README에 있습니다 |
| `JUSTRDP_REDIRECTOR_LOG` | 그 서버가 두 번째 연결의 내용을 적는 `target.log`의 경로 |
| `JUSTRDP_GNOME_SERVER` | GNOME 원격 로그인(시스템 모드) 테스트가 접속할 서버의 주소. 포트는 3389 |
| `JUSTRDP_GNOME_LOGIN_USER`, `JUSTRDP_GNOME_LOGIN_PASSWORD` | 첫 연결에 쓰는 원격 로그인 자체의 계정 |
| `JUSTRDP_GNOME_PASSWORD` | 로그인 화면에 입력하는 데스크톱 계정의 비밀번호. 영문 소문자와 숫자만 됩니다 |
| `JUSTRDP_WRITE_CONNECT_FIXTURES` | 연결 fixture를 의도적으로 다시 쓸 때만 |

나머지 `JUSTRDP_*_CAPTURE_*` 변수는 corpus를 캡처하는 도구용입니다. `rg JUSTRDP_ crates/justrdp-tokio/src`로 전체 목록을 볼 수 있습니다.

### 두 번째 클라이언트: WSL의 FreeRDP

"VM이 X를 보내지 않는다"고 기록하기 전에 FreeRDP로 같은 VM에 붙어서 확인합니다. #305에서 그런 기록 두 개가 이 확인으로 뒤집혔습니다.

- WSL `Ubuntu-24.04`, WSLg(창 표시)
- `apt-get install -y freerdp3-x11` (`xfreerdp3`), 입력을 자동화하려면 `xdotool`, 화면을 캡처하려면 `x11-apps`(`xwd`)
- 오디오 입력 probe는 WSL `~/audin`에 있는데, 저장소 밖이라 새 컴퓨터에서는 다시 만들어야 합니다
- Git Bash에서 WSL 명령에 `/mnt/...` 경로를 넘길 때는 `MSYS_NO_PATHCONV=1`을 붙입니다. 붙이지 않으면 경로가 Windows 경로로 바뀝니다

## 3. 작업 방식 도구 (`/thegraph` run)

저장소 밖에 있어서 따로 옮겨야 합니다.

| 필요한 것 | 어디에 |
|---|---|
| skill 모음 (thegraph, thegraph-herdr, check-it, read-it, make-it, ask-it, sweep, lens, comment-it 등) | `kihyun1998/skills` 저장소를 clone하고, `~/.claude/skills/` 아래에 각 skill을 링크합니다 |
| herdr와 `hc` | `/thegraph-herdr`가 worker 터미널을 띄우는 데 씁니다. 유지보수자 PC는 `hc` 0.1.23입니다. 세션을 herdr 안에서 시작해야 합니다 |
| Codex CLI (선택) | check-it의 spec-rules, bug, comment-it 리뷰가 기본으로 씁니다. 없으면 Claude로 대신 돌립니다 |
| Claude Code의 사용자 설정과 프로젝트 memory | `~/.claude/CLAUDE.md`와 `~/.claude/projects/<프로젝트>/memory/`. 작업 규칙(커밋에 AI 표기 금지, merge 방식 등)과 VM 접속 정보가 여기 있습니다 |

이 저장소 안에서 run이 읽는 것은 `docs/agents/`에 있습니다(`thegraph.md`, `lessons.md`, `issue-tracker.md`, `triage-labels.md`).

## 4. 함께 쓰는 저장소 (필요할 때만)

- `penterm`: justrdp를 쓰는 데스크톱 호스트입니다. epic #685처럼 호스트 쪽 코드를 확인할 때 필요합니다.
- `kihyun1998/sspi-rs`, `kihyun1998/IronRDP`: 상위 저장소에 수정을 보낼 때 쓰는 fork입니다(ADR-0004).

## 5. 컴퓨터를 옮기기 전에

진행 중인 `/thegraph-herdr` run은 그 컴퓨터의 임시 폴더(run sheet, 보고서)와 `hc` worker 터미널에 묶여 있습니다. run을 끝내고 push까지 한 다음 옮기면, 다음 작업은 GitHub의 issue와 저장소만으로 이어 갈 수 있습니다.
