# Berth

Real-time port monitor for macOS, plus a terminal version for Linux servers over SSH. For every open port it answers three questions: **who holds it, how far it reaches, and should it be open?**

![Berth main window](docs/screenshot.png)

## What it does, and doesn't do
**Does**
- Lists listening TCP/UDP ports, live: the ports you watch (including free ones), every running port, or only the ones other machines can reach (**Exposed**, riskiest first).
- Explains each port in a "Why is this port open?" panel:
  - **What:** the service and its purpose.
  - **Reach:** this machine, your network, a public address, or all interfaces, shown with the macOS firewall state.
  - **Who:** process, PID, user, path and code signature.
  - **Verdict:** a 0–100 risk score and a verdict (ok / expected / review / close) with concrete advice.
- Names Docker and Podman containers on published ports, instead of showing `com.docker.backend` or `OrbStack Helper`.
- Stops the process holding a port, after re-checking that it's still the same process. Processes owned by other users go through the macOS admin prompt.
- Logs ports as they open and close. Alerts when a port newly becomes reachable from other machines. Optionally shows outgoing connections.
- Terminal version (`berth`): live curses view, `list`, `exposed`, `audit` (CI-friendly exit codes), `why` and `kill`.

**Doesn't**
- **No blocking, firewall rules or DNS filtering.** Berth is read-only apart from stopping a process; it needs no entitlements and no network or system extensions.
- **Reach is the bind scope, not proven reachability.** "All interfaces" means the socket accepts connections on every interface. Your firewall or router may still block it.
- **No history across restarts.** The activity log lives in memory only.
- **No telemetry.** Nothing leaves the machine.

## Quick start
```bash
git clone https://github.com/redveil-industry/berth.git && cd berth

# macOS app
make app && open build/Build/Products/Release/Berth.app

# Terminal version: build the single-file CLI and copy it to a server
make dist && scp dist/berth server:~/.local/bin/berth
ssh server 'sudo ~/.local/bin/berth audit'
```

## Requirements and install
| Component | Requirement | Status |
|---|---|---|
| macOS app | macOS 15+ (deployment target), Apple silicon | Verified on macOS 27.2 (arm64). macOS 15/26 not run: assumed from the deployment target. |
| Building the app | Xcode 27.2 (Swift 6.4.2), XcodeGen | Verified (`xcodegen`, `xcodebuild`, Swift 6 strict concurrency, warnings as errors). |
| Terminal version | Python **3.8+**, stdlib only (curses optional) | Verified: 3.8.20 on Linux 7.2 aarch64 (OrbStack VM); 3.8 (uv), 3.9.6 (Apple) and 3.11.15 on macOS. x86_64 Linux not run. |
| Terminal version on macOS | **`/usr/bin/python3`** (Apple-signed) | pyenv and Homebrew Pythons get an empty socket table on macOS 27, and Berth exits 2 rather than reporting all-clear (see Troubleshooting). |
| Containers | `docker` or `podman` CLI with a running daemon | Verified with OrbStack (Docker 29.8.2). Podman: tested against fixtures only. |

## Usage: macOS app
| View | Shows |
|---|---|
| **Ports** | The ports you watch: occupied, system, or free. |
| **All** | Every listening port, plus outgoing connections when that setting is on. |
| **Exposed** | Only ports reachable from other machines, riskiest first. |
| **Activity** | Ports opened or closed since launch. The state at launch is the baseline. |

- **Filter chips:** All / Free / Occupied / System, each with a count.
- **Search:** a number matches ports by prefix; anything else matches process, container or service name.
- **Row click:** opens the "Why is this port open?" panel. Right-click a row to copy it.
- **Stop Process…** (in the panel): confirm, then SIGTERM. If the process is still alive after 3 s, Berth offers Force Quit (SIGKILL) as a separate step. Processes owned by another user trigger the macOS administrator prompt.
- **Menu bar item:** shows the count of medium- and high-risk exposed ports and the riskiest six.

**Settings** (stored in `UserDefaults` for bundle ID `industry.redveil.berth`; key names shown):

| Key | Default | Meaning |
|---|---|---|
| `portSpec` | the knowledge base's `common` list | Ports to watch, e.g. `3000-3005, 8080`. Commas or spaces; ranges are inclusive; at most 4096 ports. An invalid entry is rejected and the previous list kept. |
| `interval` | `2` | Refresh interval in seconds (1, 2 or 5). |
| `showConnections` | `false` | Also list the local port of every outgoing connection. |
| `alertExposed` | `true` | Notify when a port newly becomes reachable from other machines. |
| `theme` | `system` | `system`, `dark` or `light`, with a crossfade between them. |

## Usage: terminal version
```
berth                      # live view on a TTY, otherwise `list`
berth live [--interval 2]
berth list [--all] [--connections] [--ports SPEC] [--status free|occupied|system] [--search TEXT] [--json]
berth exposed [--json]
berth audit [--json] [--strict]
berth why PORT [--proto tcp|udp]
berth kill (PORT | --pid PID) [--force] [--yes]
```
- **Live view keys:**
  - `q` quit; `↑↓` / `j k` move
  - `/` search; `f` cycle the status filter
  - `a` switch between watched and all ports; `e` Exposed view; `c` toggle connections
  - `Enter` / `w` open "why"; `x` kill (asks y/N)
- **Environment variables:**
  - `BERTH_PORTS`: watched ports, same syntax as `--ports`.
  - `BERTH_KB`: path to an alternative `ports.json`.
  - `NO_COLOR`: disables colour.
- **Run with `sudo`** to see process names for other users' sockets. Without it, they show as `uid:N` and Berth prints a warning.

### Output and exit codes
Columns: `PORT PROTO STATUS REACH RISK PROCESS CONTAINER` (plus `REMOTE` with `--connections`). `--json` emits the full entries. Real output from Linux (OrbStack VM, root, with two test containers):
```
PORT   PROTO  STATUS  REACH    RISK       PROCESS  CONTAINER
6380   tcp    system  local    16 low     uid:0    berth-cache (redis:7-alpine)
8089   tcp    system  all      40 medium  uid:0    berth-web (nginx:alpine)
42519  tcp    system  public   40 medium  uid:0
43905  tcp    system  network  28 low     uid:0
```
`berth why 5000` on a Mac (real output, username redacted):
```
5000/tcp  AirPlay Receiver
Purpose:   Lets other devices stream audio/video to this Mac. Also why Flask can't bind 5000 here.
Reach:     All interfaces (binds: *)
Risk:      20 low   Status: system   Kind: listen
Verdict:   expected - Turn off System Settings › General › AirDrop & Handoff › AirPlay Receiver to free port 5000.
Process:   ControlCenter (708/<user>)
Path:      /System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter
```
- **Reach:** `local` (this machine) < `network` (private, link-local, ULA, CGNAT/Tailscale) < `public` (a specific public address) < `all` (wildcard bind).
- **Risk:** 0–100 = knowledge-base risk × reach factor, adjusted for code signature on macOS. Levels: high ≥ 60, medium ≥ 35, low ≥ 1, info 0.
- **Verdicts** (`audit`): `close` (remove the exposure), `review` (unknown or medium risk), `expected` (a known service doing its job) and `ok`.

| Exit | Meaning |
|---|---|
| 0 | Success. For `audit`: no `close` verdicts (no `close` or `review` with `--strict`). |
| 1 | `audit` found something to close (or to review, with `--strict`); a kill was refused or the process changed; a kill confirmation was declined. |
| 2 | Bad arguments or port list; no target for `kill`; the socket table couldn't be read (including an empty table on a live Mac). |
| 130 | Interrupted (Ctrl-C). |

## Architecture
```mermaid
flowchart LR
  subgraph App["macOS app (unprivileged)"]
    K["Kernel socket table<br/>sysctl pcblist_n, in-process"] --> SRC{"first non-empty"}
    N["netstat -anv"] --> SRC
    L["libproc per process<br/>own processes; counts hidden ones"] --> SRC
    SRC --> B["SnapshotBuilder<br/>reach · status · risk · verdict"]
    P["sysctl KERN_PROC + proc_pidpath<br/>+ code signature (cached)"] --> B
    D["docker / podman ps<br/>absolute paths, 2 s timeout"] --> B
    KB[("shared/ports.json")] --> B
    B --> M["Monitor (MainActor)<br/>diff → UI, activity log, alerts"]
    M --> UI["Window · menu bar"]
    UI -- "confirm" --> X["Killer: re-verify PID + start time + port<br/>→ SIGTERM, or admin prompt"]
  end
  subgraph CLI["berth (Linux over SSH; also macOS)"]
    PN["/proc/net/tcp,tcp6,udp,udp6"] --> PY["berth.py"]
    FD["/proc/*/fd → inode → PID"] --> PY
    D2["docker / podman ps"] --> PY
    KB2[("ports.json, embedded in dist/berth")] --> PY
  end
```
**Trust boundaries**
1. **Kernel data:** socket and process lists are unprivileged reads from the kernel.
2. **Container CLIs:** external binaries, run from absolute paths with no shell and a 2 s timeout.
3. **Elevation:** the only privilege transition is stopping another user's process, via the macOS admin prompt. Only integers are interpolated into it.

**Why three socket sources on macOS:** macOS 27.2 filters the kernel socket table per caller (details in `ARCHITECTURE.md` §2). In-process from the app it returns everything without root, but a spawned `netstat` is blank. When no full source works, the libproc fallback shows your own processes plus a "Limited view: N processes hidden" banner, so an empty result is never shown as all-clear.

| Module | Responsibility |
|---|---|
| `Core/Sources/BerthCore/Rules.swift` | The contract: reach, port-list parsing, risk, verdict, knowledge lookup, status (ARCHITECTURE §3). |
| `…/KernelPCB.swift` · `Parsers.swift` · `Libproc.swift` | The three macOS socket sources. Docker/Podman output parsing is in `Parsers.swift`. |
| `…/SnapshotBuilder.swift` | Aggregates sockets into entries, merges containers, adds free ports and connections, builds the Exposed list. |
| `…/Collectors.swift` | Running commands with a timeout, process lookup, code signatures, privilege and firewall detection, `MacCollector`, and `Killer` (the kill path). |
| `App/Monitor.swift` | Refresh loop, change detection, activity log, notifications, the stop flow. |
| `App/*View.swift`, `Theme.swift` | UI, palettes, theme crossfade, frameless window. |
| `cli/berth.py` | The terminal version: the same contract in Python 3.8. |
| `shared/ports.json` | Knowledge base: ~100 ports and ~25 processes with purpose, risk and advice. |
| `shared/fixtures/` | Golden test cases that both the Swift and Python test suites must pass. |

## Security posture
| Asset or action | Threat | Mitigation |
|---|---|---|
| Stopping a process | PID reuse kills the wrong process | Re-collect sockets first; the PID, its start time and the port must all still match. PID ≤ 1 and Berth itself are refused. SIGTERM first, SIGKILL only as a second explicit step. |
| Admin elevation | Shell injection | `do shell script "/bin/kill -N <int>"`: only integers are interpolated. |
| External binaries | Hijacked `PATH` | Absolute candidate paths only, no shell, 2 s timeout. |
| Empty socket table | False all-clear | Zero sockets on a live Mac is an error (CLI exit 2) or an incomplete view (app banner). |
| Advice | Wrong guidance | A static, versioned knowledge base. Unknown services are labelled unknown, never guessed. |
| Privacy | Leaking connection data | No network calls, no telemetry, no logs written to disk. |

The app is **not sandboxed**: running netstat and docker and signalling processes is impossible inside the App Sandbox. It uses the hardened runtime and is ad-hoc signed for local builds.

## Testing
```bash
make test        # Swift core (swift test) + Python suite
```
- **Swift** (`Core/Tests`, 19 tests):
  - Golden fixtures for reach, port lists, risk, lookup, status, verdict, netstat parsing and container merging.
  - The kernel socket parser, checked against byte records captured from a live system.
  - Live: the libproc fallback, process identity and code signature, and a full kill on a real listener (find → reject a stale start time → re-verify → SIGTERM → exit confirmed).
- **Python** (`cli/test_berth.py`, 13 tests): the same golden fixtures, `/proc/net` parsing, inode→PID mapping on a fake `/proc`, kill guards, and a bundle test (`dist/berth` runs without `shared/`).
- **Live checks (2026-11-28):**
  - The app on macOS 27.2 reads the full kernel table (59–65 listeners, root's included). OrbStack containers appear by name in both the app and the CLI.
  - `dist/berth` on Linux aarch64 with Python 3.8.20: list, audit, why, and kill of a real listener (`stopped pid 613`, port then free).

## Known limitations
- **Mac App Store:** not eligible, because the app isn't sandboxed (see Security posture).
- **Socket-table visibility depends on code signing in ways not fully understood.** An Apple Development–signed build saw an empty table, while ad-hoc worked. Re-check after any signing or notarization change.
- **Containers:** Berth uses the current Docker context. If it points at a stopped daemon (e.g. Docker Desktop while you run OrbStack), container names don't appear.
- **Container process owners on OrbStack Linux show as `uid:0`.** The owning processes live in a PID namespace the container can't see.
- **Noisy UDP:** macOS daemons with unrecognised UDP ports land in `review`.
- **netstat truncates IPv6 addresses.** Reach is classified by the first hextet, so those addresses still classify correctly.
- **No x86_64 Linux run yet.** Podman is tested against fixtures only.

## Troubleshooting
| Symptom | Cause | Fix |
|---|---|---|
| CLI on macOS: `netstat returned an empty socket table`, exit 2 | The Python interpreter isn't Apple-signed (pyenv, Homebrew) | Run `/usr/bin/python3 cli/berth.py …`. |
| App banner: "Limited view: N processes hidden" | The kernel table was filtered for this build of the app | Use an ad-hoc local build (`make app`), or run as root to see everything. |
| No container names | The Docker daemon is down, or the current context points at a stopped daemon | `docker context ls` and `docker context use <running one>`. |
| Linux shows `uid:N` instead of process names | Not root | `sudo berth …`. |
| Port shows "8,089" | Fixed: ports render verbatim since 2026-11-28 | Rebuild. |
| Stop Process fails with "process changed" | The PID exited or was reused between the confirmation and the kill | Expected safety behaviour. Re-select the row and try again. |

## Project layout
```
Berth/
├── App/                    SwiftUI app (views, Monitor, Theme)
├── Core/                   BerthCore Swift package
│   ├── Sources/BerthCore/  Rules, parsers, kernel/libproc sources, collectors, kill path
│   └── Tests/              Golden + live tests
├── cli/                    berth.py (terminal version) + test_berth.py
├── shared/                 ports.json knowledge base + golden fixtures
├── design/icon/            AppIcon.icon (Icon Composer) + icon README
├── docs/                   screenshot
├── scripts/bundle_cli.py   builds dist/berth with the knowledge base embedded
├── project.yml             XcodeGen spec
├── Makefile                app, run, test, dist, clean
├── ARCHITECTURE.md         binding contract (definitions, layouts, kill path)
├── LICENSE                 MIT
├── .github/workflows/      CI: Python suite (3.8 + 3.13) and Swift core tests
└── README.md
```

## Key design decisions
| Decision | Trade-off |
|---|---|
| SwiftUI app + Python CLI sharing one knowledge base and golden fixtures | Native weight on macOS and zero-install on servers, at the cost of logic duplicated in two languages. The shared fixtures stop them drifting apart. |
| Kernel table → netstat → libproc chain | Full visibility without root when possible, and an honest partial view when not. It relies on private record layouts, which were measured from live data and are covered by a test. |
| Admin prompt rather than a privileged helper | No Developer ID signing needed. Costs one password prompt per kill. |
| Integer-only risk formula | Swift and Python produce identical scores, which keeps the golden tests exact. |
| Container risk from the container port | 5433→5432 is judged as PostgreSQL, not as the proxy process. |
| Little Snitch ideas taken only where read-only | Explainer, new-exposure alerts after a baseline, code-signature identity, menu bar item and CLI. Blocking needs a Network Extension and is out of scope. |

## License
MIT. See [LICENSE](LICENSE).
