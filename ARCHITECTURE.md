# Berth — Architecture (binding)

> The definitions in §3 are the contract. `shared/fixtures/expected.json` encodes them as golden cases. `swift test` and `python3 cli/test_berth.py` must both pass them. Change the definition here first, then the fixtures, then both implementations.

## 1. Components and data flow

```mermaid
flowchart LR
  subgraph macOS app
    KP[sysctl pcblist_n, in-process] --> P[KernelPCB / NetstatParser / LibprocSockets]
    NS[/usr/sbin/netstat -anv, fallback/] --> P
    K[sysctl KERN_PROC + proc_pidpath] --> ID[ProcessResolver]
    SC[SecStaticCode, cached per path] --> ID
    DK[docker ps / podman ps, every 5 s] --> CP[ContainerParser]
    P & ID & CP & KB[(ports.json)] --> SB[SnapshotBuilder]
    SB --> MON[Monitor @MainActor\ndiff → UI, events, notifications]
    MON --> UI[SwiftUI window · MenuBarExtra]
    UI -- confirm --> KILL[Killer: re-verify → SIGTERM / admin prompt]
  end
  subgraph Linux server, over SSH
    PN[/proc/net/tcp,tcp6,udp,udp6/] --> PY[berth.py]
    FD[/proc/*/fd socket inodes/] --> PY
    DK2[docker ps / podman ps] --> PY
    KB2[(ports.json, inlined in dist/berth)] --> PY
    PY --> TUI[curses live view · list · audit · why · kill]
  end
```

Trust boundaries: (1) process table and socket list come from the kernel via unprivileged reads; (2) container runtimes are external binaries, called with absolute paths, no shell, 2 s timeout; (3) the **only** privilege transition is the kill path, which crosses user → root through the system authorization dialog.

## 2. Platform collectors

| | macOS | Linux |
|---|---|---|
| Sockets | **Chain, first non-empty wins:** (1) in-process `sysctl net.inet.{tcp,udp}.pcblist_n` (`KernelPCB`); (2) `netstat -anv`; (3) libproc per-PID (`LibprocSockets`, own processes only unless root, reports a hidden-process count). | `/proc/net/{tcp,tcp6,udp,udp6}`. All sockets plus **uid**, but no PID. |
| PID | `xsocket_n.so_last_pid` / netstat `process:pid` / libproc | inode → PID by scanning `/proc/*/fd`. Own processes only unless root. |
| Name / path | `proc_pidpath` (full path; netstat truncates names at 16 chars) | `/proc/PID/exe`, `/proc/PID/comm` |
| uid | `kinfo_proc.kp_eproc.e_ucred.cr_uid` | `/proc/net/*` uid column |
| Start time (kill re-verify) | `kinfo_proc.p_starttime` | `/proc/PID/stat` field 22 |
| Signature | SecStaticCode: `apple` / `team:<ID>` / `adhoc` / `unsigned` | none (`null`) |

### macOS 27 socket-table visibility (measured 2026-11-28, macOS 27.2)
The kernel filters `pcblist_n` per caller. A filtered table has the header only, zero records. Measured outcomes:
| Caller | pcblist_n in-process | spawned netstat |
|---|---|---|
| Apple platform binaries (zsh, `/usr/bin/python3`, `swift` interpreter) | full | full |
| Berth.app (Xcode ad-hoc, bundle ID `industry.redveil.berth`, launched via LaunchServices) | **full (60 listeners, root's included)** | **empty** |
| Standalone ad-hoc / linker-signed CLI binaries, pyenv Python, SwiftPM test runner | empty | empty |
| Same bundle signed with an Apple Development identity | empty | — |
The policy behind this is **not understood**. Hence the chain and the rule: **zero sockets is never "all clear"**. Swift falls through to libproc and flags the view as incomplete. The Python CLI errors out (exit 2) and points to `/usr/bin/python3`.
`xinpcb_n` offsets (packed; measured from live dumps, not in the public SDK): fport 16, lport 18, vflag 44, faddr 48, laddr 64 (IPv4 = last 4 bytes). `xsocket_n`: uid 64, last_pid 68. `xtcpcb_n`: t_state 36. Records are 8-byte aligned.

### netstat row grammar
Split on whitespace. Tokens 0–4 are `proto recvq sendq local foreign`. TCP rows add a `state` token next; UDP rows don't. The next 4 tokens are `rxbytes txbytes rhiwat shiwat`. From there, take tokens up to and including the first token that matches `:\d+$`. Joined with single spaces, they are `name:pid`: split on the **last** `:`. Names can contain spaces and parentheses (`Brave Browser He:23081`). If no token matches, the PID is unknown.
Addresses are `host.port`: split on the **last** `.`. `*` means wildcard. `*.*` local means unbound: skip it. IPv6 may be truncated (`fd89:b8db:b81b::`). Rows with identical `(proto, local, foreign, pid)` are deduplicated.

## 3. Definitions (the contract)

### 3.1 Kinds
- **listen**: TCP `state == LISTEN`, or UDP with foreign `*` and local port > 0.
- **connection**: any other TCP row except `TIME_WAIT`/`CLOSED`, and any UDP row with a foreign host. Shown only when *Outgoing connections* is on (default off).
- **published**: a container-published port with no matching socket (Linux iptables DNAT with `userland-proxy=false`).

**Entries.** Listen sockets aggregate into one entry per `(port, proto)`. The entry's binds are the distinct local hosts; its PIDs are the distinct PIDs, sorted ascending; its **primary process** is the lowest PID's. Connection entries are one per socket row. Linux carries `uids` and `inodes` per entry instead of PIDs until PIDs are resolved.

### 3.2 Reach (bind scope, not proven reachability)
Normalize the host first: strip `[]` and any `%zone`, then lowercase.

| Host | Reach | Rank | Label |
|---|---|---|---|
| `127.0.0.0/8`, `::1`, `localhost` | `local` | 0 | This machine |
| `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `100.64/10` (CGNAT/Tailscale); IPv6 first hextet `fe80–febf` (link-local), `fc00–fdff` (ULA) | `network` | 1 | Your network |
| any other specific address | `public` | 2 | Public address |
| `*`, `0.0.0.0`, `::`, empty | `all` | 3 | All interfaces |

For IPv6, use only the first hextet, so truncated netstat addresses still classify. `::ffff:a.b.c.d` uses the IPv4 rule. An entry's reach is the **max rank** across its binds. The macOS firewall state is shown as context only.

### 3.3 Status (listen entries; the free check runs against the configured port list)
- **free**: configured port with no listening socket of any protocol.
- **system**: the owner is the OS. True if any of: `pid == 1`; uid known and `uid < SYSTEM_UID_MAX` (macOS 500, Linux 1000); the executable path starts with `/System/`, `/usr/libexec/`, `/usr/sbin/`, `/sbin/`, `/Library/Apple/`, `/usr/lib/systemd/`, `/lib/systemd/`; the knowledge-base process entry has `"system": true`.
- **occupied**: everything else.

### 3.4 Knowledge lookup
1. **Process entry**: `processes[name]` (case-insensitive) where `name` is the executable basename, or the netstat short name when no path is known. If the short name is exactly 16 chars (truncated), use a key prefix match: the first match in sorted key order. If the process entry has `ports[<port>]`, that sub-entry wins. If the process entry has `defer_to_port: true` (socket-activation holders such as launchd and systemd), a matching port entry (step 2) wins over it.
2. **Port entry**: `ports["<port>"]` whose `proto` is the row's proto or `both` (default `tcp`).
3. **None**: unknown. `base = 2`. Never invent a purpose.

### 3.5 Risk (integer, 0–100)
```
base   = info.risk (0–4) or 2 if unknown
factor = {local: 20, network: 70, public: 100, all: 100}[reach]
score  = base * 20 * factor / 100            # exact integer division
       + 15  if signature in {unsigned, adhoc} and reach >= network
       - 10  if signature == apple
score  = clamp(score, 0, 100)
level  = high ≥ 60 > medium ≥ 35 > low ≥ 1 > info
```

### 3.6 Verdict (audit), first match wins
1. reach `local` → **ok**: "Only reachable from this machine."
2. info `expected: true` → **expected**: info.advice
3. level `high` → **close**: info.advice, or "Bind it to 127.0.0.1 or block it in the firewall."
4. unknown → **review**: "Unknown service reachable from other machines. Identify it before trusting it."
5. level `medium` → **review**: info.advice
6. otherwise → **ok**

`berth audit` exits 1 if any verdict is `close` (with `--strict`, any `review` too). Otherwise it exits 0.

### 3.7 Exposed view
Listen and published entries with reach ≥ `network`, sorted by score descending, then port ascending.

### 3.8 Containers
Parse `docker ps --format '{{json .}}'` (`Ports`: `0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 127.0.0.1:9000-9001->9000-9001/tcp`). An old-style `:::8080` means `::`. Also parse `podman ps --format json` (`Ports[].host_ip/host_port/container_port/range/protocol`). A published port attaches to the listen entry with the same `(host_port, proto)` when the owner is a proxy process (`com.docker.backend`, `com.docker.vpnkit`, `vpnkit-bridge`, `docker-proxy`, `gvproxy`, `OrbStack Helper`, `rootlessport`, `conmon`) or has no PID. Otherwise it becomes a **published** entry. Display: `container-name (image)`.

### 3.9 Port list spec
`"3000-3005, 8080 9000"`: separators are commas and whitespace; `a-b` is inclusive with `a ≤ b`; ports run 1–65535; at most 4096 ports in total. Anything else is an error, and the previous list is kept.

## 4. Kill path (hand-reviewed)
1. Refuse `pid <= 1` and our own PID.
2. Re-collect sockets. The PID must still hold the port, and its start time must equal the one captured at confirmation. Otherwise abort with "process changed".
3. Same uid → `kill(pid, SIGTERM)`, then poll for up to 3 s. If the process is still alive, offer **Force quit** (`SIGKILL`) as a second explicit action.
4. Different uid → `NSAppleScript`: `do shell script "/bin/kill -TERM <int>" with administrator privileges`. Only `Int32` and the signal number are interpolated.
5. Linux CLI: `os.kill`. If that fails with EPERM, print the exact `sudo kill` command and do not escalate on our behalf.

## 5. Failure and degradation
| Dependency | Failure | Behaviour |
|---|---|---|
| Socket table (macOS) | kernel table and netstat filtered | libproc fallback. "Limited view: N processes hidden" banner, status bar "partial", menu bar "partial view". Exposed empty-state does not claim all-clear. |
| netstat / `/proc/net` | missing / unparsable / empty on a live Mac | Error banner (app) or exit 2 (CLI). Keep last snapshot, retry next tick. |
| proc_pidpath / `/proc/PID` | EPERM | Name falls back to the netstat short name or `uid:<n>`. Banner: "run as root for full attribution". |
| docker / podman | absent, daemon down, timeout | Silently skip. Container column empty. |
| SecStaticCode | slow | Runs async, cached; the UI shows "checking…" |

## 6. Deployment
- App: `make app` (XcodeGen + xcodebuild, ad-hoc "Sign to Run Locally"). Not sandboxed. Minimum macOS 15. **Re-check socket visibility after any signing change** (see the table in §2): an Apple Development signature measured empty.
- CLI: `make dist` → `dist/berth`, then `scp dist/berth host:~/.local/bin/`. Python 3.8+, no packages.
