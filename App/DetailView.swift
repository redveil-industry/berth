import BerthCore
import SwiftUI

/// "Why is this port open?": what it is, how far it reaches, who holds it, and what to do.
struct DetailView: View {
    let entry: PortEntry
    let close: () -> Void
    @Environment(Monitor.self) private var monitor
    @Environment(\.colorScheme) private var scheme
    @State private var confirming: Killer.Target?
    @State private var forceOffer: Killer.Target?
    @State private var outcome: String?
    @State private var busy = false

    private var p: Palette { .of(scheme) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                header
                if entry.status == .free {
                    section("Status") { Text(verbatim: "Nothing is listening on port \(entry.port). It's free to use.") }
                    if let i = entry.info { section("Usually") { Text("\(i.name): \(i.purpose)") } }
                } else {
                    section("What it is") {
                        Text(entry.info?.purpose ?? "Berth doesn't recognize this service. It won't guess. Use the process details below to identify it.")
                    }
                    reachSection
                    holderSection
                    if entry.kind != .connection { riskSection }
                    if let advice = entry.info?.advice, entry.kind != .connection {
                        section("What to do") { Text(advice) }
                    }
                    actions
                }
            }
            .padding(18)
            .font(.system(size: 12))
            .textSelection(.enabled)
        }
        .background(p.surface)
        .confirmationDialog("Stop this process?", isPresented: .init(get: { confirming != nil }, set: { if !$0 { confirming = nil } }),
                            presenting: confirming) { t in
            Button("Stop \(entry.process ?? "process") (SIGTERM)", role: .destructive) { run(t, force: false) }
        } message: { t in
            Text(confirmText(t))
        }
        .alert("Still running", isPresented: .init(get: { forceOffer != nil }, set: { if !$0 { forceOffer = nil } }), presenting: forceOffer) { t in
            Button("Force Quit (SIGKILL)", role: .destructive) { run(t, force: true) }
            Button("Cancel", role: .cancel) {}
        } message: { t in
            Text(verbatim: "PID \(t.pid) didn't exit within 3 seconds. Force quitting skips its cleanup and can lose unsaved data.")
        }
    }

    private var header: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: entry.kind == .connection ? "Connection from port \(entry.port)" : "Why is port \(entry.port) open?")
                    .font(.system(size: 15, weight: .semibold))
                HStack(spacing: 6) {
                    Text(entry.serviceName).foregroundStyle(p.secondary)
                    if entry.kind != .connection && entry.status != .free { VerdictTag(verdict: entry.verdict) }
                }
            }
            Spacer()
            Button(action: close) { Image(systemName: "xmark") }.buttonStyle(.plain).foregroundStyle(p.secondary)
        }
    }

    private var reachSection: some View {
        section("How far it reaches") {
            Label(entry.reach.label, systemImage: entry.reach.symbol).font(.system(size: 12, weight: .medium))
            Text(entry.reach.explanation).foregroundStyle(p.secondary)
            if entry.reach >= .network, let fw = monitor.firewallOn {
                Text(fw ? "The macOS firewall is on. It may still block incoming connections for this app, depending on its per-app setting."
                        : "The macOS firewall is off. Nothing on this Mac blocks incoming connections.")
                    .foregroundStyle(fw ? p.secondary : Level.medium.color)
            }
            mono(entry.binds.map { "\($0 == "*" ? "*" : $0):\(entry.port)" }.joined(separator: "\n"))
        }
    }

    private var holderSection: some View {
        section("Who holds it") {
            if let c = entry.container {
                row("Container", c)
                if let cp = entry.containerPort { row("Container port", "\(cp)/\(entry.proto.rawValue)") }
            }
            if let name = entry.process { row("Process", entry.pid.map { "\(name) (PID \($0))" } ?? name) }
            if entry.pids.count > 1 { row("Also", entry.pids.dropFirst().map(String.init).joined(separator: ", ")) }
            if let u = entry.proc?.user ?? entry.proc.map({ "uid \($0.uid)" }) { row("User", u) }
            if let s = entry.signature {
                row("Signature", s.label).foregroundStyle(s == .unsigned || s == .adhoc ? Level.medium.color : p.text)
            }
            if let r = entry.remoteHost { row("Remote", "\(r):\(entry.remotePort.map(String.init) ?? "*")") }
            if let st = entry.state { row("State", st) }
            if entry.rx + entry.tx > 0 {
                row("Traffic", "↓ \(entry.rx.formatted(.byteCount(style: .binary)))  ↑ \(entry.tx.formatted(.byteCount(style: .binary)))")
            }
            if let path = entry.proc?.path {
                mono(path)
                Button("Reveal in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)]) }
                    .buttonStyle(.link).font(.system(size: 11))
            }
        }
    }

    private var riskSection: some View {
        section("Risk") {
            HStack {
                RiskBar(score: entry.score, level: entry.level, palette: p)
                Text(entry.level.key.capitalized).foregroundStyle(entry.level.color).font(.system(size: 12, weight: .medium))
            }
            Text(entry.verdictMessage).foregroundStyle(p.secondary)
        }
    }

    @ViewBuilder private var actions: some View {
        if let t = monitor.target(for: entry), entry.container == nil {
            VStack(alignment: .leading, spacing: 6) {
                Button(role: .destructive) { confirming = t } label: {
                    Label(busy ? "Stopping…" : "Stop Process…", systemImage: "stop.circle")
                }
                .disabled(busy)
                if t.uid != Int(getuid()) {
                    Text(monitor.isAdminMember ? "Owned by another user. macOS will ask for an administrator password."
                                               : "Owned by another user. Your account can't authorize this.")
                        .font(.system(size: 11)).foregroundStyle(p.secondary)
                }
            }
        } else if entry.container != nil {
            Text("Held for a container. Stop it with `docker stop` / `podman stop` rather than killing the proxy.")
                .font(.system(size: 11)).foregroundStyle(p.secondary)
        }
        if let outcome { Text(outcome).font(.system(size: 11)).foregroundStyle(p.secondary) }
    }

    private func confirmText(_ t: Killer.Target) -> String {
        let path = entry.proc?.path ?? entry.process ?? "?"
        let owner = entry.proc?.user ?? "uid \(t.uid)"
        return "PID \(t.pid), owned by \(owner)\n\(path)\n\nIt is holding port \(t.port)/\(t.proto.rawValue). Berth re-checks that the same process still holds the port before sending SIGTERM."
    }

    private func run(_ t: Killer.Target, force: Bool) {
        busy = true; outcome = nil
        Task {
            let r = await monitor.stop(t, force: force)
            busy = false
            switch r {
            case .stopped: outcome = "Stopped PID \(t.pid)."
            case .stillRunning: forceOffer = force ? nil : t; if force { outcome = "PID \(t.pid) survived SIGKILL." }
            case .cancelled: outcome = "Cancelled."
            case .failed(let m): outcome = m
            }
        }
    }

    private func section(_ title: String, @ViewBuilder _ content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title.uppercased()).font(.system(size: 10, weight: .semibold)).tracking(0.6).foregroundStyle(p.tertiary)
            content()
        }
    }

    private func row(_ k: String, _ v: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(k).foregroundStyle(p.secondary).frame(width: 96, alignment: .leading)
            Text(v)
        }
    }

    private func mono(_ s: String) -> some View {
        Text(s).font(.system(size: 11, design: .monospaced)).foregroundStyle(p.secondary)
            .padding(8).frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 6).fill(p.raised))
    }
}

struct VerdictTag: View {
    let verdict: Verdict
    var body: some View {
        let (label, color): (String, Color) = switch verdict {
        case .ok: ("OK", Color(hex: 0x3DD68C))
        case .expected: ("Expected", Color(hex: 0x4FB3FF))
        case .review: ("Review", Level.medium.color)
        case .close: ("Should close", Level.high.color)
        }
        Text(label).font(.system(size: 10, weight: .semibold))
            .padding(.horizontal, 6).padding(.vertical, 1)
            .foregroundStyle(color).background(Capsule().fill(color.opacity(0.14)))
    }
}
