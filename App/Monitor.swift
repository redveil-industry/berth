import AppKit
import BerthCore
import Observation
import UserNotifications

enum Keys {
    static let portSpec = "portSpec", interval = "interval", showConnections = "showConnections"
    static let alertExposed = "alertExposed", theme = "theme"
}

struct ActivityEvent: Identifiable, Hashable {
    let id = UUID()
    let date: Date
    let opened: Bool
    let entry: PortEntry
}

enum StopOutcome: Equatable {
    case stopped, stillRunning, cancelled, failed(String)
}

/// Drives the refresh loop, owns the current snapshot and the activity log, and runs the kill flow.
@MainActor @Observable
final class Monitor {
    let kb: KnowledgeBase
    let isRoot = Privileges.isRoot
    let isAdminMember = Privileges.isAdminMember
    private(set) var entries: [PortEntry] = []
    private(set) var events: [ActivityEvent] = []
    private(set) var error: String?
    private(set) var lastRefresh: Date?
    private(set) var firewallOn: Bool?
    private(set) var source: MacCollector.Source?
    private(set) var hiddenProcesses = 0

    @ObservationIgnored private let collector: MacCollector
    @ObservationIgnored private var hasBaseline = false
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private var ticks = 0

    init() {
        // Bundled at build time (project.yml resources); a missing or broken copy is a build defect, not a runtime state.
        let url = Bundle.main.url(forResource: "ports", withExtension: "json")!
        kb = try! KnowledgeBase.load(Data(contentsOf: url))
        collector = MacCollector(kb: kb)
        UserDefaults.standard.register(defaults: [
            Keys.portSpec: PortSpec.format(kb.common), Keys.interval: 2.0, Keys.showConnections: false,
            Keys.alertExposed: true, Keys.theme: "system",
        ])
    }

    var configuredPorts: [Int] {
        (try? PortSpec.parse(UserDefaults.standard.string(forKey: Keys.portSpec) ?? "")) ?? kb.common
    }

    var exposed: [PortEntry] { SnapshotBuilder.exposed(entries) }

    /// The view misses other users' sockets (libproc fallback without root): every "all clear" must say so.
    var isIncomplete: Bool { source == .perProcess && hiddenProcesses > 0 }

    func start() {
        guard task == nil else { return }
        if UserDefaults.standard.bool(forKey: Keys.alertExposed) {
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
        task = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.refresh()
                try? await Task.sleep(for: .seconds(max(UserDefaults.standard.double(forKey: Keys.interval), 1)))
            }
        }
    }

    func refresh() async {
        let options = BuildOptions(configuredPorts: configuredPorts,
                                   includeConnections: UserDefaults.standard.bool(forKey: Keys.showConnections))
        let collector = collector
        let result = await Task.detached(priority: .utility) { collector.collect(options: options) }.value
        if ticks % 15 == 0 { firewallOn = await Task.detached(priority: .utility) { Privileges.firewallEnabled() }.value }
        ticks += 1
        error = result.error
        guard result.error == nil else { return }
        source = result.source
        hiddenProcesses = result.hiddenProcesses
        lastRefresh = Date()
        guard result.entries != entries else { return } // republish only on change
        record(old: entries, new: result.entries)
        entries = result.entries
    }

    // MARK: Activity + alerts (baseline at launch, then log everything, notify only on new exposure)

    private func record(old: [PortEntry], new: [PortEntry]) {
        let listening = { (e: [PortEntry]) in Dictionary(e.filter(\.isListening).map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a }) }
        let before = listening(old), after = listening(new)
        guard hasBaseline else { hasBaseline = true; return }
        let now = Date()
        let opened = after.filter { before[$0.key] == nil }.values.sorted { $0.port < $1.port }
        let closed = before.filter { after[$0.key] == nil }.values.sorted { $0.port < $1.port }
        events.insert(contentsOf: (opened.map { ActivityEvent(date: now, opened: true, entry: $0) }
                                   + closed.map { ActivityEvent(date: now, opened: false, entry: $0) }), at: 0)
        if events.count > 500 { events.removeLast(events.count - 500) }
        if UserDefaults.standard.bool(forKey: Keys.alertExposed) {
            for e in opened where e.reach >= .network { notify(e) }
        }
    }

    private func notify(_ e: PortEntry) {
        let c = UNMutableNotificationContent()
        c.title = "Port \(e.port)/\(e.proto.rawValue) is reachable from other machines"
        c.body = [e.container ?? e.process, e.reach.label, e.info?.name ?? "Unknown service"].compactMap { $0 }.joined(separator: " · ")
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: e.id + "\(Date().timeIntervalSince1970)", content: c, trigger: nil))
    }

    // MARK: Kill flow (ARCHITECTURE §4)

    func target(for e: PortEntry) -> Killer.Target? {
        guard e.kind != .connection, let proc = e.proc, proc.pid > 1, proc.pid != getpid() else { return nil }
        return Killer.Target(pid: proc.pid, startTime: proc.startTime, port: e.port, proto: e.proto, uid: proc.uid)
    }

    func stop(_ t: Killer.Target, force: Bool) async -> StopOutcome {
        let fresh = await Task.detached(priority: .userInitiated) { MacCollector.sockets()?.rows }.value ?? []
        do {
            try Killer.reverify(t, rows: fresh)
            if t.uid == Int(getuid()) {
                do { try Killer.signal(t, force: force) } catch Killer.Failure.needsAdmin {
                    if let o = elevate(t, force: force) { return o }
                }
            } else if let o = elevate(t, force: force) { return o }
        } catch {
            return .failed(error.localizedDescription)
        }
        let exited = await Killer.waitForExit(t)
        await refresh()
        return exited ? .stopped : .stillRunning
    }

    /// Returns an outcome only on cancel/failure. The system shows its own authorization dialog.
    private func elevate(_ t: Killer.Target, force: Bool) -> StopOutcome? {
        var err: NSDictionary?
        NSAppleScript(source: Killer.elevatedScript(t, force: force))?.executeAndReturnError(&err)
        guard let err else { return nil }
        if (err[NSAppleScript.errorNumber] as? Int) == -128 { return .cancelled }
        return .failed(err[NSAppleScript.errorMessage] as? String ?? "Elevation failed.")
    }
}
