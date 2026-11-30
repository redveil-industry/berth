import BerthCore
import SwiftUI

enum Scope: String, CaseIterable, Identifiable {
    case ports = "Ports", all = "All", exposed = "Exposed", activity = "Activity"
    var id: String { rawValue }
}

extension PortEntry {
    var serviceName: String {
        if kind == .connection, let h = remoteHost { return "→ \(h):\(remotePort.map(String.init) ?? "*")" }
        return info?.name ?? (status == .free ? "—" : "Unknown service")
    }
    var processLabel: String {
        if let c = container { return c }
        guard let p = process else { return status == .free ? "" : "—" }
        return pid.map { "\(p) · \($0)" } ?? p
    }
}

struct ContentView: View {
    @Environment(Monitor.self) private var monitor
    @Environment(\.colorScheme) private var scheme
    @AppStorage(Keys.theme) private var theme = "system"
    @AppStorage(Keys.showConnections) private var showConnections = false
    @State private var scope: Scope = .ports
    @State private var filter: BerthCore.Status?
    @State private var search = ""
    @State private var selection: PortEntry.ID?
    @State private var bannerDismissed = false
    @State private var sortOrder = [KeyPathComparator(\PortEntry.port)]

    private var palette: Palette { .of(scheme) }

    /// Rows before the status filter, so the chips can show counts.
    private var scoped: [PortEntry] {
        switch scope {
        case .ports:
            let watch = Set(monitor.configuredPorts)
            return monitor.entries.filter { $0.kind != .connection && watch.contains($0.port) }
        case .all: return monitor.entries.filter { $0.status != .free && ($0.kind != .connection || showConnections) }
        case .exposed: return monitor.exposed
        case .activity: return []
        }
    }

    private var rows: [PortEntry] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        let r = scoped.filter { e in
            (filter == nil || e.status == filter) && (q.isEmpty || (Int(q).map { String(e.port).hasPrefix(String($0)) }
                ?? [e.process, e.container, e.info?.name, e.remoteHost].contains { $0?.lowercased().contains(q) == true }))
        }
        return scope == .exposed ? r : r.sorted(using: sortOrder)
    }

    private var selected: PortEntry? { selection.flatMap { id in monitor.entries.first { $0.id == id } } }

    var body: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                banners
                if scope == .activity {
                    ActivityView()
                } else {
                    chips
                    table
                }
                statusBar
            }
            if let e = selected, scope != .activity {
                Rectangle().fill(palette.border).frame(width: 1)
                DetailView(entry: e) { selection = nil }
                    .frame(width: 360)
                    .transition(.move(edge: .trailing).combined(with: .opacity))
            }
        }
        .animation(.easeOut(duration: 0.18), value: selection)
        .foregroundStyle(palette.text)
        .background(palette.bg)
        .containerBackground(palette.bg, for: .window)
        .background(WindowChrome())
        .toolbar { toolbar }
        .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
        .searchable(text: $search, placement: .toolbar, prompt: "Port or process")
        .onAppear { ThemeTransition.apply(AppTheme(rawValue: theme) ?? .system, animated: false) }
        .onChange(of: theme) { _, new in ThemeTransition.apply(AppTheme(rawValue: new) ?? .system, animated: true) }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .navigation) {
            HStack(spacing: 6) {
                Image(systemName: "shield.lefthalf.filled").foregroundStyle(palette.accent)
                Text("Berth").font(.system(size: 13, weight: .semibold))
            }
            .padding(.horizontal, 6)
        }
        ToolbarItem(placement: .principal) {
            Picker("View", selection: $scope) {
                ForEach(Scope.allCases) { s in
                    if s == .exposed, !monitor.exposed.isEmpty { Text("Exposed \(monitor.exposed.count)").tag(s) }
                    else { Text(s.rawValue).tag(s) }
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 340)
        }
        ToolbarItemGroup(placement: .primaryAction) {
            Button {
                theme = scheme == .dark ? AppTheme.light.rawValue : AppTheme.dark.rawValue
            } label: { Image(systemName: scheme == .dark ? "sun.max" : "moon") }
                .help("Switch to \(scheme == .dark ? "light" : "dark") mode")
            SettingsLink { Image(systemName: "gearshape") }.help("Settings")
        }
    }

    @ViewBuilder private var banners: some View {
        if monitor.isIncomplete {
            Banner(icon: "eye.slash", tint: Level.medium.color, palette: palette,
                   text: "Limited view: macOS hid the system-wide socket table from Berth, so only your own processes are shown. \(monitor.hiddenProcesses) processes owned by other users or the system couldn't be inspected. Their ports may be open and aren't listed.",
                   dismiss: nil)
        }
        if !monitor.isRoot, !bannerDismissed {
            Banner(icon: "lock", tint: palette.secondary, palette: palette,
                   text: monitor.isAdminMember
                       ? "Running without administrator rights. Stopping processes owned by other users or the system will ask for your password."
                       : "This account isn't an administrator. Berth can't stop processes owned by other users or the system.",
                   dismiss: { bannerDismissed = true })
        }
        if let err = monitor.error {
            Banner(icon: "exclamationmark.triangle", tint: Level.high.color, palette: palette, text: err, dismiss: nil)
        }
    }

    private var chips: some View {
        let base = scoped
        return HStack(spacing: 6) {
            Chip(label: "All", count: base.count, tint: palette.accent, on: filter == nil, palette: palette) { filter = nil }
            ForEach(BerthCore.Status.allCases, id: \.self) { s in
                Chip(label: s.label, count: base.filter { $0.status == s }.count, tint: s.color, on: filter == s, palette: palette) {
                    filter = filter == s ? nil : s
                }
            }
            Spacer()
            if scope == .exposed {
                Text("Reachable from other machines, riskiest first")
                    .font(.system(size: 11)).foregroundStyle(palette.secondary)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 9)
    }

    private var table: some View {
        Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Port", value: \.port) { e in
                Text(verbatim: "\(e.port)").font(.system(size: 12, weight: .semibold, design: .monospaced))
            }.width(min: 56, ideal: 64, max: 80)
            TableColumn("Proto", value: \.proto.rawValue) { e in
                Text(e.status == .free ? "" : e.proto.rawValue.uppercased()).font(.system(size: 10, weight: .medium, design: .monospaced))
                    .foregroundStyle(palette.secondary)
            }.width(44)
            TableColumn("Status", value: \.status.rawValue) { e in StatusPill(status: e.status, kind: e.kind) }
                .width(min: 80, ideal: 92, max: 110)
            TableColumn("Reach", value: \.reach.rawValue) { e in
                if e.status != .free {
                    Label(e.reach.label, systemImage: e.reach.symbol).font(.system(size: 11))
                        .foregroundStyle(e.reach >= .network ? palette.text : palette.secondary)
                }
            }.width(min: 110, ideal: 124, max: 150)
            TableColumn("Risk", value: \.score) { e in
                if e.status != .free && e.kind != .connection { RiskBar(score: e.score, level: e.level, palette: palette) }
            }.width(min: 70, ideal: 84, max: 100)
            TableColumn("Service", value: \.serviceName) { e in
                Text(e.serviceName).font(.system(size: 12)).lineLimit(1)
                    .foregroundStyle(e.info == nil && e.kind != .connection ? palette.secondary : palette.text)
            }
            TableColumn("Process", value: \.sortName) { e in
                HStack(spacing: 5) {
                    if e.container != nil { Image(systemName: "shippingbox").foregroundStyle(palette.accent) }
                    Text(e.processLabel).lineLimit(1)
                }.font(.system(size: 12))
            }
        }
        .tableStyle(.inset(alternatesRowBackgrounds: false))
        .scrollContentBackground(.hidden)
        .contextMenu(forSelectionType: PortEntry.ID.self) { ids in
            if let id = ids.first, let e = monitor.entries.first(where: { $0.id == id }) {
                Button(String("Why is port \(e.port) open?")) { selection = id }
                Button(String("Copy “\(e.port)/\(e.proto.rawValue) \(e.processLabel)”")) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString("\(e.port)/\(e.proto.rawValue) \(e.processLabel)", forType: .string)
                }
            }
        }
        .overlay {
            if rows.isEmpty, monitor.lastRefresh != nil {
                ContentUnavailableView(scope == .exposed && !monitor.isIncomplete ? "Nothing reachable from other machines" : "No ports match",
                                       systemImage: scope == .exposed ? "checkmark.shield" : "magnifyingglass")
            }
        }
    }

    private var statusBar: some View {
        HStack(spacing: 14) {
            let listening = monitor.entries.filter(\.isListening).count
            Text("\(listening) listening · \(monitor.exposed.count) exposed")
            if let fw = monitor.firewallOn { Text("Firewall \(fw ? "on" : "off")").foregroundStyle(fw ? palette.secondary : Level.medium.color) }
            if monitor.source == .perProcess { Text("Source: per-process (partial)").foregroundStyle(Level.medium.color) }
            Spacer()
            if let t = monitor.lastRefresh { Text("Updated \(t.formatted(date: .omitted, time: .standard))") }
        }
        .font(.system(size: 11)).foregroundStyle(palette.secondary)
        .padding(.horizontal, 14).padding(.vertical, 7)
        .background(palette.surface)
        .overlay(alignment: .top) { Rectangle().fill(palette.border).frame(height: 1) }
    }
}

// MARK: - Small components

struct Banner: View {
    let icon: String, tint: Color, palette: Palette, text: String
    let dismiss: (() -> Void)?
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon).foregroundStyle(tint)
            Text(text).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            Spacer()
            if let dismiss { Button(action: dismiss) { Image(systemName: "xmark") }.buttonStyle(.plain).foregroundStyle(palette.secondary) }
        }
        .padding(.horizontal, 14).padding(.vertical, 9)
        .background(tint.opacity(0.08))
        .overlay(alignment: .bottom) { Rectangle().fill(palette.border).frame(height: 1) }
    }
}

struct Chip: View {
    let label: String, count: Int, tint: Color, on: Bool, palette: Palette
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Circle().fill(tint).frame(width: 6, height: 6)
                Text(label)
                Text("\(count)").foregroundStyle(palette.secondary).monospacedDigit()
            }
            .font(.system(size: 11, weight: .medium))
            .padding(.horizontal, 10).padding(.vertical, 4)
            .background(Capsule().fill(on ? tint.opacity(0.16) : palette.surface))
            .overlay(Capsule().stroke(on ? tint.opacity(0.5) : palette.border))
        }
        .buttonStyle(.plain)
    }
}

struct StatusPill: View {
    let status: BerthCore.Status, kind: Kind
    var body: some View {
        let label = kind == .connection ? "Outgoing" : kind == .published ? "Container" : status.label
        Text(label)
            .font(.system(size: 10, weight: .semibold))
            .padding(.horizontal, 7).padding(.vertical, 2)
            .foregroundStyle(status.color)
            .background(Capsule().fill(status.color.opacity(0.14)))
    }
}

struct RiskBar: View {
    let score: Int, level: Level, palette: Palette
    var body: some View {
        HStack(spacing: 6) {
            GeometryReader { g in
                ZStack(alignment: .leading) {
                    Capsule().fill(palette.raised)
                    Capsule().fill(level.color).frame(width: max(3, g.size.width * CGFloat(score) / 100))
                }
            }.frame(width: 36, height: 4)
            Text("\(score)").font(.system(size: 11, design: .monospaced)).foregroundStyle(level.color)
        }
    }
}
