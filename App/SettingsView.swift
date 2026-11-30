import BerthCore
import SwiftUI

struct SettingsView: View {
    @Environment(Monitor.self) private var monitor
    @AppStorage(Keys.portSpec) private var portSpec = ""
    @AppStorage(Keys.interval) private var interval = 2.0
    @AppStorage(Keys.showConnections) private var showConnections = false
    @AppStorage(Keys.alertExposed) private var alertExposed = true
    @AppStorage(Keys.theme) private var theme = "system"
    @State private var draft = ""
    @State private var specError: String?

    var body: some View {
        Form {
            Section("Ports to watch") {
                TextField("Ports", text: $draft, prompt: Text("3000-3005, 8080"), axis: .vertical)
                    .lineLimit(2...4)
                    .font(.system(.body, design: .monospaced))
                    .onSubmit(save)
                HStack {
                    if let specError { Text(specError).foregroundStyle(Level.high.color) }
                    else { Text("Ranges and single ports, separated by commas. Free ports show up as Free.").foregroundStyle(.secondary) }
                    Spacer()
                    Button("Defaults") { draft = PortSpec.format(monitor.kb.common); save() }
                    Button("Save", action: save).keyboardShortcut(.defaultAction)
                }.font(.caption)
            }
            Section("Monitoring") {
                Picker("Refresh every", selection: $interval) {
                    Text("1 second").tag(1.0); Text("2 seconds").tag(2.0); Text("5 seconds").tag(5.0)
                }
                Toggle("Show outgoing connections", isOn: $showConnections)
                Text("Also list the local port of every open connection, not just listening ports. Shown in the All view.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("Alert when a new port becomes reachable from other machines", isOn: $alertExposed)
            }
            Section("Appearance") {
                Picker("Theme", selection: $theme) {
                    ForEach(AppTheme.allCases) { Text($0.label).tag($0.rawValue) }
                }.pickerStyle(.segmented)
            }
        }
        .formStyle(.grouped)
        .frame(width: 480)
        .onAppear { draft = portSpec }
        .onChange(of: showConnections) { Task { await monitor.refresh() } }
    }

    private func save() {
        do {
            let ports = try PortSpec.parse(draft)
            guard !ports.isEmpty else { specError = "Add at least one port."; return }
            portSpec = PortSpec.format(ports)
            draft = portSpec
            specError = nil
            Task { await monitor.refresh() }
        } catch {
            specError = error.localizedDescription // previous list stays active (§3.9)
        }
    }
}
