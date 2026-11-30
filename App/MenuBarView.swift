import BerthCore
import SwiftUI

struct MenuBarView: View {
    @Environment(Monitor.self) private var monitor
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Berth").font(.headline)
                Spacer()
                Text("\(monitor.exposed.count) exposed").foregroundStyle(.secondary)
            }
            if monitor.isIncomplete {
                Label("Partial view: \(monitor.hiddenProcesses) processes not inspectable", systemImage: "eye.slash")
                    .font(.caption).foregroundStyle(Level.medium.color)
            }
            Divider()
            if monitor.exposed.isEmpty {
                Text(monitor.isIncomplete ? "None found among visible processes." : "Nothing is reachable from other machines.")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(monitor.exposed.prefix(6)) { e in
                    HStack(spacing: 8) {
                        Circle().fill(e.level.color).frame(width: 7, height: 7)
                        Text(verbatim: "\(e.port)").font(.system(.body, design: .monospaced)).frame(width: 52, alignment: .leading)
                        Text(e.container ?? e.process ?? "?").lineLimit(1)
                        Spacer()
                        Text(e.info?.name ?? "Unknown").foregroundStyle(.secondary).lineLimit(1)
                    }.font(.system(size: 12))
                }
            }
            Divider()
            HStack {
                Button("Open Berth") { openWindow(id: "main"); NSApp.activate() }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
            }
        }
        .padding(14)
        .frame(width: 320)
    }
}
