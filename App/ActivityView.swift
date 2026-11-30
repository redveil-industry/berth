import BerthCore
import SwiftUI

/// Chronological log of ports opening and closing since launch (the launch state is the baseline).
struct ActivityView: View {
    @Environment(Monitor.self) private var monitor
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let p = Palette.of(scheme)
        if monitor.events.isEmpty {
            ContentUnavailableView("No changes yet", systemImage: "waveform.path.ecg",
                                   description: Text("Ports open at launch are the baseline. New and closed listeners appear here as they happen."))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            List(monitor.events) { ev in
                HStack(spacing: 10) {
                    Image(systemName: ev.opened ? "arrow.up.right.circle.fill" : "xmark.circle")
                        .foregroundStyle(ev.opened ? (ev.entry.reach >= .network ? Level.medium.color : p.accent) : p.tertiary)
                    Text(ev.date.formatted(date: .omitted, time: .standard)).font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(p.secondary)
                    Text(verbatim: "\(ev.entry.port)/\(ev.entry.proto.rawValue)").font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .frame(width: 84, alignment: .leading)
                    Text(ev.opened ? "opened" : "closed").foregroundStyle(p.secondary).frame(width: 52, alignment: .leading)
                    Text(ev.entry.container ?? ev.entry.process ?? "?").lineLimit(1)
                    Spacer()
                    if ev.opened { Label(ev.entry.reach.label, systemImage: ev.entry.reach.symbol).foregroundStyle(p.secondary) }
                }
                .font(.system(size: 12))
                .listRowBackground(Color.clear)
            }
            .scrollContentBackground(.hidden)
        }
    }
}
