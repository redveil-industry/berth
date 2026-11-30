import BerthCore
import SwiftUI

@main
struct BerthApp: App {
    @State private var monitor = Monitor()

    var body: some Scene {
        Window("Berth", id: "main") {
            ContentView()
                .environment(monitor)
                .frame(minWidth: 860, minHeight: 480)
                .task { monitor.start() }
        }
        .windowStyle(.hiddenTitleBar)
        .windowToolbarStyle(.unified(showsTitle: false))
        .defaultSize(width: 1120, height: 680)

        Settings {
            SettingsView().environment(monitor)
        }

        MenuBarExtra {
            MenuBarView().environment(monitor)
        } label: {
            let n = monitor.exposed.filter { $0.level >= .medium }.count
            Image(systemName: n > 0 ? "exclamationmark.shield" : "shield")
            if n > 0 { Text("\(n)") }
        }
        .menuBarExtraStyle(.window)
    }
}
