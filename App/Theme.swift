import AppKit
import BerthCore
import SwiftUI

enum AppTheme: String, CaseIterable, Identifiable {
    case system, dark, light
    var id: String { rawValue }
    var label: String { rawValue.capitalized }
    var appearance: NSAppearance? {
        switch self {
        case .system: nil
        case .dark: NSAppearance(named: .darkAqua)
        case .light: NSAppearance(named: .aqua)
        }
    }
}

struct Palette {
    let bg, surface, raised, border, text, secondary, tertiary, accent: Color

    static func of(_ scheme: ColorScheme) -> Palette {
        scheme == .dark
            ? Palette(bg: Color(hex: 0x0A0A0B), surface: Color(hex: 0x121214), raised: Color(hex: 0x1A1A1D),
                      border: .white.opacity(0.07), text: Color(hex: 0xEDEDEF), secondary: Color(hex: 0x8B8B93),
                      tertiary: Color(hex: 0x5C5C63), accent: Color(hex: 0x4FD1C5))
            : Palette(bg: Color(hex: 0xFAFAF9), surface: .white, raised: Color(hex: 0xF1F1EF),
                      border: .black.opacity(0.08), text: Color(hex: 0x141416), secondary: Color(hex: 0x6B6B72),
                      tertiary: Color(hex: 0xA0A0A6), accent: Color(hex: 0x0F9E92))
    }
}

extension Color {
    init(hex: UInt32) {
        self.init(red: Double(hex >> 16 & 0xFF) / 255, green: Double(hex >> 8 & 0xFF) / 255, blue: Double(hex & 0xFF) / 255)
    }
}

extension Level {
    var color: Color {
        switch self {
        case .high: Color(hex: 0xF2555A)
        case .medium: Color(hex: 0xF0A63A)
        case .low: Color(hex: 0x7AA2F7)
        case .info: .gray
        }
    }
}

extension BerthCore.Status {
    var color: Color {
        switch self {
        case .free: Color(hex: 0x3DD68C)
        case .occupied: Color(hex: 0x4FB3FF)
        case .system: Color(hex: 0xA78BFA)
        }
    }
    var label: String { rawValue.capitalized }
}

extension Reach {
    var symbol: String {
        switch self {
        case .local: "laptopcomputer"
        case .network: "wifi"
        case .public: "globe"
        case .all: "dot.radiowaves.left.and.right"
        }
    }
    var explanation: String {
        switch self {
        case .local: "Only programs on this Mac can connect."
        case .network: "Devices on your local network or VPN (tailnet) can connect."
        case .public: "Bound to a public address. Reachable from the internet unless a firewall blocks it."
        case .all: "Listening on every interface. Any network this Mac joins (home, office, café Wi-Fi) can reach it."
        }
    }
}

/// Crossfades the whole window, native chrome included, by snapshotting it before the appearance flips.
@MainActor
enum ThemeTransition {
    static func apply(_ theme: AppTheme, animated: Bool) {
        guard animated else { NSApp.appearance = theme.appearance; return }
        var overlays: [NSImageView] = []
        for window in NSApp.windows where window.isVisible {
            guard let frame = window.contentView?.superview,
                  let rep = frame.bitmapImageRepForCachingDisplay(in: frame.bounds) else { continue }
            frame.cacheDisplay(in: frame.bounds, to: rep)
            let image = NSImage(size: frame.bounds.size)
            image.addRepresentation(rep)
            let overlay = NSImageView(frame: frame.bounds)
            overlay.image = image
            overlay.imageScaling = .scaleAxesIndependently
            overlay.autoresizingMask = [.width, .height]
            frame.addSubview(overlay, positioned: .above, relativeTo: nil)
            overlays.append(overlay)
        }
        NSApp.appearance = theme.appearance
        NSAnimationContext.runAnimationGroup { ctx in
            ctx.duration = 0.35
            ctx.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
            overlays.forEach { $0.animator().alphaValue = 0 }
        } completionHandler: {
            MainActor.assumeIsolated { overlays.forEach { $0.removeFromSuperview() } }
        }
    }
}

/// Lets the user drag the frameless window from any empty background.
struct WindowChrome: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        let v = NSView()
        DispatchQueue.main.async {
            guard let w = v.window else { return }
            w.titlebarAppearsTransparent = true
            w.isMovableByWindowBackground = true
        }
        return v
    }
    func updateNSView(_ nsView: NSView, context: Context) {}
}
