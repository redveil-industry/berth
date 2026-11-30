# Berth app icon

![Lint preview: default, dark, clear, tinted, and sizes down to 29 pt](preview.png)

**The idea:** a shield (security) holding an Ethernet jack (the port). It says "port security" as one silhouette, and the shield alone still reads at 16 pt.

The source is [`AppIcon.icon`](AppIcon.icon), an Icon Composer document that the Xcode target builds directly (`project.yml` lists it as a source; `ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon`). `actool` compiles the Liquid Glass renditions into `Assets.car` and back-generates a flattened `AppIcon.icns` for macOS 15.

## Design decisions
| Decision | Why |
|---|---|
| Near-black plate, teal shield | Matches the app's theme and accent (`#4FD1C5`). Network tools crowd the blue family, so teal stands out. |
| Port body is the only glass layer | One depth plane. Glass makes the jack read as recessed into the shield. |
| Port drawn as plain `<rect rx>` shapes, pins as their own layer | Keeps the SVG simple. Cutouts are replaced by a teal pins layer on top. |
| **Groups listed front → back in `icon.json`** | Icon Composer orders groups and layers like a layers panel, top first. Listing the shield first hid the port completely in the compiled icon. Verified by rendering the built `.icns`. |

| Layer | Default | Dark | Tinted (mono) |
|---|---|---|---|
| Plate | `#1E2429` → `#0B0D0F` | `#15191D` → `#050607` | system |
| Shield | `#4FD1C5` | `#5EE0D3` | white |
| Port (glass) | `#0E1114` | `#07090B` | `#404040` |
| Pins | `#4FD1C5` | `#5EE0D3` | white |

## Icon Composer setup card
```
File: AppIcon.icon          Platforms: macOS (squares)
Background: Gradient #1E2429 → #0B0D0F (top → bottom); dark: #15191D → #050607
Groups (front→back, as stored):
  G1 Port:   pins.svg (flat) + port.svg (glass) | Shadow Neutral 50%
  G2 Shield: shield.svg (flat)                   | Shadow Neutral 50%
Mono:   silhouette = shield + jack; check clear light/dark and tinted in Icon Composer
```

## Check it
```bash
cd design/icon && python3 tools/icon_lab.py lint --layers AppIcon.icon/Assets/shield.svg AppIcon.icon/Assets/port.svg AppIcon.icon/Assets/pins.svg --bg "#1E2429" --bg2 "#0B0D0F"
```
Lint passes (contrast 5.49:1). The two `pins.svg` warnings are expected: it's a detail layer inside the port, not a standalone glyph. After `make app`, check the compiled result with `iconutil -c iconset build/Build/Products/Release/Berth.app/Contents/Resources/AppIcon.icns`.
