#!/usr/bin/env python3
"""icon_lab.py — preview + lint app-icon layers against Apple HIG (Liquid Glass era).

Usage:
  icon_lab.py lint    --layers 01-bg.svg 02-glyph.svg [--platform ios|watch|vision|tv]
  icon_lab.py preview --layers 02-glyph.svg --bg "#0A84FF" [--bg2 "#5E5CE6"] -o sheet.png
  icon_lab.py export  --layers ... --bg ... -o out_dir   # flattened PNGs for Android/web/legacy

Layers are ordered back-to-front. Background can be a layer file OR --bg/--bg2 (gradient),
which mirrors Icon Composer (prefer defining the background there, not as an import).
Requires: pip install pillow cairosvg
"""
import argparse, io, json, logging, math, sys
from pathlib import Path

try:
    from PIL import Image, ImageDraw, ImageFilter, ImageOps, ImageChops
except ImportError:
    sys.exit("pip install pillow cairosvg")

log = logging.getLogger("icon_lab")
CANVAS = {"ios": (1024, 1024), "vision": (1024, 1024), "watch": (1088, 1088), "tv": (800, 480)}


def load_layer(path: str, size) -> Image.Image:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(p)
    if p.suffix.lower() == ".svg":
        import cairosvg
        png = cairosvg.svg2png(url=str(p), output_width=size[0], output_height=size[1])
        im = Image.open(io.BytesIO(png))
    else:
        im = Image.open(p)
    im = im.convert("RGBA")
    if im.size != size:
        log.warning("%s is %sx%s, expected %sx%s — resampled", p.name, *im.size, *size)
        im = im.resize(size, Image.LANCZOS)
    return im


def hex_rgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def background(size, c1, c2=None):
    w, h = size
    if not c2:
        return Image.new("RGBA", size, hex_rgb(c1) + (255,))
    a, b = hex_rgb(c1), hex_rgb(c2)
    grad = Image.new("RGBA", size)
    px = grad.load()
    for y in range(h):  # top→bottom, matches Icon Composer default direction
        t = y / (h - 1)
        col = tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3)) + (255,)
        for x in range(w):
            px[x, y] = col
    return grad


def mask(size, shape):
    """Approximate system mask. iOS/macOS: continuous-corner squircle (superellipse n≈5).
    watch/vision: circle. tv: rounded rect. Preview only — never ship pre-masked layers."""
    w, h = size
    ss = 4
    m = Image.new("L", (w * ss, h * ss), 0)
    d = ImageDraw.Draw(m)
    if shape == "circle":
        d.ellipse([0, 0, w * ss - 1, h * ss - 1], fill=255)
    elif shape == "tv":
        d.rounded_rectangle([0, 0, w * ss - 1, h * ss - 1], radius=int(0.12 * h * ss), fill=255)
    else:
        n, cx, cy, r = 5.0, w * ss / 2, h * ss / 2, w * ss / 2
        pts = []
        for i in range(720):
            t = 2 * math.pi * i / 720
            c, s = math.cos(t), math.sin(t)
            pts.append((cx + r * math.copysign(abs(c) ** (2 / n), c),
                        cy + r * math.copysign(abs(s) ** (2 / n), s)))
        d.polygon(pts, fill=255)
    return m.resize(size, Image.LANCZOS)


def composite(layers, bg_img):
    out = bg_img.copy()
    for L in layers:
        out = Image.alpha_composite(out, L)
    return out


def shape_for(platform):
    return {"watch": "circle", "vision": "circle", "tv": "tv"}.get(platform, "squircle")


def masked(img, platform):
    out = img.copy()
    out.putalpha(ImageChops.multiply(img.getchannel("A"), mask(img.size, shape_for(platform))))
    return out


def _count(binary_l):
    return binary_l.histogram()[255]


def lum(rgb):
    def ch(c):
        c /= 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = rgb[:3]
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def contrast(a, b):
    la, lb = sorted([lum(a), lum(b)], reverse=True)
    return (la + 0.05) / (lb + 0.05)


def mean_rgb(img, alpha_mask=None):
    st = img.convert("RGB").resize((64, 64))
    am = (alpha_mask or Image.new("L", img.size, 255)).resize((64, 64))
    flat = getattr(Image.Image, "get_flattened_data", Image.Image.getdata)
    px, al = list(flat(st)), list(flat(am))
    tot = sum(al) or 1
    return tuple(sum(p[i] * a for p, a in zip(px, al)) / tot for i in range(3))


# ---------------------------------------------------------------- lint
def lint(args):
    size = CANVAS[args.platform]
    findings = []

    def add(sev, msg):
        findings.append({"severity": sev, "check": msg})

    layers = [load_layer(p, size) for p in args.layers]
    names = [Path(p).name for p in args.layers]
    if len(layers) > 4 and args.platform != "tv":
        add("WARN", f"{len(layers)} layers — Icon Composer supports max 4 groups; consolidate")
    if args.platform == "tv" and not 2 <= len(layers) + (1 if args.bg else 0) <= 5:
        add("FAIL", "tvOS needs 2–5 layers")

    bg_layer = None
    fgs = layers
    if not args.bg:
        bg_layer, fgs = layers[0], layers[1:]
        a = bg_layer.getchannel("A")
        if a.getextrema()[0] < 255:
            add("FAIL", f"{names[0]}: background layer must be full-bleed and opaque")
        add("INFO", "Background imported as a file — prefer a solid/gradient defined in Icon Composer")

    for name, L in zip(names[-len(fgs):] if fgs else [], fgs):
        a = L.getchannel("A")
        hist = a.histogram()
        opaque, partial = hist[255], sum(hist[1:255])
        cover = (opaque + partial) / (size[0] * size[1])
        if cover == 0:
            add("FAIL", f"{name}: layer is empty")
            continue
        # feathered edges: ramp pixels per unit of contour length. Hard/anti-aliased edges ≈1–2;
        # blur/glow/feather ≫2.5. Flat translucent fills (plateaus) don't count as ramps.
        a256 = a.resize((256, 256), Image.LANCZOS)
        # ramp = intermediate-alpha pixels that are NOT on a flat plateau
        rng = ImageChops.subtract(a256.filter(ImageFilter.MaxFilter(3)), a256.filter(ImageFilter.MinFilter(3)))
        ramp = ImageChops.multiply(rng.point(lambda v: 255 if v >= 6 else 0),
                                   a256.point(lambda v: 255 if 6 < v < 249 else 0))
        # edge length = union of iso-alpha contours; a hard step collapses them onto one ring
        rings = Image.new("L", (256, 256), 0)
        for t in (16, 64, 128, 192, 240):
            m = a256.point(lambda v, t=t: 255 if v > t else 0)
            rings = ImageChops.lighter(rings, ImageChops.subtract(m, m.filter(ImageFilter.MinFilter(3))))
        softness = _count(ramp) / max(_count(rings), 1)
        if softness > 2.5:
            add("WARN", f"{name}: edge softness {softness:.1f} (hard/anti-aliased ≈1–2) — feathered edges or baked "
                        "blur/glow. HIG: clearly defined edges so system highlights/shadows render cleanly")
        plateau = sum(hist[20:236]) / (opaque + partial)
        if plateau > 0.25:
            add("INFO", f"{name}: {plateau:.0%} of pixels are baked translucency — fine as a design choice, but HIG "
                        "suggests importing opaque and setting opacity in Icon Composer so you can tune it live")
        # hairlines: morphological opening at 512px; features <~22px@1024 vanish at Home Screen sizes
        hard = a.resize((512, 512), Image.LANCZOS).point(lambda v: 255 if v > 40 else 0)
        opened = hard
        for _ in range(5):  # 5×3x3 erosions ≈ 11px@512 ≈ 22px@1024 structuring element
            opened = opened.filter(ImageFilter.MinFilter(3))
        for _ in range(5):
            opened = opened.filter(ImageFilter.MaxFilter(3))
        lost_px = _count(ImageChops.subtract(hard, opened))
        lost, lost_canvas = lost_px / max(_count(hard), 1), lost_px / (512 * 512)
        if lost > 0.04 or lost_canvas > 0.0015:
            add("WARN", f"{name}: hairline detail detected ({lost:.1%} of shape, <~22px wide at 1024) — "
                        "it disappears at 29–60px; thicken or remove")
        # placement: centring + footprint relative to the mask
        bbox = a.getbbox()
        if bbox:
            cx = (bbox[0] + bbox[2]) / 2 / size[0]
            cy = (bbox[1] + bbox[3]) / 2 / size[1]
            if abs(cx - 0.5) > 0.06 or abs(cy - 0.5) > 0.06:
                add("WARN", f"{name}: content centroid off-centre ({cx:.2f},{cy:.2f}) — risk of truncation under mask")
            bw, bh = (bbox[2] - bbox[0]) / size[0], (bbox[3] - bbox[1]) / size[1]
            if args.platform in ("watch", "vision") and max(bw, bh) > 0.80:
                add("WARN", f"{name}: spans {max(bw, bh):.0%} of canvas — circular mask will clip; keep within ~75%")
            if args.platform == "ios" and max(bw, bh) > 0.86 and cover < 0.9:
                add("WARN", f"{name}: glyph spans {max(bw, bh):.0%} — leave breathing room inside the grid")
            if max(bw, bh) < 0.30:
                add("WARN", f"{name}: glyph only {max(bw, bh):.0%} of canvas — will read as a dot at 29–40px")
    # contrast fg vs bg
    bg_img = bg_layer if bg_layer is not None else background(size, args.bg, args.bg2)
    bg_rgb = mean_rgb(bg_img)
    if fgs:
        fg = composite(fgs, Image.new("RGBA", size, (0, 0, 0, 0)))
        fa = fg.getchannel("A")
        if fa.getbbox():
            ratio = contrast(mean_rgb(fg, fa), bg_rgb)
            sev = "FAIL" if ratio < 1.6 else "WARN" if ratio < 2.5 else "PASS"
            add(sev, f"foreground/background contrast {ratio:.2f}:1 (target ≥2.5 for glanceable recognition)")
    if args.platform == "watch" and lum(bg_rgb) < 0.02:
        add("FAIL", "watchOS: black background blends into the display — lighten it")
    if not any(f["severity"] in ("FAIL", "WARN") for f in findings):
        add("PASS", "no structural issues detected")
    for f in findings:
        log.info("[%s] %s", f["severity"], f["check"])
    if args.json:
        print(json.dumps(findings, indent=2))
    return 1 if any(f["severity"] == "FAIL" for f in findings) else 0


# ---------------------------------------------------------------- preview
def simulate(icon_fg, bg_img, mode, tint=(255, 179, 64)):
    """Rough appearance simulation. Real rendering happens in Icon Composer/device."""
    size = bg_img.size
    if mode == "default":
        return composite([icon_fg], bg_img)
    if mode == "dark":
        dark_bg = Image.new("RGBA", size, (28, 28, 30, 255))
        return composite([icon_fg], dark_bg)
    gray = ImageOps.grayscale(icon_fg.convert("RGB"))
    a = icon_fg.getchannel("A")
    if mode == "tinted":
        col = ImageOps.colorize(gray, (40, 40, 40), tint).convert("RGBA")
        col.putalpha(a)
        return composite([col], Image.new("RGBA", size, (20, 20, 22, 255)))
    if mode == "clear":
        white = Image.new("RGBA", size, (255, 255, 255, 0))
        white.putalpha(a.point(lambda v: int(v * 0.85)))
        glass = Image.new("RGBA", size, (255, 255, 255, 46))
        wall = background(size, "#3A2E6E", "#C2607A")
        return composite([glass, white], wall)
    raise ValueError(mode)


def preview(args):
    size = CANVAS[args.platform]
    layers = [load_layer(p, size) for p in args.layers]
    if args.bg:
        bg_img, fgs = background(size, args.bg, args.bg2), layers
    else:
        bg_img, fgs = layers[0], layers[1:]
    fg = composite(fgs, Image.new("RGBA", size, (0, 0, 0, 0)))

    tile = 300
    modes = ["default", "dark", "clear", "tinted"] if args.platform == "ios" else ["default"]
    sizes = [180, 120, 87, 60, 40, 29]
    W = 40 + len(modes) * (tile + 30)
    H = 40 + tile + 60 + max(sizes) + 120
    sheet = Image.new("RGBA", (max(W, 900), H), (242, 242, 247, 255))
    x = 30
    for m in modes:
        ic = masked(simulate(fg, bg_img, m), args.platform).resize((tile, tile * size[1] // size[0]), Image.LANCZOS)
        sheet.alpha_composite(ic, (x, 40))
        ImageDraw.Draw(sheet).text((x, 20), m, fill=(60, 60, 67, 255))
        x += tile + 30
    # size ladder on light + dark home screen strips
    base = masked(composite([fg], bg_img), args.platform)
    y0 = 40 + tile + 40
    for row, strip in enumerate([(242, 242, 247, 255), (0, 0, 0, 255)]):
        yy = y0 + row * (max(sizes) // 2 + 50)
        ImageDraw.Draw(sheet).rectangle([0, yy - 10, sheet.width, yy + max(sizes) // 2 + 30], fill=strip)
        xx = 30
        for s in sizes:
            # @2x px sizes drawn at half → approximate on-screen point footprint
            ic = base.resize((max(16, s // 2), max(16, s // 2 * size[1] // size[0])), Image.LANCZOS)
            sheet.alpha_composite(ic, (xx, yy))
            xx += ic.width + 24
    sheet = sheet.crop((0, 0, sheet.width, y0 + 2 * (max(sizes) // 2 + 50) + 10))
    out = Path(args.output)
    sheet.convert("RGB").save(out)
    log.info("preview sheet → %s", out)
    return 0


def export(args):
    size = CANVAS[args.platform]
    layers = [load_layer(p, size) for p in args.layers]
    bg_img, fgs = (background(size, args.bg, args.bg2), layers) if args.bg else (layers[0], layers[1:])
    flat = composite(fgs, bg_img).convert("RGB")  # opaque, unmasked: what stores/legacy expect
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    targets = {"appstore-1024.png": 1024, "android-play-512.png": 512, "pwa-512.png": 512,
               "pwa-192.png": 192, "apple-touch-180.png": 180, "favicon-32.png": 32, "favicon-16.png": 16}
    for name, s in targets.items():
        flat.resize((s, s), Image.LANCZOS).save(out / name, optimize=True)
    # Android adaptive: 108dp canvas, 66dp (61%) safe circle. Apple-grid glyphs sit within ~80%
    # of their canvas, so scaling the whole foreground canvas to 75% lands them inside the safe zone.
    fg = composite(fgs, Image.new("RGBA", size, (0, 0, 0, 0)))
    adaptive = Image.new("RGBA", (432, 432), (0, 0, 0, 0))
    inner = int(432 * 0.75)
    adaptive.alpha_composite(fg.resize((inner, inner), Image.LANCZOS), ((432 - inner) // 2,) * 2)
    adaptive.save(out / "android-adaptive-foreground-432.png")
    bg_img.convert("RGB").resize((432, 432)).save(out / "android-adaptive-background-432.png")
    log.info("exported %d files → %s", len(targets) + 2, out)
    return 0


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("lint", "preview", "export"):
        p = sub.add_parser(name)
        p.add_argument("--layers", nargs="+", required=True, help="back-to-front")
        p.add_argument("--platform", default="ios", choices=CANVAS)
        p.add_argument("--bg", help="hex colour; if omitted, first layer is the background")
        p.add_argument("--bg2", help="second hex for top→bottom gradient")
        if name == "lint":
            p.add_argument("--json", action="store_true")
        else:
            p.add_argument("-o", "--output", required=True)
    args = ap.parse_args()
    try:
        return {"lint": lint, "preview": preview, "export": export}[args.cmd](args)
    except Exception as e:  # surface, don't swallow
        log.error("%s: %s", type(e).__name__, e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
