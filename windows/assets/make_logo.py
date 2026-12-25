#!/usr/bin/env python3
"""Reconix logo generator (PIL) — Devil's picked logo (Top 3 round).

Design: dark rounded tile (#0B0B0D family, Design B theme) + purple
(#7C3AED) radar ring with a gap and blip dot at top-right + bold white R.
Devil confirmed 2026-12-26 this logo is better than the big R logo,
so this is the logo everywhere: sidebar, window/taskbar icon,
desktop shortcut, installer.
Rendered at 4x and downscaled so edges stay clean at 16px.

Outputs (next to this script):
  reconix-logo.png          512x512, transparent corners
  reconix-mark.png          same mark (window icon resource)
  reconix.ico               16/32/48/64/128/256 multi-size
  reconix-logo-preview.png  sizes on dark/light, for eyeballing

Font: Noto Sans Black if present, else DejaVu Sans Bold.
Run: python3 make_logo.py
"""
import math
import os

from PIL import Image, ImageDraw, ImageFont

S = 2048  # supersample canvas, downscaled to 512
PURPLE = (124, 58, 237)      # #7C3AED accent
PURPLE_L = (167, 139, 250)   # #A78BFA
PURPLE_XL = (196, 181, 253)  # #C4B5FD
TILE_TOP = (26, 20, 40)      # lifted dark, purple-tinted
TILE_BOT = (15, 13, 20)      # near #0B0B0D

FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/noto/NotoSans-Black.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-ExtraBold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    r"C:\Windows\Fonts\seguibl.ttf",   # Segoe UI Black (Windows)
    r"C:\Windows\Fonts\segoeuib.ttf",  # Segoe UI Bold (Windows)
]


def font_path():
    for p in FONT_CANDIDATES:
        if os.path.exists(p):
            return p
    raise SystemExit("No bold font found; add one to FONT_CANDIDATES")


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def make_logo(size=S):
    # Diagonal-gradient dark tile, clipped to a rounded square.
    small = Image.new("RGB", (256, 256))
    sp = small.load()
    for y in range(256):
        for x in range(256):
            sp[x, y] = lerp(TILE_TOP, TILE_BOT, (x + y) / 510.0)
    grad = small.resize((size, size), Image.BILINEAR)
    m = int(size * 0.02)
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [m, m, size - m, size - m], radius=int(size * 0.22), fill=255)
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    img.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(img, "RGBA")
    cx = cy = size // 2
    r = int(size * 0.365)
    # Radar ring: gap at top-right, blip dot sitting in the gap.
    d.arc([cx - r, cy - r, cx + r, cy + r], start=-38, end=308,
          fill=PURPLE + (255,), width=int(size * 0.052))
    r2 = int(size * 0.285)
    d.arc([cx - r2, cy - r2, cx + r2, cy + r2], start=-38, end=308,
          fill=PURPLE_L + (90,), width=int(size * 0.018))
    ang = math.radians(-25)
    bx, by = cx + r * math.cos(ang), cy + r * math.sin(ang)
    br = int(size * 0.045)
    d.ellipse([bx - br, by - br, bx + br, by + br], fill=PURPLE_XL + (255,))

    # Bold white R, centred.
    font = ImageFont.truetype(font_path(), int(size * 0.46 * 1.42))
    bbox = d.textbbox((0, 0), "R", font=font)
    w, h = bbox[2] - bbox[0], bbox[3] - bbox[1]
    d.text((cx - w / 2 - bbox[0], cy + int(size * 0.01) - h / 2 - bbox[1]),
           "R", font=font, fill=(255, 255, 255, 255))
    return img


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    master = make_logo()
    logo512 = master.resize((512, 512), Image.LANCZOS)
    logo512.save(os.path.join(here, "reconix-logo.png"))
    logo512.save(os.path.join(here, "reconix-mark.png"))

    sizes = [16, 32, 48, 64, 128, 256]
    frames = [master.resize((s, s), Image.LANCZOS) for s in sizes]
    frames[-1].save(os.path.join(here, "reconix.ico"), format="ICO",
                    sizes=[(s, s) for s in sizes], append_images=frames[:-1])

    # Preview: big logo + real sizes on dark and light strips.
    prev = Image.new("RGB", (980, 560), (14, 14, 17))  # sidebar #0E0E11
    pd = ImageDraw.Draw(prev)
    big = master.resize((380, 380), Image.LANCZOS)
    prev.paste(big, (40, 40), big)
    pd.rectangle([470, 40, 940, 250], fill=(11, 11, 13))
    pd.rectangle([470, 280, 940, 490], fill=(240, 240, 240))
    x = 500
    for s in [128, 64, 48, 32, 16]:
        icon = master.resize((s, s), Image.LANCZOS)
        prev.paste(icon, (x, 70), icon)
        prev.paste(icon, (x, 310), icon)
        x += s + 28
    try:
        label = ImageFont.truetype(font_path(), 34)
    except Exception:
        label = ImageFont.load_default()
    pd.text((40, 450), "RECONIX", font=label, fill=(255, 255, 255))
    pd.text((470, 505), "128 / 64 / 48 / 32 / 16 px", font=label,
            fill=(160, 160, 170))
    prev.save(os.path.join(here, "reconix-logo-preview.png"))
    print("wrote reconix-logo.png, reconix-mark.png, reconix.ico, "
          "reconix-logo-preview.png")


if __name__ == "__main__":
    main()
