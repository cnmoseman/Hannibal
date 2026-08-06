#!/usr/bin/env python3
"""Regenerate Hannibal's brand images (README banner + GitHub social card) from the
canonical art, so the repo images stay in sync with the app's Carthage palette.

Requires (not project deps):  uv pip install cairosvg pillow numpy opencv-python-headless
Run from the repo root:                          uv run python scripts/gen_brand_assets.py

Outputs .github/assets/{banner,social-card}.png.
- The banner is horizontal: the gold-toned Hannibal crest — a complete lockup with
  the ĦΔΠΠΙΒΔŁ banner + tagline already engraved in (frontend/src/assets/brand-crest.png,
  grayscale re-toned to imperial gold) on the left, the campaign tagline on the right,
  over an oxblood ground.
- The social card is the centered war-elephant mark.

The old gold-bust helper `bust()` is retained but unused — the crest replaced the bust.
"""
import base64
import io
import os

import cairosvg
from PIL import Image, ImageFilter, ImageOps

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, ".github", "assets")
WORD = "ĦΔΠΠΙΒΔŁ"
SERIF = "Palatino, 'Palatino Linotype', 'URW Palladio L', 'DejaVu Serif', Georgia, serif"
MONO = "'DejaVu Sans Mono', monospace"


def _datauri(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return base64.b64encode(buf.getvalue()).decode()


def bust() -> tuple[str, float]:
    """Gold-duotone bust of Hannibal: remove scan blemishes, drop the white background,
    recolor to imperial gold. Returns (base64 PNG, w/h). Needs cv2 + numpy."""
    import cv2
    import numpy as np
    src = Image.open(os.path.join(ROOT, "frontend/src/assets/brand-hannibal.png")).convert("L")
    g = np.array(src)
    h_all = g.shape[0]

    # A blemish = a small dark spot sitting on bright marble. The eyes, beard, and toga
    # folds are darker-ringed or large/low, so they're left untouched; only the isolated
    # scan spots on the forehead and cap get inpainted away.
    med = cv2.medianBlur(g, 25)
    diff = med.astype(np.int16) - g.astype(np.int16)
    cand = (diff > 15).astype(np.uint8)
    cand[g > 244] = 0                                  # not background
    cand[int(0.42 * h_all):, :] = 0                    # head + cap only (spare the toga)
    n, labels, stats, _ = cv2.connectedComponentsWithStats(cand, 8)
    blem = np.zeros_like(g, np.uint8)
    for i in range(1, n):
        if not (6 <= stats[i, cv2.CC_STAT_AREA] <= 500):
            continue
        comp = labels == i
        if diff[comp].max() <= 26:
            continue
        cu = comp.astype(np.uint8)
        ring = cv2.dilate(cu, np.ones((13, 13), np.uint8)) - cu
        if ring.sum() and np.median(g[ring > 0]) > 140:   # ringed by bright marble
            blem[comp] = 1
    # Surgical: the two darkest spots in the forehead band (too faint in grey to auto-detect).
    roi = diff.copy()
    m = np.zeros_like(g, np.uint8); m[36:92, 92:178] = 1   # forehead band (above the brow)
    roi[m == 0] = -999
    for _ in range(3):
        yy, xx = np.unravel_index(int(np.argmax(roi)), roi.shape)
        if roi[yy, xx] <= 10:
            break
        cv2.circle(blem, (int(xx), int(yy)), 8, 1, -1)
        roi[max(0, yy-14):yy+14, max(0, xx-14):xx+14] = -999
    blem = cv2.dilate(blem, np.ones((3, 3), np.uint8))
    clean = Image.fromarray(cv2.inpaint(g, blem * 255, 4, cv2.INPAINT_TELEA), "L")

    # Slightly lifted dark floor (120,74,38) so any faint residual reads as warm brown.
    tinted = ImageOps.colorize(clean, black=(120, 74, 38), white=(242, 213, 158)).convert("RGBA")
    alpha = clean.point(lambda p: 0 if p >= 250 else (255 if p <= 240 else int((250 - p) * 25.5)))
    alpha = alpha.filter(ImageFilter.MedianFilter(3))
    tinted.putalpha(alpha)
    return _datauri(tinted), src.size[0] / src.size[1]


def crest() -> tuple[str, float]:
    """The full Hannibal crest (legionary + engraved banner), re-toned from its pale
    grayscale to imperial gold so it reads on the oxblood banner ground. The art's own
    alpha is the figure; luminance drives the duotone. Returns (base64 PNG, w/h)."""
    src = Image.open(os.path.join(ROOT, "frontend/src/assets/brand-crest.png")).convert("RGBA")
    src = src.crop(src.getbbox())
    alpha = src.split()[3]
    # Stretch the pale-gray tones to full range, then map dark->warm brown, light->gold.
    lum = ImageOps.autocontrast(src.convert("L"), cutoff=1)
    tinted = ImageOps.colorize(lum, black=(74, 44, 20), white=(238, 205, 148)).convert("RGBA")
    tinted.putalpha(alpha)
    return _datauri(tinted), src.size[0] / src.size[1]


def elephant() -> tuple[str, float]:
    src = Image.open(os.path.join(ROOT, "frontend/src/assets/brand-elephant.png")).convert("RGBA")
    src = src.crop(src.getbbox())
    gold = Image.new("RGBA", src.size, (222, 160, 74, 255))
    gold.putalpha(src.split()[3])
    return _datauri(gold), src.size[0] / src.size[1]


def _bg(w, h, glow_cy):
    return f'''
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#1c0707"/><stop offset="1" stop-color="#0b0303"/>
    </linearGradient>
    <radialGradient id="glow" cx="0.5" cy="{glow_cy}" r="0.9">
      <stop offset="0" stop-color="#4a120c" stop-opacity="0.9"/>
      <stop offset="0.55" stop-color="#4a120c" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <rect width="{w}" height="{h}" fill="url(#bg)"/>
  <rect width="{w}" height="{h}" fill="url(#glow)"/>'''


def build_banner():
    # The crest is a self-contained lockup (name + tagline engraved in), so the banner
    # just seats it on the oxblood ground and adds the campaign line to its right.
    b64, aspect = crest()
    W, H = 1600, 520
    ch = 452; cw = round(ch * aspect); cx0 = 96; cy = (H - ch) / 2
    tx = (cx0 + cw + 56 + W) / 2  # centre of the text column, right of the crest + rule
    tag = "Command the campaign &#8212; scope-gated recon to report."
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"
     width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="{SERIF}">
  {_bg(W, H, "0.2")}
  <image x="{cx0}" y="{cy:.0f}" width="{cw}" height="{ch}" xlink:href="data:image/png;base64,{b64}"/>
  <rect x="{cx0 + cw + 54}" y="150" width="1.5" height="220" fill="#7a4a1c"/>
  <text x="{tx:.0f}" y="248" text-anchor="middle" font-size="30" letter-spacing="9"
        fill="#e6bd72" font-family="{MONO}">SCOPE-GATED&#160;RECON</text>
  <rect x="{tx-190:.0f}" y="272" width="380" height="1.5" fill="#8a5a1e"/>
  <text x="{tx:.0f}" y="320" text-anchor="middle" font-size="27" fill="#e7dcc6">{tag}</text>
</svg>'''
    cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(OUT, "banner.png"),
                     output_width=W, output_height=H)
    print("wrote banner.png")


def build_social():
    b64, aspect = elephant()
    W, H = 1280, 640
    eh = 210; ew = round(eh * aspect); ex = W / 2 - ew / 2; ey = 84
    frieze = "".join(f'<rect x="{452 + i*16}" y="56" width="9" height="9"/>' for i in range(23))
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"
     width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="{SERIF}">
  {_bg(W, H, "0.0")}
  <rect x="24" y="24" width="{W-48}" height="{H-48}" fill="none" stroke="#5a3416" stroke-width="1.5"/>
  <g fill="#e0b063" opacity="0.75">{frieze}</g>
  <image x="{ex:.1f}" y="{ey}" width="{ew}" height="{eh}" xlink:href="data:image/png;base64,{b64}"/>
  <text x="{W/2:.0f}" y="424" text-anchor="middle" font-size="120" font-weight="600"
        letter-spacing="9" fill="#e6bd72">{WORD}</text>
  <text x="{W/2:.0f}" y="470" text-anchor="middle" font-size="24" letter-spacing="14"
        fill="#b8935a" font-family="{MONO}">OFFENSIVE&#160;SECURITY&#160;ASSISTANT</text>
  <rect x="{W/2-200:.0f}" y="502" width="400" height="1.5" fill="#8a5a1e"/>
  <text x="{W/2:.0f}" y="556" text-anchor="middle" font-size="30" fill="#e7dcc6">
    AI-driven red-team &amp; OSINT &#8212; scope-gated by design.</text>
</svg>'''
    cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(OUT, "social-card.png"),
                     output_width=W, output_height=H)
    print("wrote social-card.png")


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    build_banner()
    build_social()
