#!/usr/bin/env python3
"""Regenerate Hannibal's GitHub social card (.github/assets/social-card.png) from the
canonical war-elephant mark, so it stays in sync with the app's Carthage palette.

Requires (not project deps):  uv pip install cairosvg pillow
Run from the repo root:       uv run python scripts/gen_brand_assets.py
"""
import base64
import io
import os

import cairosvg
from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, ".github", "assets")
WORD = "ĦΔΠΠΙΒΔŁ"
SERIF = "Palatino, 'Palatino Linotype', 'URW Palladio L', 'DejaVu Serif', Georgia, serif"
MONO = "'DejaVu Sans Mono', monospace"


def _datauri(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return base64.b64encode(buf.getvalue()).decode()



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
    build_social()
