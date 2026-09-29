#!/usr/bin/env python3
"""Regenerate command_post/fonts.py — self-hosted @font-face CSS with base64 woff2 data-URIs.

CP has no static-asset pipeline, so (like brand_assets.py inlines the elephant/crest PNGs)
we inline the webfonts as data-URIs: no Google Fonts CDN dependency, air-gap-safe, strict-CSP
friendly. Fonts are the same @fontsource packages the HC frontend uses; this reads their woff2
from the frontend's node_modules and keeps only the subsets the brand cipher + chrome need
(latin, latin-ext, greek). Run after `npm install` in ../../frontend, or after the type stack
changes:  python scripts/gen_cp_fonts.py
"""
import base64
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]          # .../Hannibal-dev
NM = REPO / "frontend" / "node_modules"
DEST = REPO / "command-post" / "command_post" / "fonts.py"

ALLOWED = ("-latin-", "-latin-ext-", "-greek-")     # keep these subsets
SKIP = ("-greek-ext-", "-cyrillic-", "-vietnamese-")  # drop these (chrome never renders them)

# (package dir, css files to pull @font-face from). Weights mirror the old Google Fonts link so
# nothing regresses: Inter is variable (one file per subset covers every weight); Cinzel + IBM
# Plex Mono are static, so every used weight must be listed (mono 700 is the .prio chips).
SOURCES = [
    ("@fontsource-variable/inter", ["index.css"]),
    ("@fontsource/cinzel", ["500.css", "600.css", "700.css", "800.css"]),          # logo / display
    ("@fontsource/ibm-plex-mono", ["400.css", "500.css", "600.css", "700.css"]),   # data / command output
]

FACE_RE = re.compile(r"@font-face\s*\{[^}]*\}", re.S)
SRC_RE = re.compile(r"url\(\./files/([^)]+\.woff2)\)")
SRC_DESC_RE = re.compile(r"src:\s*[^;]+;", re.S)   # the whole src descriptor (woff2 + legacy woff fallback)


def main() -> int:
    if not NM.exists():
        sys.exit(f"node_modules not found at {NM} — run `npm install` in {REPO / 'frontend'} first")

    blocks, seen = [], set()
    for pkg, css_files in SOURCES:
        base = NM / pkg
        for cf in css_files:
            text = (base / cf).read_text(encoding="utf-8")
            for face in FACE_RE.finditer(text):
                block = face.group(0)
                m = SRC_RE.search(block)
                if not m:
                    continue
                fname = m.group(1)
                if fname in seen or any(s in fname for s in SKIP) or not any(a in fname for a in ALLOWED):
                    continue
                seen.add(fname)
                b64 = base64.b64encode((base / "files" / fname).read_bytes()).decode("ascii")
                # Replace the WHOLE src descriptor with just the inlined woff2 — dropping the legacy
                # .woff fallback (a relative ./files url that would 404) and any duplicate format().
                new_src = f"src: url(data:font/woff2;base64,{b64}) format('woff2');"
                block = SRC_DESC_RE.sub(lambda _m: new_src, block, count=1)
                blocks.append(block.strip())

    css = "\n".join(blocks)
    DEST.write_text(
        '"""Self-hosted webfonts for the Command Post dashboard — @font-face rules with base64\n'
        "woff2 data-URIs (no Google Fonts CDN, air-gap-safe). Inter Variable (all weights) + Cinzel\n"
        "+ IBM Plex Mono, latin + latin-ext + greek subsets only. GENERATED — regenerate with\n"
        'scripts/gen_cp_fonts.py, do not edit by hand."""\n\n'
        'FONT_FACE_CSS = r"""\n' + css + '\n"""\n',
        encoding="utf-8",
    )
    print(f"wrote {DEST} — {len(blocks)} @font-face blocks, {len(css) / 1024:.0f} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
