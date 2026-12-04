"""Command Post ops dashboard — the view a red-team lead and an exec want.

Styled to match the Hannibal app (dark Apple-grays, bronze war-elephant accent,
SF-Pro/Inter sans, semantic severity colors). Server-rendered shell that hydrates
from GET /v1/metrics and refreshes in place (no reload): KPI scorecard, severity
donut, exploitability + CVE/KEV exposure, blast-radius assets, tool mix, command
tempo, discovery timeline, operator contribution, and off-box audit integrity. All
charts are hand-drawn SVG (no external libraries, CSP-safe).

render() takes no data — the real numbers come from the metrics endpoint the client
fetches on load. It renders only the server-side shell (styling + one frieze variant).
"""

from __future__ import annotations

import random


# ── frieze — ported VERBATIM from the Hannibal app's Phalanx.tsx so the Command
#    Post header ornaments are the exact same art (same four variants + rotation).
_W = 600


def _ceil(step: int) -> int:
    """Math.ceil(W/step) + 1 — the tile count Phalanx uses."""
    return -(-_W // step) + 1


def _rules(*ys: int) -> str:
    lines = "".join(f'<line x1="0" y1="{y}" x2="{_W}" y2="{y}"/>' for y in ys)
    return f'<g stroke="currentColor" stroke-width="1.5">{lines}</g>'


def _key_row(y: int, h: int, step: int = 18) -> str:
    w = step - 4
    return " ".join(
        f"M{i*step} {y+h} V{y} H{i*step+w} V{y+h-4} H{i*step+4} V{y+4} H{i*step+w-4}"
        for i in range(_ceil(step))).strip()


def _wave_row(y: float, amp: float, step: int = 24) -> str:
    d = f"M0 {y}"
    for _ in range(_ceil(step)):
        d += f" q {step/4} {-amp} {step/2} 0 q {step/4} {amp} {step/2} 0"
    return d


def _smooth_wave(y: float, amp: float, step: int, phase: bool) -> str:
    d, up = f"M0 {y}", phase
    for _ in range(_ceil(step)):
        d += f" q {step/2} {-amp if up else amp} {step} 0"
        up = not up
    return d


def _battlement(y_top: int, y_bot: int, step: int, m_w: int) -> str:
    d = f"M0 {y_bot}"
    for i in range(_ceil(step)):
        x = i * step
        d += f" V{y_top} H{x+m_w} V{y_bot} H{x+step}"
    return d


def _egg_and_dart() -> str:
    step, bead_step = 30, 12
    ell = "".join(f'<ellipse cx="{i*step+step/2}" cy="14" rx="8.5" ry="9.5"/>'
                  for i in range(_ceil(step)))
    darts = "".join(f'<path d="M{i*step-2.5} 5 L{i*step+2.5} 5 L{i*step} 17 Z"/>'
                    for i in range(_ceil(step) + 1))
    beads = "".join(
        (f'<circle cx="{i*bead_step+6}" cy="37" r="3.1"/>' if i % 2 == 0
         else f'<ellipse cx="{i*bead_step+6}" cy="37" rx="1.6" ry="5"/>')
        for i in range(_ceil(bead_step)))
    return (_rules(2, 26, 47)
            + f'<g stroke="currentColor" fill="none" stroke-width="1.5">{ell}</g>'
            + f'<g fill="currentColor">{darts}</g>'
            + f'<g fill="currentColor">{beads}</g>')


def _stepped_fret() -> str:
    sq = ('stroke="currentColor" fill="none" stroke-width="1.5" '
          'stroke-linejoin="miter" stroke-linecap="square"')
    return (_rules(2, 26, 47)
            + f'<path d="{_battlement(7, 21, 26, 13)}" {sq}/>'
            + f'<path d="{_key_row(30, 14, 20)}" {sq}/>')


def _guilloche_dentils() -> str:
    dent_step = 16
    rects = "".join(f'<rect x="{i*dent_step+3}" y="31" width="9" height="10" rx="1"/>'
                    for i in range(_ceil(dent_step)))
    return (_rules(2, 26, 47)
            + '<g stroke="currentColor" fill="none" stroke-width="1.5" '
              'stroke-linecap="round" stroke-linejoin="round">'
            + f'<path d="{_smooth_wave(14, 7, 26, True)}"/>'
            + f'<path d="{_smooth_wave(14, 7, 26, False)}"/></g>'
            + f'<g fill="currentColor">{rects}</g>')


def _greek_key() -> str:
    bead_step = 13
    dots = "".join(f'<circle cx="{i*bead_step+4}" cy="48" r="1.5"/>'
                   for i in range(_ceil(bead_step)))
    return ('<g stroke="currentColor" fill="none" stroke-width="1.5" '
            'stroke-linecap="square" stroke-linejoin="miter">'
            + f'<line x1="0" y1="2" x2="{_W}" y2="2"/>'
            + f'<path d="{_key_row(6, 16)}"/>'
            + f'<line x1="0" y1="26" x2="{_W}" y2="26"/>'
            + f'<path d="{_wave_row(37, 4.5)}"/>'
            + f'<line x1="0" y1="48" x2="{_W}" y2="48"/></g>'
            + f'<g fill="currentColor">{dots}</g>')


_VARIANTS = [_egg_and_dart, _stepped_fret, _guilloche_dentils, _greek_key]


def _meander_svg() -> str:
    # A random variant per load (like Phalanx's rotation) with no shared mutable
    # state — render() stays side-effect free and thread-safe.
    variant = random.choice(_VARIANTS)
    return ('<svg viewBox="0 0 600 50" fill="none" preserveAspectRatio="xMinYMid meet" '
            'aria-hidden="true" focusable="false" style="height:46px;width:100%;display:block">'
            f'{variant()}</svg>')


# ── CP branding layer master toggle (ideas 1/3/4/5/7). Set False to revert. ──
CP_BRAND = True
try:
    from command_post.brand_assets import ELEPHANT_DATAURI as _ELEPHANT_URI, CREST_DATAURI as _CREST_URI
except Exception:  # pragma: no cover - branding is optional
    _ELEPHANT_URI = ""
    _CREST_URI = ""

try:
    from command_post.brand_assets import FAVICON_DATAURI as _FAVICON_URI
except Exception:  # pragma: no cover - the tab icon is optional
    _FAVICON_URI = ""

try:
    from command_post.fonts import FONT_FACE_CSS as _FONT_FACE_CSS
except Exception:  # pragma: no cover - self-hosted fonts optional; falls back to the system stack
    _FONT_FACE_CSS = ""


def render() -> str:  # data comes from /v1/metrics; the shell is data-free
    # One variant per load, used for BOTH friezes (like the app's ACTIVE).
    page = _PAGE.replace("__MEANDER__", _meander_svg())
    page = page.replace("__FONTFACE__", f"<style>{_FONT_FACE_CSS}</style>" if _FONT_FACE_CSS else "")
    page = page.replace("__FAVICON__", f'<link rel="icon" type="image/png" href="{_FAVICON_URI}">' if _FAVICON_URI else "")
    if CP_BRAND and _ELEPHANT_URI:
        body_attr = " class=\"cp-brand\" style=\"--cp-elephant:url('" + _ELEPHANT_URI + "');--cp-crest:url('" + _CREST_URI + "')\""
    else:
        body_attr = ""
    return page.replace("__BODYATTR__", body_attr)


_PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>COMMΔΠD POST</title>
__FAVICON__
<!-- Fonts are self-hosted (inline @font-face data-URIs, injected below) — no Google Fonts CDN. -->
__FONTFACE__
<style>
  :root {
    --bg-black:#171615; --bg-panel:#1d1c1b; --bg-surface:#252423; --bg-elevated:#2d2c2a;
    --border:rgba(255,255,255,0.10); --border-hover:rgba(255,255,255,0.20);
    --text-primary:#f4f2ef; --text-secondary:#a5a29e; --text-muted:#93908c;
    --bronze:#c08a3e; --bronze-bright:#e0b063; --bronze-dim:#8a5e22; --bronze-bg:rgba(192,138,62,0.14);
    --accent-text:color-mix(in srgb, var(--bronze) 70%, var(--text-primary));
    --red:#ff453a; --orange:#ff9f0a; --yellow:#ffd60a; --green:#30d158; --blue:#0a84ff;
    --purple:#bf5af0; --cyan:#64d2ff;
    /* Finding-severity "Colorblind-Safe" (Okabe-Ito) — five distinct hues, mirrors HC
       severity.ts for HC<->CP parity (a Critical reads identically in both). AA-verified per mode. */
    --sev-critical:#ea5f56; --sev-high:#f0902f; --sev-medium:#e0c24e; --sev-low:#34c39a; --sev-info:#56a8e6;
    --radius-sm:7px; --radius:11px; --radius-lg:16px;
    --shadow-sm:0 1px 2px rgba(0,0,0,0.32); --shadow:0 6px 22px rgba(0,0,0,0.36);
    --ease-out:cubic-bezier(0.23,1,0.32,1);
    --font-sans:'Inter Variable','Inter',-apple-system,BlinkMacSystemFont,'SF Pro Text','SF Pro Display','Segoe UI','Helvetica Neue',Arial,sans-serif;
    --font-mono:'IBM Plex Mono','SF Mono','Fira Code','Cascadia Code','Consolas',monospace;
    --font-display:'Cinzel','Trajan Pro',Georgia,'Times New Roman',serif;
  }
  html[data-mode="light"] {
    --bg-black:#f2f1ee; --bg-panel:#f8f7f4; --bg-surface:#fcfbf9; --bg-elevated:#ffffff;
    --border:rgba(30,29,27,0.10); --border-hover:rgba(30,29,27,0.22);
    --text-primary:#1e1d1b; --text-secondary:#5a5854; --text-muted:#6d6b66;
    --green:#248a3d; --red:#d70015; --yellow:#a85800; --orange:#c2410c; --blue:#0066cc;
    --sev-critical:#cc1b28; --sev-high:#b45000; --sev-medium:#8a7000; --sev-low:#00795a; --sev-info:#0063a6;
    --shadow-sm:0 1px 2px rgba(0,0,0,0.06); --shadow:0 6px 22px rgba(0,0,0,0.10);
  }
  html[data-mode="beige"] {
    --bg-black:#e7dcc4; --bg-panel:#eee5d2; --bg-surface:#f5eede; --bg-elevated:#fbf6ea;
    --border:rgba(74,52,28,0.20); --border-hover:rgba(74,52,28,0.36);
    --text-primary:#2a2014; --text-secondary:#5a4632; --text-muted:#6c5740;
    --green:#2f661e; --red:#a8301f; --yellow:#946400; --orange:#b5480f; --blue:#2b6ca3;
    --sev-critical:#b3281c; --sev-high:#984a00; --sev-medium:#745f00; --sev-low:#0a6a4e; --sev-info:#1a5c8c;
    --shadow-sm:0 1px 2px rgba(74,52,28,0.10); --shadow:0 6px 22px rgba(74,52,28,0.14);
  }
  html{color-scheme:dark;}
  html[data-mode="light"],html[data-mode="beige"]{color-scheme:light;}
  *{box-sizing:border-box;} html,body{margin:0;}
  body{background:var(--bg-black);color:var(--text-primary);font-family:var(--font-sans);
    font-size:14px;line-height:1.45;-webkit-font-smoothing:antialiased;}
  .wrap{max-width:1240px;margin:0 auto;padding:20px 24px 72px;}
  a{color:inherit;}
  .num{font-family:var(--font-mono);font-variant-numeric:tabular-nums;}

  /* branded header — matches the Hannibal app (meander friezes + Cinzel wordmark) */
  .cp-header{position:relative;overflow:hidden;padding:6px 24px;
    display:flex;align-items:center;justify-content:center;
    background:color-mix(in srgb, var(--bg-panel) 80%, transparent);
    -webkit-backdrop-filter:saturate(180%) blur(20px);backdrop-filter:saturate(180%) blur(20px);
    border-bottom:1px solid var(--border);}
  .cp-header::before{content:'';position:absolute;top:50%;left:50%;width:480px;height:320px;
    transform:translate(-50%,-50%);pointer-events:none;
    background:radial-gradient(ellipse at center, color-mix(in srgb,var(--bronze) 18%,transparent), transparent 70%);}
  .cp-header::after{content:'';position:absolute;left:0;right:0;bottom:0;height:1px;
    background:linear-gradient(90deg,transparent,var(--bronze),transparent);opacity:0.55;}
  .frieze{position:absolute;top:0;bottom:0;width:40%;max-width:460px;display:flex;align-items:center;
    color:var(--bronze);opacity:0.5;pointer-events:none;}
  .frieze svg{height:46px;width:100%;display:block;}
  .frieze.left{left:0;padding-left:22px;
    -webkit-mask-image:linear-gradient(90deg,transparent 0,#000 14%,#000 52%,transparent 100%);
    mask-image:linear-gradient(90deg,transparent 0,#000 14%,#000 52%,transparent 100%);}
  .frieze.right{right:0;padding-left:22px;transform:scaleX(-1);
    -webkit-mask-image:linear-gradient(90deg,transparent 0,#000 14%,#000 52%,transparent 100%);
    mask-image:linear-gradient(90deg,transparent 0,#000 14%,#000 52%,transparent 100%);}
  @media(max-width:900px){.frieze{display:none;}}
  .cp-title{position:relative;z-index:1;display:flex;flex-direction:column;align-items:center;gap:3px;text-align:center;}
  .logo{font-family:var(--font-display);font-size:27px;font-weight:600;letter-spacing:0.09em;line-height:1;user-select:none;
    position:relative;
    background:linear-gradient(135deg,var(--bronze-bright) 0%,var(--bronze) 52%,var(--bronze-bright) 100%);
    -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;color:transparent;
    filter:drop-shadow(0 1px 8px color-mix(in srgb,var(--bronze) 35%,transparent));}
  /* Random glitch burst — chromatic split + jitter, mirroring the HC banner logo. The ::before/
     ::after copies restore a solid text fill (over the gradient) so the red/cyan layers show. */
  .logo::before,.logo::after{content:attr(data-text);position:absolute;left:0;top:0;width:100%;
    background:none;-webkit-background-clip:border-box;background-clip:border-box;
    -webkit-text-fill-color:currentColor;opacity:0;pointer-events:none;}
  .logo.glitching{animation:glitch-shake 0.43s steps(3) 1;}
  .logo.glitching::before{color:#ff2e63;opacity:0.85;mix-blend-mode:screen;animation:glitch-a 0.43s steps(2) 1;}
  .logo.glitching::after{color:#19e6ff;opacity:0.85;mix-blend-mode:screen;animation:glitch-b 0.43s steps(2) 1;}
  @keyframes glitch-shake{0%,100%{transform:none;}20%{transform:translate(-2px,1px);}40%{transform:translate(2px,-1px) skewX(-5deg);}60%{transform:translate(-1px,0);}80%{transform:translate(1px,1px) skewX(3deg);}}
  @keyframes glitch-a{0%,100%{clip-path:inset(0 0 100% 0);transform:none;}20%{clip-path:inset(0 0 58% 0);transform:translateX(-4px);}45%{clip-path:inset(42% 0 30% 0);transform:translateX(4px);}70%{clip-path:inset(8% 0 72% 0);transform:translateX(-3px);}90%{clip-path:inset(62% 0 4% 0);transform:translateX(2px);}}
  @keyframes glitch-b{0%,100%{clip-path:inset(100% 0 0 0);transform:none;}20%{clip-path:inset(70% 0 0 0);transform:translateX(4px);}45%{clip-path:inset(28% 0 44% 0);transform:translateX(-4px);}70%{clip-path:inset(54% 0 20% 0);transform:translateX(3px);}90%{clip-path:inset(16% 0 60% 0);transform:translateX(-2px);}}
  @media(prefers-reduced-motion:reduce){.logo.glitching,.logo.glitching::before,.logo.glitching::after{animation:none;}}
  .status-text{font-size:11px;letter-spacing:0.13em;color:var(--text-muted);font-weight:500;}

  /* thin controls strip below the header */
  .subbar{border-bottom:1px solid var(--border);background:var(--bg-black);}
  .subbar-in{margin:0;padding:9px 24px;display:flex;align-items:center;justify-content:flex-end;gap:14px;}
  select{background:var(--bg-surface);color:var(--text-primary);border:1px solid var(--border);
    border-radius:var(--radius-sm);padding:6px 10px;font-family:var(--font-sans);font-size:12px;}

  /* Engagement switcher — HC-style card list. HC uses a fixed left sidebar; the CP is a
     top-bar app, so the same card FORMAT lives in a right-aligned popover here. Each card
     renders the friendly name plus type/phase badges and a findings count from /v1/metrics. */
  .eng-picker{position:relative;display:inline-block;}
  .eng-picker-btn{display:inline-flex;align-items:center;gap:7px;max-width:260px;
    background:var(--bg-surface);color:var(--text-primary);border:1px solid var(--border);
    border-radius:var(--radius-sm);padding:6px 10px;font-family:var(--font-sans);font-size:12px;
    cursor:pointer;transition:border-color .16s var(--ease-out),background-color .16s var(--ease-out);}
  .eng-picker-btn:hover{border-color:var(--border-hover);}
  .eng-picker-btn[aria-expanded="true"]{border-color:color-mix(in srgb,var(--bronze) 55%,var(--border));background:var(--bronze-bg);}
  .eng-picker-mark{color:var(--bronze);font-size:11px;line-height:1;flex-shrink:0;}
  .eng-picker-label{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:600;
    font-family:var(--font-mono);letter-spacing:0.01em;}
  .eng-picker-chev{color:var(--text-muted);flex-shrink:0;transition:transform .16s var(--ease-out),color .16s var(--ease-out);}
  .eng-picker-btn[aria-expanded="true"] .eng-picker-chev{transform:rotate(180deg);color:var(--bronze);}
  .eng-picker-menu{position:absolute;top:calc(100% + 6px);right:0;z-index:60;width:300px;max-width:78vw;
    max-height:min(60vh,440px);overflow-y:auto;background:var(--bg-panel);border:1px solid var(--border);
    border-radius:var(--radius);box-shadow:var(--shadow);padding:8px;}
  .eng-menu-head{font-family:var(--font-mono);font-size:10px;letter-spacing:0.12em;text-transform:uppercase;
    color:var(--text-muted);padding:4px 6px 8px;display:flex;align-items:center;gap:6px;}
  .eng-picker-list{display:flex;flex-direction:column;}
  .eng-card{background:var(--bg-surface);border:1px solid var(--border);border-radius:var(--radius-sm);
    padding:11px 12px;margin-bottom:8px;cursor:pointer;box-shadow:var(--shadow-sm);
    transition:border-color .16s var(--ease-out),background-color .16s var(--ease-out),
      transform .16s var(--ease-out),box-shadow .16s var(--ease-out);}
  .eng-card:last-child{margin-bottom:0;}
  .eng-card:hover{border-color:var(--border-hover);transform:translateY(-1px);box-shadow:var(--shadow);}
  .eng-card:active{transform:translateY(0);}
  .eng-card:focus-visible{outline:2px solid var(--bronze);outline-offset:2px;}
  .eng-card.active{border-color:color-mix(in srgb,var(--bronze) 55%,var(--border));
    background:var(--bronze-bg);box-shadow:0 0 0 1px var(--bronze-bg),var(--shadow-sm);}
  .eng-card-name{display:block;min-width:0;font-size:13px;font-weight:600;color:var(--text-primary);
    font-family:var(--font-mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
  /* Tags sit on their OWN row under the name, wrapping — so the title is never squeezed/truncated
     by the badges and the picker card can't overflow horizontally. */
  .eng-card-badges{display:flex;flex-wrap:nowrap;align-items:baseline;gap:10px;margin-top:6px;min-width:0;}
  /* HC-style underline tags (no filled pills): an uppercase mono label with a 2px hue underline,
     so the engagement name stays the loudest thing on the card. Hue/color set inline per tag. */
  .eng-tag{flex-shrink:0;font-family:var(--font-mono);font-size:10px;text-transform:uppercase;
    letter-spacing:0.05em;white-space:nowrap;padding:0 1px 2px;border-bottom:2px solid transparent;}
  .eng-count{flex-shrink:0;margin-left:auto;font-family:var(--font-mono);font-size:10px;
    color:var(--text-muted);font-variant-numeric:tabular-nums;}
  @media(max-width:560px){.eng-picker-btn{max-width:150px;}.eng-picker-menu{width:260px;}}
  .live{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text-secondary);white-space:nowrap;}
  .live .dot{width:7px;height:7px;border-radius:50%;background:var(--green);
    animation:pulse 2.4s var(--ease-out) infinite;}
  @keyframes pulse{0%{box-shadow:0 0 0 0 rgba(48,209,88,0.5);}70%{box-shadow:0 0 0 7px rgba(48,209,88,0);}100%{box-shadow:0 0 0 0 rgba(48,209,88,0);}}
  @media(prefers-reduced-motion:reduce){.live .dot{animation:none;}}

  /* Command board — one banded scoreboard with real hierarchy: a headline total,
     an "act now" cluster (the numbers the lead acts on), then progress. No per-card
     stripes/borders — urgency is carried by the number's own weight + color. */
  .board{background:var(--bg-panel);border:1px solid var(--border);border-radius:var(--radius);
    box-shadow:var(--shadow-sm);display:flex;margin-bottom:16px;overflow:hidden;}
  .board-lead{flex:0 0 auto;display:flex;align-items:center;gap:15px;padding:16px 24px;border-right:1px solid var(--border);}
  .lead-n{font-family:var(--font-mono);font-size:46px;font-weight:600;line-height:0.9;letter-spacing:-0.03em;
    color:var(--text-primary);font-variant-numeric:tabular-nums;}
  .lead-l{font-size:12px;letter-spacing:0.07em;text-transform:uppercase;color:var(--text-secondary);}
  .lead-sub{font-size:11px;color:var(--text-muted);margin-top:4px;}
  .board-tier{flex:1 1 0;padding:13px 24px;border-right:1px solid var(--border);display:flex;flex-direction:column;gap:11px;justify-content:center;}
  .board-tier:last-child{border-right:none;}
  .tier-label{font-size:10px;letter-spacing:0.11em;text-transform:uppercase;color:var(--text-muted);}
  .tier-label.act{color:color-mix(in srgb,var(--red) 60%,var(--text-muted));}
  .tier-stats{display:flex;gap:26px;flex-wrap:wrap;}
  .stat .n{font-family:var(--font-mono);font-size:25px;font-weight:600;line-height:1;letter-spacing:-0.02em;
    font-variant-numeric:tabular-nums;color:var(--text-primary);display:flex;align-items:center;gap:6px;}
  .stat .n .tag{font-family:var(--font-sans);font-size:9px;font-weight:700;letter-spacing:0.06em;color:var(--red);
    border:1px solid rgba(255,69,58,0.45);border-radius:4px;padding:1px 4px;}
  .stat .l{font-size:10px;letter-spacing:0.05em;text-transform:uppercase;color:var(--text-muted);margin-top:6px;}
  /* Stack before the bands would get cramped — no flex-wrap on .board, so the row
     either fits (tiers shrink to fill) or this stacks it; no mid-row wrap artifacts. */
  @media(max-width:1000px){.board{flex-direction:column;}
    .board-lead,.board-tier{border-right:none;border-bottom:1px solid var(--border);}
    .board-tier:last-child{border-bottom:none;}}

  /* grid + panels */
  .grid{display:grid;grid-template-columns:repeat(12,1fr);gap:16px;}
  .panel{background:var(--bg-panel);border:1px solid var(--border);border-radius:var(--radius);
    box-shadow:var(--shadow-sm);padding:16px 18px;min-width:0;}
  .panel h2{margin:0 0 14px;font-size:12px;letter-spacing:0.06em;text-transform:uppercase;color:var(--text-secondary);font-weight:600;display:flex;justify-content:space-between;align-items:center;gap:8px;}
  .panel h2 .hint{font-weight:500;letter-spacing:0;text-transform:none;color:var(--text-muted);font-size:11px;}
  .col-3{grid-column:span 3;} .col-4{grid-column:span 4;} .col-5{grid-column:span 5;}
  .col-6{grid-column:span 6;} .col-7{grid-column:span 7;} .col-8{grid-column:span 8;} .col-12{grid-column:span 12;}
  @media(max-width:900px){.grid > *{grid-column:span 12 !important;}}

  /* donut */
  .donut-wrap{display:flex;align-items:center;gap:20px;flex-wrap:wrap;}
  .donut{position:relative;width:132px;height:132px;flex:0 0 auto;}
  .donut .center{position:absolute;inset:0;display:grid;place-items:center;text-align:center;}
  .donut .center .n{font-family:var(--font-mono);font-size:26px;font-weight:600;}
  .donut .center .l{font-size:10px;text-transform:uppercase;letter-spacing:0.06em;color:var(--text-muted);}
  .legend{display:flex;flex-direction:column;gap:8px;}
  .legend .row{display:flex;align-items:center;gap:9px;font-size:12px;}
  .legend .row i{width:9px;height:9px;border-radius:3px;}
  .legend .row .nm{color:var(--text-secondary);text-transform:capitalize;min-width:66px;}
  .legend .row b{margin-left:auto;font-family:var(--font-mono);font-variant-numeric:tabular-nums;}

  /* horizontal bars */
  .bars{display:flex;flex-direction:column;gap:10px;}
  .bar{display:grid;grid-template-columns:1fr auto;gap:6px 10px;align-items:center;font-size:12px;}
  .bar .lb{color:var(--text-secondary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
  .bar .lb.mono{font-family:var(--font-mono);font-size:11.5px;color:var(--text-primary);}
  .bar .v{font-family:var(--font-mono);color:var(--text-secondary);font-variant-numeric:tabular-nums;}
  .bar .track{grid-column:1/-1;height:7px;border-radius:999px;background:var(--bg-surface);overflow:hidden;}
  .bar .track i{display:block;height:100%;border-radius:999px;background:var(--bc,var(--bronze));}

  /* command tempo */
  .tempo{display:flex;gap:18px;align-items:center;flex-wrap:wrap;}
  .meter{flex:0 0 auto;}
  .chips{display:flex;flex-wrap:wrap;gap:6px;}
  .chip{font-size:11px;padding:3px 9px;border-radius:999px;background:var(--bg-surface);border:1px solid var(--border);color:var(--text-secondary);}
  .chip b{color:var(--text-primary);font-family:var(--font-mono);}
  .chip.kev{background:rgba(255,69,58,0.12);border-color:rgba(255,69,58,0.4);color:#ff8a82;}
  .exrow{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px;}
  .exstat{flex:1 1 96px;background:var(--bg-surface);border:1px solid var(--border);border-radius:var(--radius-sm);padding:11px 13px;}
  .exstat .n{font-family:var(--font-mono);font-size:22px;font-weight:600;line-height:1;font-variant-numeric:tabular-nums;}
  .exstat .l{font-size:10px;letter-spacing:0.05em;text-transform:uppercase;color:var(--text-muted);margin-top:5px;}
  .exstat.ex-yes{border-color:rgba(255,69,58,0.4);} .exstat.ex-yes .n{color:var(--red);}
  .exstat.ex-no .n{color:var(--text-secondary);} .exstat.ex-un .n{color:var(--text-muted);}

  /* timeline */
  .spark{display:flex;align-items:flex-end;gap:6px;height:76px;}
  .spark .col{flex:1 1 0;display:flex;flex-direction:column;justify-content:flex-end;gap:2px;min-width:0;}
  .spark .col .f{background:var(--bronze);border-radius:2px 2px 0 0;}
  .spark .col .c{background:var(--blue);border-radius:2px 2px 0 0;opacity:0.85;}
  .spark .col .d{font-size:9px;color:var(--text-muted);text-align:center;margin-top:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}

  .op{display:inline-grid;place-items:center;width:22px;height:22px;border-radius:50%;font-size:10px;font-weight:600;
    color:var(--accent-text);background:var(--bronze-bg);border:1px solid rgba(192,138,62,0.35);text-transform:uppercase;}
  .op.sm{width:17px;height:17px;font-size:8.5px;}
  /* operator badges on Top Assets — who's on this asset (Phase 3 coverage) */
  .opstack{display:inline-flex;gap:3px;margin-right:7px;vertical-align:middle;}
  /* coverage panel — who's on what + the priority gaps */
  .covlist{display:flex;flex-direction:column;gap:11px;}
  .covrow{display:grid;grid-template-columns:auto auto 1fr auto;align-items:center;gap:11px;}
  .covop{font-family:var(--font-mono);font-size:12.5px;color:var(--text-primary);}
  .covtargets{display:flex;flex-wrap:wrap;gap:5px;min-width:0;}
  .covchip{font-family:var(--font-mono);font-size:11px;padding:2px 8px;border-radius:999px;
    border:1px solid var(--border);background:var(--bg-surface);white-space:nowrap;}
  .covcount{color:var(--text-muted);font-size:12px;font-variant-numeric:tabular-nums;}
  .covgaps{margin-top:14px;padding-top:13px;border-top:1px solid var(--border);}
  .covgaps-h{font-size:11px;text-transform:uppercase;letter-spacing:0.06em;color:var(--text-muted);margin-bottom:9px;}
  .covgaps-h .hint{text-transform:none;letter-spacing:0;opacity:0.8;margin-left:5px;}
  .covgapwrap{display:flex;flex-wrap:wrap;gap:7px;}
  .covgap{display:inline-flex;align-items:center;gap:6px;font-family:var(--font-mono);font-size:11.5px;
    color:var(--text-secondary);border:1px solid var(--border);border-radius:7px;padding:3px 9px;}
  .covgap i{width:7px;height:7px;border-radius:2px;display:inline-block;flex:0 0 auto;}
  .covgap b{color:var(--text-primary);}
  @media(max-width:700px){.covrow{grid-template-columns:auto 1fr;}
    .covtargets{grid-column:1/-1;} .covcount{grid-column:2;justify-self:end;}}
  .integrity{display:flex;align-items:center;gap:10px;}
  .integrity .badge{width:30px;height:30px;border-radius:8px;display:grid;place-items:center;}
  .integrity.ok .badge{background:rgba(48,209,88,0.13);border:1px solid rgba(48,209,88,0.4);color:var(--green);}
  .integrity.bad .badge{background:rgba(255,69,58,0.13);border:1px solid rgba(255,69,58,0.4);color:var(--red);}
  .integrity.local .badge{background:var(--bronze-bg);border:1px solid rgba(192,138,62,0.4);color:var(--accent-text);}
  .integrity .t{font-size:12px;color:var(--text-secondary);}
  .integrity .t b{color:var(--text-primary);display:block;}
  .empty{padding:60px 20px;text-align:center;color:var(--text-muted);}
  .empty .big{font-size:15px;color:var(--text-secondary);margin-bottom:6px;}
  .foot{margin:16px 0 40px;font-size:11px;color:var(--text-muted);text-align:center;}
  .muted{color:var(--text-muted);}
  /* Visually-hidden but exposed to assistive tech (heading outline + labels). */
  .sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;
    clip:rect(0 0 0 0);white-space:nowrap;border:0;}
  /* view tabs */
  .tabs{display:flex;gap:4px;margin-right:auto;}
  .tab{display:inline-flex;align-items:center;gap:6px;background:transparent;border:1px solid transparent;
    color:var(--text-secondary);cursor:pointer;
    font-family:var(--font-sans);font-size:12px;font-weight:600;letter-spacing:0.04em;text-transform:uppercase;
    padding:5px 12px;border-radius:8px;}
  .tab:hover{color:var(--text-primary);}
  /* Roman-god tab emblems (currentColor + 0.22 duotone) — same engraved language as the HC tabs. */
  .tab-ico{display:inline-flex;flex-shrink:0;}
  .tab-ico svg{display:block;}
  .tab.active{color:var(--accent-text);background:var(--bronze-bg);border-color:transparent;font-weight:600;}
  /* operators tab */
  .opcard{background:var(--bg-panel);border:1px solid var(--border);border-radius:var(--radius);padding:18px;margin-bottom:20px;}
  .opcard h2{font-size:13px;text-transform:uppercase;letter-spacing:0.08em;color:var(--text-muted);margin:0 0 14px;font-weight:600;}
  .oprow{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;align-items:end;}
  .oprow label,.opact input{display:flex;flex-direction:column;gap:4px;font-size:11px;text-transform:uppercase;
    letter-spacing:0.06em;color:var(--text-muted);}
  .opcard input,.opcard select{background:var(--bg-surface);border:1px solid var(--border);border-radius:7px;color:var(--text-primary);
    font-family:var(--font-mono);font-size:13px;padding:7px 9px;text-transform:none;letter-spacing:0;}
  .opcard button{background:var(--bronze);color:#161618;border:0;border-radius:7px;font-weight:600;font-size:13px;
    padding:8px 14px;cursor:pointer;font-family:var(--font-sans);}
  .opcard button.ghost{background:transparent;color:var(--text-secondary);border:1px solid var(--border);}
  .opcard button.danger{background:transparent;color:var(--red);border:1px solid rgba(255,69,58,0.4);}
  .opcard button:disabled{opacity:0.5;cursor:default;}
  .opcard select:disabled{opacity:0.5;cursor:not-allowed;}
  .sync-eng{color:var(--text-secondary);font-size:13px;align-self:center;margin-right:4px;}
  #sync_auto,#sync_manual{background:transparent;color:var(--text-secondary);border:1px solid var(--border);}
  #sync_auto.active,#sync_manual.active{background:var(--bronze);color:#161618;border:0;}
  .optable{width:100%;border-collapse:collapse;}
  .optable th,.optable td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border);vertical-align:middle;}
  .optable th{font-size:11px;text-transform:uppercase;letter-spacing:0.06em;color:var(--text-muted);font-weight:600;}
  .optable .id{font-family:var(--font-mono);color:var(--text-primary);}
  .opbadge{display:inline-block;font-family:var(--font-mono);font-size:11px;padding:2px 8px;border-radius:99px;border:1px solid var(--border);}
  .opbadge.active{color:var(--green);border-color:rgba(48,209,88,0.35);}
  .opbadge.revoked{color:var(--red);border-color:rgba(255,69,58,0.35);}
  .opchip{display:inline-block;font-family:var(--font-mono);font-size:11px;color:var(--accent-text);
    background:var(--bronze-bg);border-radius:6px;padding:1px 7px;margin:2px 3px 2px 0;}
  .optoken{font-family:var(--font-mono);font-size:13px;color:var(--accent-text);background:var(--bronze-bg);
    border:1px solid rgba(192,138,62,0.4);border-radius:7px;padding:10px 12px;margin-top:12px;word-break:break-all;display:none;}
  .optoken.show{display:block;}
  .opmsg{font-size:12px;margin-top:8px;min-height:16px;}
  .opmsg.err{color:var(--red);} .opmsg.ok{color:var(--green);}
  .opact{display:flex;gap:6px;flex-wrap:wrap;align-items:center;}
  .opact input{width:130px;}
  .opempty{color:var(--text-muted);padding:16px 8px;}
  /* Report tab */
  /* Findings takes the left 2/3; Technical (top) and Surus (bottom) stack in the right 1/3. */
  .rep-grid{display:grid;grid-template-columns:2fr 1fr;gap:16px;align-items:start;}
  .rep-main{grid-column:1;grid-row:1 / span 2;}
  @media (max-width:820px){.rep-grid{grid-template-columns:1fr;}.rep-main{grid-column:auto;grid-row:auto;}}
  .rep-card{display:flex;flex-direction:column;gap:12px;}
  .rep-card h2{margin:0;}
  .rep-desc{font-size:12.5px;color:var(--text-secondary);line-height:1.6;}
  .rep-sec-head{display:flex;justify-content:space-between;align-items:center;font-size:11px;
    text-transform:uppercase;letter-spacing:0.06em;color:var(--text-muted);font-weight:600;}
  .rep-dim{color:var(--text-muted);font-weight:500;letter-spacing:0;text-transform:none;}
  .rep-allbtn{background:transparent;color:var(--text-secondary);border:1px solid var(--border);
    border-radius:6px;padding:4px 10px;font-size:11px;cursor:pointer;font-family:var(--font-sans);text-transform:none;letter-spacing:0;}
  .rep-allbtn:hover{border-color:var(--accent-text);color:var(--accent-text);}
  .rep-secgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:5px 12px;
    max-height:230px;overflow:auto;background:var(--bg-surface);border:1px solid var(--border);border-radius:8px;padding:10px 12px;}
  .rep-secitem{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--text-secondary);cursor:pointer;min-width:0;}
  .rep-secitem span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
  .rep-secitem input{accent-color:var(--bronze);flex:none;}
  .rep-field{display:flex;flex-direction:column;gap:4px;font-size:11px;text-transform:uppercase;
    letter-spacing:0.06em;color:var(--text-muted);}
  .rep-field input,.rep-field select{background:var(--bg-surface);border:1px solid var(--border);border-radius:7px;
    color:var(--text-primary);font-family:var(--font-sans);font-size:13px;padding:7px 9px;text-transform:none;letter-spacing:0;}
  .rep-field input:focus,.rep-field select:focus{outline:none;border-color:var(--accent-text);}
  .rep-toggle{display:flex;align-items:flex-start;gap:9px;font-size:12.5px;color:var(--text-secondary);cursor:pointer;}
  .rep-toggle input{position:absolute;opacity:0;width:0;height:0;}
  .rep-toggle .rep-sw{position:relative;flex:none;width:34px;height:18px;margin-top:1px;border-radius:9px;background:var(--border);transition:background .15s;}
  .rep-toggle .rep-sw::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:var(--text-muted);transition:transform .15s,background .15s;}
  .rep-toggle input:checked + .rep-sw{background:color-mix(in srgb,var(--bronze) 55%,transparent);}
  .rep-toggle input:checked + .rep-sw::after{transform:translateX(16px);background:var(--bronze);}
  .rep-toggle input:focus-visible + .rep-sw{outline:2px solid var(--bronze);outline-offset:2px;}
  .rep-toggle em{display:block;font-style:normal;font-size:11px;color:var(--text-muted);margin-top:1px;}
  .rep-open{margin-top:auto;background:var(--bronze);color:#161618;border:0;border-radius:8px;font-weight:600;
    font-size:13px;padding:10px 14px;cursor:pointer;font-family:var(--font-sans);}
  .rep-open:hover{background:var(--bronze-bright);}
  .rep-open:disabled{opacity:0.45;cursor:default;background:var(--bg-surface);color:var(--text-muted);border:1px solid var(--border);}
  .rep-hint{font-size:11px;color:var(--text-muted);font-family:var(--font-mono);}
  /* Audit tab */
  .audit-head{margin:2px 0 18px;}
  .audit-head h2{font-size:15px;color:var(--text-primary);margin:0 0 5px;font-weight:600;letter-spacing:-0.01em;}
  .audit-sub{font-size:12.5px;color:var(--text-secondary);margin:0;max-width:70ch;line-height:1.5;}
  .audit-ico{vertical-align:-2px;}
  .audit-summary{display:flex;align-items:center;gap:16px;flex-wrap:wrap;background:var(--bg-panel);
    border:1px solid var(--border);border-radius:var(--radius);padding:13px 18px;margin-bottom:18px;}
  .audit-summary .as-lead{display:flex;align-items:center;gap:9px;font-size:13px;color:var(--text-secondary);}
  .audit-summary .as-lead b{color:var(--text-primary);font-weight:600;}
  .audit-summary.alarm{border-color:rgba(255,69,58,0.45);
    background:color-mix(in srgb,var(--red) 7%,var(--bg-panel));box-shadow:0 1px 14px rgba(255,69,58,0.10);}
  .audit-summary.alarm .as-lead{color:var(--red);}
  .audit-summary.alarm .as-lead b{color:var(--red);}
  .audit-summary .as-ok{color:var(--green);display:inline-flex;}
  .audit-summary .as-bad{color:var(--red);display:inline-flex;}
  .audit-summary .as-metrics{margin-left:auto;display:flex;gap:20px;}
  .audit-summary .as-metrics .m{font-size:12px;color:var(--text-muted);}
  .audit-summary .as-metrics .m b{color:var(--text-primary);font-family:var(--font-mono);font-size:13px;}
  .audit-op{background:var(--bg-panel);border:1px solid var(--border);border-radius:var(--radius);
    margin-bottom:14px;overflow:hidden;}
  .audit-op.tampered{border-color:rgba(255,69,58,0.5);}
  .audit-op-head{display:flex;align-items:center;gap:11px;padding:13px 18px;border-bottom:1px solid var(--border);}
  .audit-op.tampered .audit-op-head{background:color-mix(in srgb,var(--red) 8%,transparent);
    border-bottom-color:rgba(255,69,58,0.28);}
  /* padding:0 guards the fixed 26x26 box: the off/unknown state's class name is `empty`, which
     also matches the global empty-state rule `.empty{padding:60px 20px}` and, under border-box,
     would otherwise blow the badge out to ~41x121. Base rule wins on source order. */
  .audit-op-badge{width:26px;height:26px;padding:0;border-radius:7px;display:grid;place-items:center;flex:none;}
  .audit-op-badge.ok{background:rgba(48,209,88,0.13);border:1px solid rgba(48,209,88,0.4);color:var(--green);}
  .audit-op-badge.bad{background:rgba(255,69,58,0.13);border:1px solid rgba(255,69,58,0.4);color:var(--red);}
  .audit-op-badge.empty{background:var(--bg-surface);border:1px solid var(--border);color:var(--text-muted);}
  .audit-op-badge.local{background:var(--bronze-bg);border:1px solid rgba(192,138,62,0.4);color:var(--accent-text);}
  .audit-op-id{font-family:var(--font-mono);font-size:14px;color:var(--text-primary);font-weight:600;}
  .audit-op-state{font-size:10.5px;text-transform:uppercase;letter-spacing:0.07em;font-weight:600;}
  .audit-op-state.ok{color:var(--green);} .audit-op-state.bad{color:var(--red);}
  .audit-op-state.empty{color:var(--text-muted);}
  .audit-op-state.local{color:var(--accent-text);}
  /* Phase-2 signature pill: origin-proof verdict alongside the chain-state badge. */
  .sigchip{font-size:9.5px;text-transform:uppercase;letter-spacing:0.06em;font-weight:600;
    padding:2px 7px;border-radius:99px;border:1px solid var(--border);line-height:1.4;}
  .sigchip.ok{color:var(--green);border-color:rgba(48,209,88,0.4);background:rgba(48,209,88,0.1);}
  .sigchip.local{color:#c08a3e;border-color:rgba(192,138,62,0.4);background:rgba(192,138,62,0.1);}
  .sigchip.muted{color:var(--text-muted);}
  .sigchip.bad{color:var(--red);border-color:rgba(255,69,58,0.4);background:rgba(255,69,58,0.1);}
  .audit-op.localonly{border-color:rgba(192,138,62,0.4);}
  .audit-op.localonly .audit-op-head{background:color-mix(in srgb,var(--bronze) 6%,transparent);
    border-bottom-color:rgba(192,138,62,0.28);}
  .audit-op-note{padding:9px 18px;font-size:12px;color:var(--accent-text);line-height:1.5;
    background:var(--bronze-bg);border-bottom:1px solid rgba(192,138,62,0.2);}
  .audit-summary .as-local{color:var(--accent-text);display:inline-flex;}
  .audit-op-meta{margin-left:auto;display:flex;gap:16px;font-size:12px;color:var(--text-muted);}
  .audit-op-meta b{color:var(--text-secondary);font-family:var(--font-mono);}
  .audit-op-meta .blk b{color:var(--red);}
  .audit-op-warn{padding:9px 18px;font-size:12px;color:var(--red);line-height:1.5;
    background:color-mix(in srgb,var(--red) 6%,transparent);border-bottom:1px solid rgba(255,69,58,0.2);}
  .audit-table{width:100%;border-collapse:collapse;}
  .audit-table th,.audit-table td{text-align:left;padding:9px 14px;border-bottom:1px solid var(--border);vertical-align:top;}
  .audit-table tbody tr:last-child td{border-bottom:0;}
  .audit-table tbody tr:hover td{background:color-mix(in srgb,var(--text-primary) 3%,transparent);}
  .audit-table th{font-size:10.5px;text-transform:uppercase;letter-spacing:0.06em;color:var(--text-muted);font-weight:600;}
  .audit-table .c-seq{color:var(--text-muted);font-family:var(--font-mono);font-size:12px;width:38px;padding-top:11px;}
  .audit-table .c-time{color:var(--text-secondary);white-space:nowrap;font-family:var(--font-mono);font-size:11.5px;
    font-variant-numeric:tabular-nums;width:1%;padding-top:11px;}
  .audit-table .c-agent{color:var(--text-secondary);font-size:12.5px;white-space:nowrap;padding-top:10px;}
  .audit-cmd{font-family:var(--font-mono);font-size:12.5px;color:var(--text-primary);
    white-space:pre-wrap;word-break:break-word;line-height:1.5;}
  .audit-tgt{font-size:11px;color:var(--text-muted);margin-top:3px;}
  .audit-table .c-egress{color:var(--text-secondary);font-family:var(--font-mono);font-size:11.5px;white-space:nowrap;padding-top:11px;}
  /* command output: collapsed by default so the trail stays scannable; expands per row. */
  .audit-out{margin-top:5px;font-size:11px;}
  .audit-out>summary{cursor:pointer;color:var(--text-muted);font-family:var(--font-sans);
    font-size:10px;text-transform:uppercase;letter-spacing:0.05em;user-select:none;list-style:revert;}
  .audit-out>summary:hover{color:var(--text-secondary);}
  .audit-out-trunc{color:var(--text-muted);text-transform:none;letter-spacing:0;}
  .audit-out>pre{margin:6px 0 2px;padding:8px 10px;background:var(--bg-surface);border:1px solid var(--border);
    border-radius:6px;max-height:280px;overflow:auto;white-space:pre-wrap;word-break:break-word;
    font-family:var(--font-mono);font-size:11px;color:var(--text-secondary);line-height:1.45;}
  .ev{display:inline-block;font-size:10px;text-transform:uppercase;letter-spacing:0.04em;font-weight:600;
    padding:2px 8px;border-radius:99px;border:1px solid var(--border);color:var(--text-muted);white-space:nowrap;}
  .ev.executed{color:var(--green);border-color:rgba(48,209,88,0.32);}
  .ev.blocked{color:var(--red);border-color:rgba(255,69,58,0.4);background:color-mix(in srgb,var(--red) 9%,transparent);}
  .ev.rejected{color:var(--orange);border-color:rgba(255,159,10,0.35);}
  .audit-res{font-family:var(--font-mono);font-size:11.5px;color:var(--text-muted);white-space:nowrap;padding-top:11px;}
  .audit-res.bad{color:var(--red);}
  /* deconfliction — who's on what, collisions surfaced */
  .decon-sub{font-size:12px;color:var(--text-muted);margin:-6px 0 14px;}
  .deconlist{display:flex;flex-direction:column;gap:8px;}
  .deconrow{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:9px 12px;
    border:1px solid var(--border);border-radius:9px;background:var(--bg-surface);}
  .deconrow.hot{border-color:rgba(255,159,10,0.5);background:rgba(255,159,10,0.08);}
  .deconval{font-family:var(--font-mono);font-size:12.5px;color:var(--text-primary);margin-right:auto;}
  .deconval .eng{color:var(--text-muted);font-size:11px;margin-left:7px;}
  .deconops{display:flex;flex-wrap:wrap;align-items:center;gap:4px 14px;}
  /* deconfliction operator = flat colour-coded name (no pill/bubble), status-coloured. */
  .deconop{font-family:var(--font-mono);font-size:12px;font-weight:600;white-space:nowrap;}
  .decontag{font-family:var(--font-sans);font-size:9px;font-weight:700;letter-spacing:0.06em;
    color:var(--orange);border:1px solid rgba(255,159,10,0.5);border-radius:4px;padding:2px 6px;white-space:nowrap;}
  /* asset triage grid */
  .asset-count{font-family:var(--font-sans);font-size:11px;font-weight:600;color:var(--text-muted);margin-left:10px;letter-spacing:0.04em;}
  .asset-sub{font-family:var(--font-sans);font-size:12px;color:var(--text-muted);margin:2px 0 12px;}
  .asset-tools{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px;}
  .asset-search{flex:1;min-width:240px;font-family:var(--font-mono);font-size:13px;padding:8px 10px;
    background:var(--bg-surface);border:1px solid var(--border);border-radius:6px;color:var(--text-primary);}
  .asset-search:focus{outline:none;border-color:var(--bronze);}
  .asset-table td,.asset-table th{vertical-align:middle;}
  .asset-table .c-prio{width:64px;} .asset-table .c-sev{width:74px;}
  .prio{display:inline-flex;align-items:center;gap:6px;font-family:var(--font-mono);font-size:12px;font-weight:700;}
  .prio .bar{width:34px;height:5px;border-radius:3px;background:var(--bg-surface);overflow:hidden;}
  .prio .bar>i{display:block;height:100%;background:var(--bronze);}
  .techchip{display:inline-block;font-family:var(--font-mono);font-size:10px;color:var(--text-secondary);
    border:1px solid var(--border);border-radius:4px;padding:1px 5px;margin:1px 3px 1px 0;white-space:nowrap;}
  .cvechip{display:inline-block;font-family:var(--font-mono);font-size:10px;color:var(--text-secondary);margin-right:6px;}
  .cve-a{color:inherit;text-decoration:none;}
  .cve-a:hover{text-decoration:underline;}
  .kev{color:var(--red);font-weight:700;border:1px solid rgba(255,69,58,0.5);border-radius:4px;padding:0 4px;font-size:9px;margin-left:4px;}
  .sevdot{display:inline-block;font-family:var(--font-sans);font-size:9px;font-weight:700;letter-spacing:0.05em;
    padding:2px 6px;border-radius:4px;text-transform:uppercase;}
  .asset-link{color:inherit;cursor:pointer;text-decoration:underline dotted;text-underline-offset:2px;}
  .asset-link:hover{color:var(--bronze);}
  .asset-row{cursor:pointer;}
  .asset-row:hover{background:color-mix(in srgb,var(--text-primary) 4%,transparent);}
  /* asset detail modal */
  .modal-ov{position:fixed;inset:0;background:rgba(0,0,0,0.62);display:flex;align-items:flex-start;
    justify-content:center;padding:32px 16px;z-index:50;overflow:auto;}
  .modal-ov[hidden]{display:none;}   /* the class display:flex would otherwise override [hidden] */
  .modal-card{position:relative;background:var(--bg-panel);border:1px solid var(--border);border-radius:10px;
    max-width:1120px;width:100%;padding:22px 24px;box-shadow:0 20px 60px rgba(0,0,0,0.5);}
  /* Asset modal only: cap the card to the viewport and scroll its body INSIDE the card, so the whole
     modal (and its close button) always render on screen instead of overflowing off the bottom. Kept
     scoped to #asset_modal so the shorter settings modal keeps its plain overlay-scroll behaviour. */
  #asset_modal .modal-card{max-height:calc(100vh - 64px);display:flex;flex-direction:column;overflow:hidden;}
  #asset_modal_body{flex:1 1 auto;min-height:0;overflow:auto;margin:-4px -8px 0;padding:4px 8px 0;}
  .modal-x{position:absolute;top:12px;right:14px;background:none;border:none;color:var(--text-muted);
    font-size:22px;line-height:1;cursor:pointer;padding:2px 6px;z-index:1;}
  .modal-x:hover{color:var(--text-primary);}
  .modal-card h2{font-family:var(--font-mono);font-size:16px;margin:0 30px 2px 0;word-break:break-all;}
  .modal-card h3{font-family:var(--font-sans);font-size:11px;letter-spacing:0.08em;text-transform:uppercase;
    color:var(--text-muted);margin:16px 0 8px;border-top:1px solid var(--border);padding-top:12px;}
  .am-meta{font-family:var(--font-mono);font-size:12px;color:var(--text-muted);margin-bottom:10px;}
  .am-row{font-family:var(--font-sans);font-size:12px;margin:4px 0;}
  .am-row>b{color:var(--text-muted);font-weight:600;margin-right:6px;font-size:10px;letter-spacing:0.05em;text-transform:uppercase;}
  /* Findings — HC Report/Team grouped-severity format: collapsible buckets with hard square-ended
     severity-coloured underline headers, each finding expandable to its enrichment. */
  .am-sevgroup{margin-bottom:9px;}
  .am-sevhead{display:flex;align-items:center;gap:6px;width:100%;background:none;border:none;
    border-radius:0;padding:3px 0;margin:2px 0 6px;cursor:pointer;font-family:var(--font-mono);
    font-size:11px;text-transform:uppercase;letter-spacing:0.06em;}
  .am-sevhead .chev{flex-shrink:0;transition:transform 0.15s;}
  .am-sevgroup[data-open="1"] .am-sevhead .chev{transform:rotate(90deg);}
  .am-sevbody{display:none;}
  .am-sevgroup[data-open="1"] .am-sevbody{display:block;}
  .am-frow{border:1px solid var(--border);border-radius:6px;margin-bottom:6px;overflow:hidden;}
  .am-frow-h{display:flex;align-items:center;gap:8px;padding:7px 10px;cursor:pointer;flex-wrap:wrap;
    width:100%;background:none;border:none;text-align:left;font:inherit;color:inherit;}
  .am-frow-h .chev{flex-shrink:0;color:var(--text-muted);transition:transform 0.15s;}
  .am-frow[data-open="1"] .am-frow-h .chev{transform:rotate(90deg);}
  .am-frow-h .ftitle{font-family:var(--font-sans);font-size:13px;color:var(--text-primary);}
  .am-frow-h .fasset{font-family:var(--font-mono);font-size:11px;color:var(--text-muted);word-break:break-all;}
  .am-frow-h .fcvss{font-family:var(--font-mono);font-size:10px;color:var(--text-muted);}
  .am-frow-h .fsrc{font-family:var(--font-mono);font-size:10px;color:var(--text-muted);margin-left:auto;}
  .am-fdetail{display:none;padding:2px 12px 11px 30px;}
  .am-frow[data-open="1"] .am-fdetail{display:block;}
  .am-fdetail div{font-family:var(--font-sans);font-size:12px;color:var(--text-secondary);margin:3px 0;line-height:1.45;}
  .am-fdetail div>b{color:var(--text-muted);font-size:10px;letter-spacing:0.04em;text-transform:uppercase;margin-right:6px;}
  .am-fdetail .mono{font-family:var(--font-mono);font-size:11px;color:var(--text-primary);word-break:break-all;}
  /* Tactical Bento asset-detail layout */
  .bento-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:14px;}
  .bento-box{background:var(--bg-surface);border:1px solid var(--border);border-radius:8px;
    padding:12px 14px;min-width:0;}
  .bento-box.span-all{grid-column:1/-1;}
  .bento-h{font-family:var(--font-sans);font-size:10px;letter-spacing:0.09em;text-transform:uppercase;
    color:var(--text-muted);font-weight:600;margin:0 0 9px;border-bottom:1px solid var(--border);padding-bottom:7px;}
  .bento-box .am-row{margin:5px 0;}
  .bento-scroll{max-height:340px;overflow:auto;}
  .bento-tbl{width:100%;border-collapse:collapse;font-family:var(--font-mono);font-size:11px;}
  .bento-tbl th{text-align:left;color:var(--text-muted);font-weight:600;font-size:9px;letter-spacing:0.05em;
    text-transform:uppercase;padding:2px 8px 4px 0;border-bottom:1px solid var(--border);}
  .bento-tbl td{padding:3px 8px 3px 0;color:var(--text-secondary);vertical-align:top;word-break:break-all;}
  .bento-tbl td:first-child{color:var(--text-primary);white-space:nowrap;}
  .kvrow{display:flex;gap:8px;font-family:var(--font-mono);font-size:11px;margin:3px 0;line-height:1.4;}
  .kvrow>span.k{color:var(--text-muted);flex:0 0 auto;min-width:88px;max-width:150px;word-break:break-all;}
  .kvrow>span.v{color:var(--text-secondary);flex:1 1 auto;min-width:0;word-break:break-all;}
  @media(max-width:820px){.bento-grid{grid-template-columns:1fr;}}
  /* funnel scan output + sub-sections (readable, not raw JSON) */
  .bento-sub{font-family:var(--font-sans);font-size:9px;letter-spacing:0.07em;text-transform:uppercase;
    color:var(--text-muted);font-weight:600;margin:12px 0 5px;}
  .bento-tbl td.wrap{white-space:normal;word-break:break-word;}
  .am-pre{font-family:var(--font-mono);font-size:11px;color:var(--text-secondary);white-space:pre-wrap;
    word-break:break-word;margin:5px 0 0;line-height:1.45;max-height:240px;overflow:auto;
    background:var(--bg-panel);border:1px solid var(--border);border-radius:6px;padding:8px 10px;}
  .am-scan{border:1px solid var(--border);border-radius:6px;padding:9px 11px;margin-bottom:9px;}
  .am-scan:last-child{margin-bottom:0;}
  .am-scan-h{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:4px;}
  .am-scan-cmd{font-family:var(--font-mono);font-size:11px;color:var(--text-primary);
    word-break:break-all;margin:3px 0;line-height:1.4;}
  .am-scan-cmd .k{color:var(--bronze);margin-right:5px;}
  .am-scan-tgt{font-size:11px;margin:2px 0 0;}
  .am-scan-sub{font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--text-secondary);
    margin:12px 0 7px;padding-top:9px;border-top:1px solid var(--border);}
  /* command-only asset: no scan blobs above, so drop the separator (it read as an empty box) */
  .am-scan-sub:first-child{margin-top:0;padding-top:0;border-top:0;}
  /* Tags matched to the Hannibal client Chip: neutral by default (bg-surface + border), color
     only for meaning (CVEs red, severity red/yellow). Colored = tinted border+text, no fill. */
  .tag{display:inline-block;font-family:var(--font-mono);font-size:11px;line-height:1.5;
    padding:1px 7px;margin:0 5px 5px 0;border-radius:4px;border:1px solid;white-space:nowrap;}
  .tag.tag-n{color:var(--text-secondary);background:var(--bg-surface);border-color:var(--border);}
  .tag b{font-weight:700;}
  /* Scrollbars matched to the Hannibal client. */
  *{scrollbar-width:thin;scrollbar-color:color-mix(in srgb,var(--text-muted) 45%,transparent) transparent;}
  ::-webkit-scrollbar{width:8px;height:8px;}
  ::-webkit-scrollbar-track{background:transparent;}
  ::-webkit-scrollbar-thumb{background:color-mix(in srgb,var(--text-muted) 45%,transparent);
    border-radius:8px;border:2px solid transparent;background-clip:padding-box;}
  ::-webkit-scrollbar-thumb:hover{background:color-mix(in srgb,var(--text-muted) 70%,transparent);background-clip:padding-box;}
  /* coverage tab: operator progress */
  .oprog{display:flex;flex-direction:column;gap:2px;}
  .oprog-card{padding:12px 0;border-bottom:1px solid var(--border);}
  .oprog-card:last-child{border-bottom:none;}
  .oprog-head{display:flex;align-items:center;gap:10px;margin-bottom:8px;}
  .oprog-name{font-family:var(--font-mono);font-size:12.5px;color:var(--text-primary);}
  .oprog-count{font-family:var(--font-mono);font-size:11px;color:var(--text-muted);margin-left:auto;}
  .oprog-bar{height:8px;border-radius:5px;background:var(--bg-surface);overflow:hidden;display:flex;margin-bottom:8px;}
  .oprog-bar>i{display:block;height:100%;}
  .oprog-bar .seg-done{background:var(--green);}
  .oprog-bar .seg-wip{background:var(--blue);}
  .oprog-bar .seg-asgn{background:color-mix(in srgb, var(--text-muted) 45%, transparent);}
  /* coverage status chips */
  .covstat{display:inline-block;font-family:var(--font-mono);font-size:10px;font-weight:600;letter-spacing:0.04em;
    padding:2px 8px;border-radius:4px;text-transform:uppercase;white-space:nowrap;}
  .covstat.s-done{color:var(--green);border:1px solid rgba(48,209,88,0.4);}
  .covstat.s-wip{color:var(--blue);border:1px solid rgba(10,132,255,0.4);}
  .covstat.s-asgn{color:var(--text-muted);border:1px solid var(--border);}
  .covstat.s-none{color:var(--orange);border:1px solid rgba(255,159,10,0.4);}
  /* coverage ring */
  .cov-ring{position:relative;width:68px;height:68px;flex:0 0 auto;}
  .cov-ring svg{display:block;}
  .cov-ring .ring-label{position:absolute;inset:0;display:grid;place-items:center;
    font-family:var(--font-mono);font-size:17px;font-weight:600;color:var(--text-primary);}
  /* settings panel */
  .cp-gear{background:none;border:none;color:var(--text-muted);cursor:pointer;padding:4px;
    display:grid;place-items:center;border-radius:6px;transition:color .15s;}
  .cp-gear:hover{color:var(--accent-text);}
  .cp-refresh{background:none;border:none;color:var(--text-muted);cursor:pointer;padding:4px;
    display:grid;place-items:center;border-radius:6px;transition:color .15s;}
  .cp-refresh:hover{color:var(--accent-text);}
  .cp-refresh:disabled{cursor:default;opacity:.6;}
  .cp-refresh.spin svg{animation:cp-spin .7s linear infinite;transform-origin:50% 50%;}
  @keyframes cp-spin{to{transform:rotate(360deg);}}
  .am-wd{margin-left:auto;background:none;border:1px solid color-mix(in srgb,var(--red) 40%,var(--border));
    color:color-mix(in srgb,var(--red) 80%,var(--text-primary));font-size:11px;padding:2px 8px;
    border-radius:5px;cursor:pointer;transition:background .15s,border-color .15s;}
  .am-wd:hover{background:color-mix(in srgb,var(--red) 12%,transparent);border-color:var(--red);}
  .eng-card{position:relative;}
  .eng-card.archived{opacity:.55;}
  .eng-arch{position:absolute;top:6px;right:6px;background:none;border:none;color:var(--text-muted);
    font-size:12px;line-height:1;cursor:pointer;padding:2px 4px;border-radius:4px;opacity:0;
    transition:opacity .12s,color .15s;}
  .eng-card:hover .eng-arch,.eng-card.archived .eng-arch{opacity:.7;}
  .eng-arch:hover{color:var(--accent-text);opacity:1;}
  .eng-card .eng-card-name{padding-right:16px;}   /* reserve room for the absolute archive button */
  .arch-toggle{margin-left:auto;background:none;border:1px solid var(--border);color:var(--text-muted);
    font-size:10px;padding:1px 7px;border-radius:5px;cursor:pointer;}
  .arch-toggle.on{color:var(--accent-text);border-color:color-mix(in srgb,var(--bronze) 55%,var(--border));
    background:var(--bronze-bg);}
  /* Settings tab (mimics HC SettingsPanel): a horizontal sub-tab bar over the active section,
     rendered as a normal in-page panel — the whole page scrolls like the other tabs, not a modal.
     Reuses the .tab/.tab-ico chrome for the sub-tabs. */
  /* Sub-tab strip mirrors the main nav's thickness: the pills sit flush at the top with a
     ~10px gap to the underline (same as the nav row -> its divider), not the taller padded band
     it used to be. A small negative top margin tucks it closer under the nav. */
  .stabs{display:flex;gap:4px;flex-wrap:wrap;border-bottom:1px solid var(--border);
    padding:0 0 10px;margin:-6px 0 16px;}
  .settings-content .sgroup{max-width:760px;}
  /* The gear behaves as the Settings tab; give it the same active treatment as a nav tab. */
  .cp-gear.active{color:var(--accent-text);background:var(--bronze-bg);}
  .sgroup{margin-bottom:18px;}
  .srow{display:flex;align-items:center;gap:12px;margin-bottom:9px;font-size:12px;color:var(--text-secondary);}
  .srow label{min-width:90px;font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:var(--text-muted);}
  .srow select{background:var(--bg-surface);color:var(--text-primary);border:1px solid var(--border);
    border-radius:6px;padding:5px 8px;font-family:var(--font-sans);font-size:12px;}
  /* Segmented "slider" appearance control — matches HC SettingsPanel: one pill
     container, transparent segments, solid themeable accent on the active one. */
  .mode-btns{display:inline-flex;gap:6px;padding:4px;border-radius:10px;background:var(--bg-elevated);border:1px solid var(--border);}
  .mode-btn{display:inline-flex;align-items:center;gap:7px;background:transparent;border:none;color:var(--text-secondary);
    padding:7px 16px;border-radius:7px;cursor:pointer;font-family:var(--font-sans);font-size:12px;font-weight:600;
    transition:background .15s ease,color .15s ease;}
  .mode-btn:hover:not(.active):not(.locked){color:var(--text-primary);background:var(--bg-surface);}
  .mode-btn svg{opacity:.9;}
  .mode-btn.active{color:#fff;background:var(--bronze);}
  .mode-btn.locked{opacity:.6;cursor:default;color:var(--text-muted);}
  .mode-btn.locked:hover{background:transparent;}
  .theme-grid{display:flex;flex-direction:column;gap:6px;margin-top:2px;flex:1;}
  .theme-head,.theme-row{display:flex;align-items:center;gap:10px;}
  .theme-hlabel{width:66px;flex:0 0 66px;font-family:var(--font-mono);font-size:11px;
    text-transform:uppercase;letter-spacing:0.05em;color:var(--text-secondary);}
  .theme-head>span:not(.theme-hlabel){flex:1;text-align:center;font-family:var(--font-mono);
    font-size:9px;text-transform:uppercase;letter-spacing:0.08em;color:var(--text-muted);}
  .tsw{flex:1;height:22px;padding:0;border-radius:5px;cursor:pointer;border:2px solid transparent;
    transition:border-color .12s,transform .1s;}
  .tsw:hover{transform:translateY(-1px);border-color:rgba(255,255,255,0.45);}
  .tsw.active{border-color:#fff;box-shadow:0 0 0 1px rgba(0,0,0,0.35);}
  .notif-row{display:flex;align-items:center;gap:10px;margin-bottom:7px;font-size:12px;color:var(--text-secondary);}
  .notif-row input[type="checkbox"]{accent-color:var(--bronze);}
  /* lead-account form */
  .srow input[type="text"],.srow input[type="password"]{background:var(--bg-surface);color:var(--text-primary);
    border:1px solid var(--border);border-radius:6px;padding:5px 8px;font-size:13px;font-family:inherit;min-width:200px;}
  .acct-save{background:var(--bg-surface);color:var(--text-primary);border:1px solid var(--border);border-radius:6px;
    padding:6px 14px;font-size:13px;cursor:pointer;font-family:var(--font-mono);letter-spacing:0.04em;}
  .acct-save:hover{border-color:var(--accent-text);color:var(--accent-text);}
  .acct-msg{font-size:12px;color:var(--text-muted);}
  .acct-msg.ok{color:var(--accent-text);}
  .acct-msg.err{color:var(--danger,#c0392b);}
  .notif-main{font-weight:500;color:var(--text-primary);}
  .notif-denied{font-size:11px;color:var(--text-muted);font-style:italic;}
  /* server-push alerts (notifier) form */
  .svr-alerts{border-top:1px solid var(--border);padding-top:16px;margin-top:4px;}
  .srv-h{font-size:13px;font-weight:600;color:var(--text-primary);margin-bottom:12px;}
  .srv-sub{display:block;font-size:11px;font-weight:400;color:var(--text-muted);margin-top:2px;
    text-transform:none;letter-spacing:0;}
  .na-status{font-size:11px;color:var(--text-secondary);margin-bottom:12px;}
  .na-on{color:var(--accent-text);font-weight:600;}
  .na-off{color:var(--text-muted);font-weight:600;}
  .na-sep{font-size:10px;text-transform:uppercase;letter-spacing:0.08em;color:var(--text-muted);
    font-weight:600;margin:14px 0 8px;}
  .na-events{display:flex;flex-wrap:wrap;gap:4px 20px;}
  .na-events .notif-row{margin-bottom:4px;}
  .svr-alerts .acct-save[disabled]{opacity:.5;cursor:default;}
  .na-reset{color:var(--text-muted);}
  .na-reset:hover{color:var(--red);border-color:var(--red);}
  /* guided "how to enable" runbook under an off Health check (encryption / mirror) */
  .hl-guide{margin:10px 0 2px;font-size:12px;}
  .hl-guide summary{cursor:pointer;color:var(--accent-text);font-weight:600;font-size:11px;
    text-transform:uppercase;letter-spacing:0.05em;list-style:none;}
  .hl-guide summary::-webkit-details-marker{display:none;}
  .hl-guide summary::before{content:'\25B8 ';color:var(--text-muted);}
  .hl-guide[open] summary::before{content:'\25BE ';}
  .hl-guide code{white-space:pre-wrap;}
  .hl-warn{margin:8px 0 0;font-size:11px;color:var(--yellow);line-height:1.5;}
  .hl-note{margin:6px 0 2px;font-size:11px;color:var(--text-muted);font-style:italic;}
  @media(max-width:560px){.srow{flex-wrap:wrap;}.theme-hlabel{width:52px;flex:0 0 52px;}}
  /* ===== CP BRANDING LAYER — ideas 1/3/4/5/7. Gated by body.cp-brand (dashboard.CP_BRAND).
     Inert without that class; remove this block + the splash/watermark DOM + brand_assets.py to fully revert. ===== */
  .cp-watermark{display:none;}
  /* (1) faint war-elephant watermark, bottom-right, behind content */
  body.cp-brand .cp-watermark{display:block;position:fixed;right:-13%;bottom:-18%;
    width:min(112vh,1180px);height:min(112vh,1180px);background:var(--bronze);opacity:0.08;
    pointer-events:none;z-index:0;
    -webkit-mask:var(--cp-elephant) center/contain no-repeat;mask:var(--cp-elephant) center/contain no-repeat;}
  body.cp-brand main.wrap{position:relative;z-index:1;}
  /* Header sits ABOVE main so the engagement-picker dropdown (which lives in the header)
     is never painted behind the tab content — both were z-index:1, so main (later in the
     DOM) covered the menu. Modals (z-index:50) and the splash (z-index:80) still win. */
  body.cp-brand header{position:relative;z-index:3;}
  /* keep the page from shifting between tabs (a scrollbar appearing/disappearing) */
  html{scrollbar-gutter:stable;}
  /* (4) signal-fire status beacon — ember when live, cold when paused/offline */
  body.cp-brand .live .dot{background:radial-gradient(circle at 50% 34%,var(--bronze-bright),var(--bronze) 58%,var(--bronze-dim));
    box-shadow:0 0 6px 1px color-mix(in srgb,var(--bronze-bright) 65%,transparent);animation:cpEmber 1.8s ease-in-out infinite;}
  body.cp-brand .live.paused .dot,body.cp-brand .live.off .dot{background:var(--text-muted);box-shadow:none;animation:none;}
  @keyframes cpEmber{0%,100%{box-shadow:0 0 5px 1px color-mix(in srgb,var(--bronze-bright) 55%,transparent);}50%{box-shadow:0 0 10px 2px color-mix(in srgb,var(--bronze-bright) 85%,transparent);}}
  @media(prefers-reduced-motion:reduce){body.cp-brand .live .dot{animation:none;}}
  /* (7) war-room empty/loading states (scoped to big empties, not the audit badges) */
  body.cp-brand .empty .big{font-family:var(--font-sans);font-weight:600;letter-spacing:0.04em;color:var(--accent-text);font-size:18px;}
  /* (5) intro splash — ported verbatim from the Hannibal app's cinematic intro (crest hero, march bar, friezes) */
  .splash{position:fixed;inset:0;z-index:80;display:none;flex-direction:column;align-items:center;justify-content:center;
    overflow:hidden;cursor:pointer;background:var(--bg-black);
    background-image:radial-gradient(ellipse at center,color-mix(in srgb,var(--bronze) 16%,transparent) 0%,transparent 62%);}
  body.cp-brand .splash{display:flex;}
  .splash.leaving{opacity:0;transform:scale(1.015);transition:opacity 0.42s var(--ease-out),transform 0.42s var(--ease-out);pointer-events:none;}
  .splash-frieze{position:absolute;top:0;bottom:0;width:38%;max-width:520px;display:flex;align-items:center;opacity:0;color:var(--bronze);}
  .splash-frieze.left{left:0;animation:splashFriezeL 0.9s var(--ease-out) 0.15s both;}
  .splash-frieze.right{right:0;animation:splashFriezeR 0.9s var(--ease-out) 0.15s both;}
  .splash-frieze svg{height:46px;width:100%;display:block;}
  .splash-core{position:relative;z-index:1;display:flex;flex-direction:column;align-items:center;gap:14px;padding:0 24px;}
  .splash-hero{height:clamp(440px,78vh,780px);aspect-ratio:1331/1400;width:auto;position:relative;
    background-color:var(--bronze);background-image:var(--cp-crest);background-size:contain;background-position:center;background-repeat:no-repeat;background-blend-mode:multiply;
    -webkit-mask-image:var(--cp-crest);mask-image:var(--cp-crest);-webkit-mask-size:contain;mask-size:contain;-webkit-mask-position:center;mask-position:center;-webkit-mask-repeat:no-repeat;mask-repeat:no-repeat;
    filter:drop-shadow(0 10px 34px color-mix(in srgb,var(--bronze) 30%,transparent));animation:splashEmerge 1.25s var(--ease-out) both;}
  .splash-hero::after{content:'';position:absolute;left:-5%;right:-5%;top:0;height:32%;
    background:linear-gradient(180deg,transparent 0%,color-mix(in srgb,var(--bronze-bright) 75%,#fff4e2) 50%,transparent 100%);
    mix-blend-mode:screen;opacity:0;pointer-events:none;animation:splashSweep 1.15s var(--ease-out) 0.3s both;}
  .splash-bar{width:clamp(140px,22vw,240px);height:2px;margin-top:8px;background:color-mix(in srgb,var(--text-muted) 24%,transparent);border-radius:2px;overflow:hidden;animation:splashFade 0.6s var(--ease-out) 0.6s both;}
  .splash-bar span{display:block;height:100%;width:100%;transform-origin:left center;background:linear-gradient(90deg,var(--bronze),var(--bronze-bright));animation:splashMarch 2.05s cubic-bezier(0.65,0,0.35,1) 0.35s both;}
  .splash-skip{position:absolute;bottom:clamp(18px,5vh,40px);font-family:var(--font-mono);font-size:11px;letter-spacing:0.14em;color:var(--text-muted);opacity:0;animation:splashFade 0.8s var(--ease-out) 1.4s both;}
  @keyframes splashEmerge{from{opacity:0;transform:scale(1.06);filter:brightness(0.4) drop-shadow(0 8px 24px transparent);}to{opacity:1;transform:scale(1);filter:brightness(1) drop-shadow(0 8px 24px color-mix(in srgb,var(--bronze) 34%,transparent));}}
  @keyframes splashSweep{0%{opacity:0;transform:translateY(-90%);}30%{opacity:0.65;}100%{opacity:0;transform:translateY(330%);}}
  @keyframes splashFade{from{opacity:0;}to{opacity:1;}}
  @keyframes splashMarch{from{transform:scaleX(0);}to{transform:scaleX(1);}}
  @keyframes splashFriezeL{from{opacity:0;transform:translateX(-24px);}to{opacity:0.22;transform:translateX(0);}}
  @keyframes splashFriezeR{from{opacity:0;transform:scaleX(-1) translateX(-24px);}to{opacity:0.22;transform:scaleX(-1) translateX(0);}}
  /* ===== END CP BRANDING LAYER ===== */
</style><script>/* Apply the saved mode + accent BEFORE first paint so a non-default theme never
flashes the default (bronze/dark) first. The accent vars are persisted by _applyAccent. */
(function(){try{var d=document.documentElement;
  var m=localStorage.getItem('cp.mode');
  if(m==='light'||m==='dark'||(m==='beige'&&localStorage.getItem('cp.beige')==='1'))d.setAttribute('data-mode',m);
  var a=localStorage.getItem('cp.accentvars');
  if(a){var v=JSON.parse(a),s=d.style;
    s.setProperty('--bronze',v[0]);s.setProperty('--bronze-bright',v[1]);
    s.setProperty('--bronze-dim',v[2]);s.setProperty('--bronze-bg','rgba('+v[3]+',0.14)');}
}catch(e){}})();</script></head>
<body__BODYATTR__>
<!-- CP branding layer (ideas 1/5) — intro splash + war-elephant watermark. Inert unless body.cp-brand. -->
<div class="splash cinematic" role="presentation" aria-hidden="true">
  <div class="splash-frieze left" aria-hidden="true">__MEANDER__</div>
  <div class="splash-frieze right" aria-hidden="true">__MEANDER__</div>
  <div class="splash-core">
    <div class="splash-hero" aria-hidden="true"></div>
    <div class="splash-bar" aria-hidden="true"><span></span></div>
  </div>
  <div class="splash-skip">click or press any key to skip</div>
</div>
<div class="cp-watermark" aria-hidden="true"></div>
<header>
  <h1 class="sr-only">Hannibal Command Post</h1>
  <div class="cp-header">
    <div class="frieze left" aria-hidden>__MEANDER__</div>
    <div class="frieze right" aria-hidden>__MEANDER__</div>
    <div class="cp-title">
      <div class="logo" data-text="COMM&#916;&#928;D POST" role="img" aria-label="Command Post">COMM&#916;&#928;D POST</div>
      <div class="status-text">E&#928;G&#916;GEME&#928;T COMM&#916;&#928;D CE&#928;TER</div>
    </div>
  </div>
  <div class="subbar"><div class="subbar-in">
    <nav class="tabs" role="tablist" aria-label="Views">
      <button class="tab active" id="tab-overview" role="tab" aria-selected="true" onclick="showTab('overview')"><span class="tab-ico"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><path d="M12 3c2.4 1.4 3.6 3.7 3.6 5.6 0 2.3-1.6 3.9-3.6 3.9s-3.6-1.6-3.6-3.9C8.4 6.7 9.6 4.4 12 3Z"/></g><path d="M12 21V10.5"/><path d="M12 3c2.4 1.4 3.6 3.7 3.6 5.6 0 2.3-1.6 3.9-3.6 3.9s-3.6-1.6-3.6-3.9C8.4 6.7 9.6 4.4 12 3Z"/><ellipse cx="12" cy="8.2" rx="1.7" ry="2.2"/><circle cx="12" cy="8.4" r="0.6" fill="currentColor" stroke="none"/><path d="M12 13.5 9.5 14.7M12 13.5 14.5 14.7M12 16.5 10 17.6M12 16.5 14 17.6"/></svg></span>Overview</button>
      <button class="tab" id="tab-assets" role="tab" aria-selected="false" onclick="showTab('assets')"><span class="tab-ico"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><path d="M8.6 20.5 9 8.5a3 3 0 0 1 6 0l.4 12Z"/></g><path d="M5 20.5h14"/><path d="M8.6 20.5 9 8.5a3 3 0 0 1 6 0l.4 12"/><circle cx="12" cy="6.6" r="0.7"/><path d="M9.6 12.5h4.8M9.7 15.5h4.6"/></svg></span>Assets</button>
      <button class="tab" id="tab-coverage" role="tab" aria-selected="false" onclick="showTab('coverage')"><span class="tab-ico"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><circle cx="12" cy="12" r="1.6"/></g><circle cx="12" cy="12" r="8.4"/><circle cx="12" cy="12" r="1.6"/><path d="M12 3.6v4.8M12 15.6v4.8M3.6 12h4.8M15.6 12h4.8M6.1 6.1 9.5 9.5M14.5 14.5 17.9 17.9M17.9 6.1 14.5 9.5M9.5 14.5 6.1 17.9"/></svg></span>Coverage</button>
      <button class="tab" id="tab-audit" role="tab" aria-selected="false" onclick="showTab('audit')"><span class="tab-ico"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><path d="M12 3.5c2.6 3.2 4.2 5.2 4.2 8.1a4.2 4.2 0 0 1-8.4 0c0-1.6.7-2.8 1.6-3.8.7 1 .3 2.3-.1 2.9C11.6 8 12 6 12 3.5Z"/></g><path d="M12 3.5c2.6 3.2 4.2 5.2 4.2 8.1a4.2 4.2 0 0 1-8.4 0c0-1.6.7-2.8 1.6-3.8.7 1 .3 2.3-.1 2.9C11.6 8 12 6 12 3.5Z"/><path d="M7.5 20.5h9M8.6 20.5 9.1 17.5h5.8l.5 3"/></svg></span>Audit</button>
      <button class="tab" id="tab-operators" role="tab" aria-selected="false" onclick="showTab('operators')"><span class="tab-ico"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><path d="M8.5 6.5h7v6h-7Z"/></g><path d="M12 21V4"/><path d="M12 4 10.9 6h2.2Z"/><path d="M8 6.5h8"/><path d="M8.5 6.5v6h7v-6"/><path d="M10 9h4M10 11h3"/><path d="M8.5 12.5 9.5 14M15.5 12.5 14.5 14M12 12.5V14"/></svg></span>Operators</button>
      <button class="tab" id="tab-report" role="tab" aria-selected="false" onclick="showTab('report')"><span class="tab-ico"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><path d="M7.2 4.8C4.3 9 4.5 16 8.5 20H15.5C19.5 16 19.7 9 16.8 4.8 14.6 6 9.4 6 7.2 4.8Z"/></g><path d="M8.5 20C4.5 16 4.3 9 7.2 4.8"/><path d="M15.5 20C19.5 16 19.7 9 16.8 4.8"/><path d="M7.2 4.8C9.4 6 14.6 6 16.8 4.8"/><path d="M8.5 20H15.5"/><path d="M9.6 18.4 10 6.6M12 18.4 12 6.1M14.4 18.4 14 6.6"/></svg></span>Report</button>
    </nav>
    <div id="picker" class="eng-picker" style="display:none">
      <button type="button" id="picker-btn" class="eng-picker-btn" aria-haspopup="listbox" aria-expanded="false" aria-label="Switch active engagement" onclick="togglePicker()">
        <span class="eng-picker-mark" aria-hidden="true">&#9672;</span>
        <span class="eng-picker-label" id="picker-label">Engagement</span>
        <svg class="eng-picker-chev" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>
      </button>
      <div id="picker-menu" class="eng-picker-menu" role="listbox" aria-label="Active engagement" hidden>
        <div class="eng-menu-head"><span class="eng-picker-mark" aria-hidden="true">&#9672;</span>Engagements<button type="button" id="arch-toggle" class="arch-toggle" aria-pressed="false" onclick="toggleShowArchived()" title="Show archived engagements">Show Archived</button></div>
        <div id="picker-list" class="eng-picker-list"></div>
      </div>
    </div>
    <button class="cp-refresh" id="refresh-btn" onclick="refreshActive()" title="Refresh data" aria-label="Refresh data">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
    </button>
    <button class="cp-gear" id="tab-settings" aria-pressed="false" onclick="showTab('settings')" title="Settings" aria-label="Settings">
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3.2"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
    </button>
    <div class="live" role="status" aria-live="polite"><span class="dot" aria-hidden="true"></span><span id="livetext">Live</span></div>
  </div></div>
</header>
<main class="wrap">
  <div id="app"><div class="empty"><div class="big">Loading engagement&hellip;</div></div></div>
  <div id="assets" hidden>
    <div id="assets_empty" class="empty" hidden></div>
    <section class="opcard">
      <h2>Assets<span id="asset_count" class="asset-count"></span></h2>
      <div class="asset-sub">Every host &amp; page in this engagement, worst-first &middot; filter by name, tech or CVE. Click a row for full detail.</div>
      <div class="asset-tools">
        <input id="asset_q" class="asset-search" placeholder="Filter&hellip; e.g. wordpress, 10.13.37, CVE-2021-26855" oninput="renderAssets()" autocomplete="off">
      </div>
      <table class="optable asset-table">
        <thead><tr>
          <th>Asset</th><th class="c-prio">Prio</th><th>Type</th><th>CVEs</th><th class="c-sev">Sev</th><th>On It</th>
        </tr></thead>
        <tbody id="asset_rows"><tr><td colspan="6" class="opempty">Loading&hellip;</td></tr></tbody>
      </table>
    </section>
  </div>
  <div id="operators" hidden>
    <div id="operators_empty" class="empty" hidden></div>
    <section class="opcard">
      <h2>Invite an Operator</h2>
      <div class="oprow">
        <label>Operator ID<input id="op_id" placeholder="e.g. dana" autocomplete="off"></label>
        <label>Engagements (Comma-Separated)<input id="op_engs" placeholder="Cannae, Zama"></label>
        <button id="op_issue" onclick="opIssue()">Issue Join Token</button>
      </div>
      <div id="op_msg" class="opmsg"></div>
      <div id="op_token" class="optoken"></div>
    </section>
    <section class="opcard">
      <h2>Roster</h2>
      <div id="op_rmsg" class="opmsg"></div>
      <table class="optable"><thead><tr><th>Operator</th><th>Status</th><th>Engagements</th><th>Actions</th></tr></thead>
        <tbody id="op_roster"><tr><td colspan="4" class="opempty">Loading&hellip;</td></tr></tbody></table>
    </section>
    <section class="opcard">
      <h2>Assign Work</h2>
      <div class="oprow">
        <label>Operator<select id="as_op" class="opsel" onchange="asOnOperator()"><option value="">select operator&hellip;</option></select></label>
        <label>Engagement<select id="as_eng" class="opsel" onchange="asOnEngagement()" disabled><option value="">select operator first&hellip;</option></select></label>
        <label>Type<select id="as_type" class="opsel" onchange="asOnType()"><option value="cve">CVE</option><option value="host">Host</option><option value="ip">IP</option><option value="asset">Asset</option></select></label>
        <label>Target<input id="as_val" list="as_val_dl" placeholder="CVE-2021-26855" autocomplete="off"><datalist id="as_val_dl"></datalist></label>
        <label>Note<input id="as_note" placeholder="optional"></label>
        <button id="as_btn" onclick="opAssign()">Assign</button>
      </div>
      <div id="as_msg" class="opmsg"></div>
      <table class="optable"><thead><tr><th>Operator</th><th>Target</th><th>Note</th><th>Status</th></tr></thead>
        <tbody id="as_list"><tr><td colspan="4" class="opempty">No assignments yet.</td></tr></tbody></table>
    </section>
    <section class="opcard">
      <h2>Sync Mode</h2>
      <div class="decon-sub">Per-engagement, LEAD WINS: sets how every enrolled operator&rsquo;s Hannibal syncs this engagement. <b>Auto</b> pushes findings and pulls team data automatically; <b>Manual</b> leaves it to each operator&rsquo;s push/pull buttons. An operator can still hard-disable sync locally.</div>
      <div class="oprow">
        <span id="sync_eng_label" class="sync-eng"></span>
        <button id="sync_auto" onclick="setSyncMode('auto')">Auto</button>
        <button id="sync_manual" onclick="setSyncMode('manual')">Manual</button>
      </div>
      <div id="sync_msg" class="opmsg"></div>
    </section>
    <section class="opcard">
      <h2>Deconfliction<button id="decon_dl" class="ghost" style="float:right" onclick="exportDecon()" title="Download the deconfliction map as CSV for the engagement report">Download CSV</button></h2>
      <div class="decon-sub">Who&rsquo;s on what, per target &middot; collisions first, so nobody double-works a host.</div>
      <div id="decon_list"><div class="opempty">Loading&hellip;</div></div>
    </section>
  </div>
  <div id="coverage" hidden>
    <div id="cov_board"></div>
    <div class="grid" id="cov_panels"></div>
  </div>
  <div id="audit" hidden>
    <div class="audit-head">
      <h2>Operator Audit Log</h2>
      <p class="audit-sub">Every command each operator ran, synced from their local Hannibal audit log. Each operator&rsquo;s log is hash-chained on arrival, so an edit, reorder, or drop after sync trips verification.</p>
    </div>
    <div id="audit_msg" class="opmsg"></div>
    <div id="audit_body"><div class="opempty">Loading&hellip;</div></div>
  </div>
  <div id="report" hidden>
    <div class="audit-head">
      <h2>Report Deliverables</h2>
      <p class="audit-sub">Client-facing and internal reports for the selected engagement, built by Hannibal&rsquo;s own report engine. Each one opens in a new tab, so save it as a PDF from your browser. The reports use this dashboard&rsquo;s live palette.</p>
    </div>
    <div id="report_msg" class="opmsg"></div>
    <div id="report_body" class="rep-grid">
      <!-- Findings Report — the client deliverable. Pick sections, set cover details, open.
           rep-main: spans the left 2/3; Technical + Surus stack in the right 1/3. -->
      <div class="panel rep-card rep-main">
        <h2>Findings Report</h2>
        <div class="rep-desc">The client deliverable. Choose the sections to include (all selected = the full report), set the cover details, then open it.</div>
        <div class="rep-sec-head"><span>Sections <span id="rep_sel_count" class="rep-dim"></span></span>
          <button type="button" class="ghost rep-allbtn" id="rep_toggle_all" onclick="repToggleAll()">Select All</button></div>
        <div id="rep_sections" class="rep-secgrid"><div class="opempty">Loading&hellip;</div></div>
        <label class="rep-field"><span>Report Title</span><input id="rep_title" type="text" placeholder="defaults to the engagement name"></label>
        <label class="rep-field"><span>Classification</span><select id="rep_class"><option>Confidential</option><option>Internal</option><option>Public</option><option>Secret</option></select></label>
        <label class="rep-field"><span>Prepared For</span><input id="rep_prepared" type="text" placeholder="client / recipient"></label>
        <label class="rep-toggle"><input type="checkbox" id="rep_findings_redact" checked><span class="rep-sw" aria-hidden="true"></span><span>Redact Secrets <em>masks passwords, hashes &amp; keys in the export</em></span></label>
        <button type="button" class="rep-open" onclick="openReport('exec')">Open Findings Report</button>
      </div>
      <!-- Technical Report — the full internal deliverable. -->
      <div class="panel rep-card">
        <h2>Technical Report</h2>
        <div class="rep-desc">The complete internal report: header, promoted findings, commands run, and per-asset detail.</div>
        <label class="rep-toggle"><input type="checkbox" id="rep_tech_redact" checked><span class="rep-sw" aria-hidden="true"></span><span>Redact Secrets <em>masks passwords, hashes &amp; keys in the export</em></span></label>
        <button type="button" class="rep-open" onclick="openReport('')">Open Technical Report</button>
      </div>
      <!-- Surus Report — standalone, only the loud offensive-scan findings; unlocks once a Surus pass has run. -->
      <div class="panel rep-card">
        <h2>Surus Report</h2>
        <div class="rep-desc">A focused report scoped to the <strong>Surus</strong> offensive pass only: web vulnerabilities (Nuclei), correlated CVEs, and exposed paths.</div>
        <label class="rep-toggle"><input type="checkbox" id="rep_surus_redact" checked><span class="rep-sw" aria-hidden="true"></span><span>Redact Secrets <em>masks passwords, hashes &amp; keys in the export</em></span></label>
        <button type="button" class="rep-open" id="rep_surus_btn" disabled onclick="openSurus()">Open Surus Report</button>
        <span id="rep_surus_hint" class="rep-hint">Run Surus first: this report unlocks once a Surus pass has run.</span>
      </div>
    </div>
  </div>
  <!-- Settings — a normal tab panel (like HC): a horizontal sub-tab bar over the active section. -->
  <div id="cp_settings_panel" hidden>
    <div id="settings_subtabs" class="stabs" role="tablist" aria-label="Settings sections"></div>
    <div id="settings_body" class="settings-content"></div>
  </div>
</main>
<!-- Asset codex modal: a BODY-level sibling of <header> (not inside <main>), so its z-index:50 wins
     over the header's stacking context instead of being trapped under it (main.wrap is z-index:1). -->
<div id="asset_modal" class="modal-ov" hidden onclick="if(event.target===this)closeAssetDetail()">
  <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="am_title">
    <button class="modal-x" onclick="closeAssetDetail()" aria-label="Close">&times;</button>
    <div id="asset_modal_body"></div>
  </div>
</div>
<footer class="foot">Refreshes Every 8 Seconds</footer>
<script>
const SC={critical:'var(--sev-critical)',high:'var(--sev-high)',medium:'var(--sev-medium)',low:'var(--sev-low)',info:'var(--sev-info)',unknown:'var(--text-muted)'};
// esc escapes & < > " AND ' — so a value is safe in HTML text and in either
// single- or double-quoted attributes (the operators tab interpolates ids into
// single-quoted onclick handlers). Operator ids are also charset-validated
// server-side; this is defense in depth.
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
// mix(hue,pct[,base]) — shared color-mix helper mirrored from HC. Badge fills/borders blend a
// hue toward transparent; labels blend it toward the primary text color for legibility.
const mix=(hue,pct,base='transparent')=>`color-mix(in srgb, ${hue} ${pct}%, ${base})`;
const n=x=>Number(x||0).toLocaleString();
// Brand cipher (matches src/greekify.ts): ALL-CAPS chrome labels get the wordmark
// letterforms. DATA (assets, CVEs, agents, engagement ids, numbers) is never ciphered.
const GKMAP={A:'Δ',N:'Π',B:'Β',I:'Ι',H:'Ħ',L:'Ł'};
const gk=s=>String(s==null?'':s).replace(/[ANBIHL]/g,c=>GKMAP[c]);
const GK=s=>esc(gk(String(s==null?'':s).toUpperCase()));
const NOENG_INNER='<div class="big">'+GK('No engagements yet')+'</div>Operators haven\'t synced findings to this Command Post.';
const H2=(t,hint)=>`<h2>${GK(t)}${hint?`<span class="hint">${hint}</span>`:''}</h2>`;

function donut(parts,total){
  const size=132,sw=15,r=(size-sw)/2,cx=size/2,C=2*Math.PI*r;let off=0,arcs='';
  const tt=parts.reduce((a,p)=>a+p.count,0)||1;
  parts.forEach(p=>{const len=p.count/tt*C;arcs+=`<circle cx="${cx}" cy="${cx}" r="${r}" fill="none" stroke="${p.color}" stroke-width="${sw}" stroke-dasharray="${len} ${C-len}" stroke-dashoffset="${-off}" transform="rotate(-90 ${cx} ${cx})"/>`;off+=len;});
  return `<div class="donut"><svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" aria-hidden="true" focusable="false">
    <circle cx="${cx}" cy="${cx}" r="${r}" fill="none" stroke="var(--bg-surface)" stroke-width="${sw}"/>${arcs}</svg>
    <div class="center"><div><div class="n">${n(total)}</div><div class="l">${GK(arguments[2]||'Findings')}</div></div></div></div>`;
}
function bars(items,opts){opts=opts||{};const max=Math.max(1,...items.map(i=>i.count));
  return `<div class="bars">`+items.map(i=>{const pc=i.count/max*100;const bc=i.color||'var(--bronze)';
    const lb=opts.mono?`<span class="lb mono" title="${esc(i.label)}">${esc(i.label)}</span>`:`<span class="lb" title="${esc(i.label)}">${esc(i.label)}</span>`;
    return `<div class="bar">${lb}<span class="v">${n(i.count)}${i.suffix||''}</span><div class="track"><i style="width:${pc}%;background:${bc}"></i></div></div>`;}).join('')+`</div>`;}

// Operator initials badge — the initials are shown in the brand cipher (wordmark
// letterforms) to match the house style; title carries the full plain id and aria-label
// the plain initials so the badge stays readable on hover and to assistive tech.
function opBadge(id,sm){const t=String(id==null?'':id);const ini=t.replace(/[^A-Za-z0-9]/g,'').slice(0,2).toUpperCase()||'?';
  return `<span class="op${sm?' sm':''}" role="img" title="${esc(t)}" aria-label="${esc(ini)}">${esc(gk(ini))}</span>`;}
// Top-assets bars with an operator badge stack — the "who's on this asset" annotation.
function assetBars(items){const max=Math.max(1,...items.map(i=>i.count));
  return `<div class="bars">`+items.map(i=>{const pc=i.count/max*100;const bc=SC[i.worst]||'var(--bronze)';
    const ops=i.operators||[];
    const badges=ops.length?`<span class="opstack">${ops.map(o=>opBadge(o,true)).join('')}</span>`:'';
    return `<div class="bar"><span class="lb mono" title="${esc(i.asset)}">${esc(i.asset)}</span>`
      +`<span class="v">${badges}${n(i.count)}</span>`
      +`<div class="track"><i style="width:${pc}%;background:${bc}"></i></div></div>`;}).join('')+`</div>`;}

// One board metric: number (optionally colored) + uppercase label, with an optional
// small tag chip (e.g. KEV). No card chrome — the board bands these together. `val` is a
// trusted CSS token literal (var(--…)) from the call sites, never data — do not route a
// data-derived colour through it without escaping (it lands in an unquoted-safe attr).
function stat(v,l,val,tag){return `<div class="stat"><div class="n"${val?` style="color:${val}"`:''}>${n(v)}${tag?`<span class="tag">${esc(tag)}</span>`:''}</div><div class="l">${GK(l)}</div></div>`;}

function render(m){
  const k=m.kpis||{};
  const opCount=(m.operators||[]).length;
  // Hierarchy: headline scope → the act-now cluster the lead triages → progress.
  const board=`<div class="board">
    <div class="board-lead">
      <div class="lead-n">${n(k.findings)}</div>
      <div><div class="lead-l">${GK('Findings')}</div>
        <div class="lead-sub">Across ${n(k.assets)} Asset${k.assets===1?'':'s'} &middot; ${n(opCount)} Operator${opCount===1?'':'s'}</div></div>
    </div>
    <div class="board-tier">
      <div class="tier-label act">${GK('Act Now')}</div>
      <div class="tier-stats">
        ${stat(k.critical_high,'Priority C+H',k.critical_high>0?'var(--orange)':null)}
        ${stat(k.kev,'Known-Exploited',k.kev>0?'var(--red)':null,k.kev>0?'KEV':'')}
        ${stat(k.exploitable,'Exploitable',k.exploitable>0?'var(--red)':null)}
      </div>
    </div>
    <div class="board-tier">
      <div class="tier-label">${GK('Progress')}</div>
      <div class="tier-stats">
        ${stat(k.commands,'Commands',k.commands>0?'var(--accent-text)':null)}
        ${stat(k.promoted,'Report-Ready',k.promoted>0?'var(--green)':null)}
      </div>
    </div>
  </div>`;

  // severity donut
  const sev=(m.severity||[]).map(s=>({name:s.name,count:s.count,color:SC[s.name]||'var(--text-muted)'}));
  const sevLegend=sev.map(s=>`<div class="row"><i style="background:${s.color}"></i><span class="nm">${GK(s.name)}</span><b>${n(s.count)}</b></div>`).join('')||'<span class="muted">no findings</span>';
  const donutPanel=`<div class="panel col-4">${H2('Severity')}<div class="donut-wrap">${donut(sev,k.findings)}<div class="legend">${sevLegend}</div></div></div>`;

  // top assets (blast radius) — badged with the operators assigned to each
  const assets=(m.top_assets||[]);
  const assetPanel=`<div class="panel col-6">${H2('Top Assets','By Finding Count · Operators Badged')}${assets.length?assetBars(assets):'<span class="muted">—</span>'}</div>`;

  // tool mix
  const tools=(m.by_tool||[]).map(t=>({label:t.tool,count:t.count}));
  const toolPanel=`<div class="panel col-6">${H2('Findings by Tool','Source Coverage')}${tools.length?bars(tools,{mono:true}):'<span class="muted">—</span>'}</div>`;

  // command tempo
  const cm=m.commands||{total:0,ok:0,blocked:0,by_agent:[]};
  const tempoMeter=donut([{count:cm.ok,color:'var(--green)'},{count:cm.blocked,color:'var(--red)'}],cm.total,'Cmds');
  const agents=(cm.by_agent||[]).map(a=>({label:a.agent,count:a.count,color:'var(--bronze)'}));
  const cmdPanel=`<div class="panel col-6">${H2('Command Tempo',`${n(cm.ok)} Ok &middot; ${n(cm.blocked)} Blocked/Failed`)}
    <div class="tempo"><div class="meter">${tempoMeter}</div><div style="flex:1;min-width:180px">${agents.length?bars(agents):'<span class="muted">no commands pushed</span>'}</div></div></div>`;

  // exploitability + CVE
  const cve=m.cve||{count:0,kev:0,top:[]};
  const ex=m.exploitability||{exploitable:0,not_exploitable:0,unassessed:0};
  const cveChips=(cve.top||[]).map(c=>`<span class="chip ${c.kev?'kev':''}" title="${c.kev?'CISA KEV':''}">${cveWrap(c.id,`<b>${esc(c.id)}</b>`)}${c.kev?' KEV':''}</span>`).join('')||'<span class="muted">no CVEs</span>';
  const cvePanel=`<div class="panel col-8">${H2('Exploitability & CVEs',`${n(cve.count)} CVEs &middot; ${n(cve.kev)} Known-Exploited`)}
    <div class="exrow">
      <div class="exstat ex-yes"><div class="n">${n(ex.exploitable)}</div><div class="l">${GK('Exploitable')}</div></div>
      <div class="exstat ex-no"><div class="n">${n(ex.not_exploitable)}</div><div class="l">${GK('Not Exploitable')}</div></div>
      <div class="exstat ex-un"><div class="n">${n(ex.unassessed)}</div><div class="l">${GK('Unassessed')}</div></div>
    </div>
    <div class="chips">${cveChips}</div></div>`;

  // timeline
  const tl=m.timeline||[];const tmax=Math.max(1,...tl.map(d=>Math.max(d.findings,d.commands)));
  const spark=tl.length?`<div class="spark">`+tl.map(d=>`<div class="col" title="${esc(d.day)}: ${d.findings} findings, ${d.commands} commands"><div class="f" style="height:${d.findings/tmax*56}px"></div><div class="c" style="height:${d.commands/tmax*56}px"></div><div class="d">${esc((d.day||'').slice(5))}</div></div>`).join('')+`</div>`:'<span class="muted">—</span>';
  const tlPanel=`<div class="panel col-6">${H2('Discovery Timeline',`<i style="display:inline-block;width:8px;height:8px;background:var(--bronze);border-radius:2px"></i> Findings &nbsp;<i style="display:inline-block;width:8px;height:8px;background:var(--blue);border-radius:2px"></i> Commands`)}${spark}</div>`;

  // operators
  const ops=(m.operators||[]).map(o=>({label:o.id,count:o.findings,color:'var(--bronze)'}));
  const opPanel=`<div class="panel col-8">${H2('Operators','Findings Contributed')}${ops.length?bars(ops.map(o=>({label:o.label,count:o.count,color:'var(--bronze)'}))):'<span class="muted">—</span>'}</div>`;

  // coverage — who's on what, plus the unassigned priority gaps a lead triages
  const cov=m.coverage||{by_operator:[],unassigned_priority:[],assigned_assets:0,total_assets:0};
  const covHint=`Who&rsquo;s on What &middot; ${n(cov.assigned_assets)}/${n(cov.total_assets)} Assets Covered`;
  const ST={assigned:'var(--text-muted)',in_progress:'var(--blue)',done:'var(--green)'};
  const covRows=(cov.by_operator||[]).map(o=>{
    const chips=(o.targets||[]).map(t=>{const col=ST[t.status]||'var(--text-secondary)';
      return `<span class="covchip" style="border-color:${col};color:${col}" title="${esc(t.type)} &middot; ${esc(t.status)}">${esc(t.value)}</span>`;}).join('');
    return `<div class="covrow">${opBadge(o.operator)}<span class="covop">${esc(o.operator)}</span>`
      +`<span class="covtargets">${chips}</span>`
      +`<span class="covcount num">${n(o.done)}/${n(o.total)}</span></div>`;}).join('');
  const gaps=(cov.unassigned_priority||[]).map(a=>{const c=SC[a.worst]||'var(--bronze)';
    return `<span class="covgap" style="border-color:${c}"><i style="background:${c}"></i>${esc(a.asset)} <b class="num">${n(a.count)}</b></span>`;}).join('');
  const covInner=(covRows||gaps)
    ? `${covRows?`<div class="covlist">${covRows}</div>`:'<div class="muted">No operators assigned yet. Assign work in the Operators tab.</div>'}`
      +`${gaps?`<div class="covgaps"><div class="covgaps-h">${GK('Unassigned Priority')}<span class="hint">Critical &amp; High with No Operator</span></div><div class="covgapwrap">${gaps}</div></div>`:''}`
    : '<span class="muted">No assignments yet, and no unassigned critical/high assets.</span>';
  const covPanel=`<div class="panel col-12">${H2('Coverage',covHint)}${covInner}</div>`;

  // audit integrity — 3-state when an off-box mirror is configured (m.audit_state),
  // else the legacy 2-state fallback from m.audit_ok.
  const st=m.audit_state, ok=m.audit_ok;
  let iCls,iIco,iLbl,iSub;
  if(st==='TAMPERED'||(st==null&&ok===false)){
    iCls='bad';iIco='&#10007;';iLbl='Tamper Detected';iSub='Chain or Mirror Diverged';
  }else if(st==='LOCAL_ONLY'){
    iCls='local';iIco='&#8943;';iLbl='Local Only';iSub='Mirror Pending, Not Yet Reconciled';
  }else if(st==='VERIFIED'){
    iCls='ok';iIco='&#10003;';iLbl='Chain Verified';iSub='Reconciled with Off-Box Mirror';
  }else{ // no mirror configured: keyless self-consistency only — green is RESERVED for the
         // reconciled (off-box) path, so this never renders as a verified green badge.
    iCls='local';iIco=(ok===null?'&#8943;':'&#10003;');
    iLbl=(ok===null?'Not Verified':'Self-Consistent');iSub='Hash-Chained, Self-Consistency Only';
  }
  const integ=`<div class="panel col-4">${H2('Audit Integrity')}<div class="integrity ${iCls}"><div class="badge">${iIco}</div><div class="t"><b>${GK(iLbl)}</b>${GK(iSub)}</div></div></div>`;

  document.getElementById('app').innerHTML =
    `${board}<div class="grid">${donutPanel}${cvePanel}${assetPanel}${toolPanel}${covPanel}${cmdPanel}${tlPanel}${opPanel}${integ}</div>`;
}

let ENG=null, ENGS=[], LAST='', SEQ=0, _pickerOpen=false;
// ── engagement switcher (HC-style card list; the <select> became a card popover) ──
// Each card = friendly name + type/phase badges + findings count (name row + tags row only;
// the id row and its copy button were dropped — id stays on the card's hover title). Hues mirror HC.
// Type hue + friendly label mirror the HC engagement card (pentest = bronze, not purple).
const TYPE_HUE={red_team:'#ef4444',web_app:'#22c55e',pentest:'#c08a3e',vuln_assessment:'#3b82f6'};
const ENG_LABEL={red_team:'Red Team',web_app:'Web App',pentest:'Pen Test',vuln_assessment:'Vuln Assess'};
const PHASE_HUE={osint:'#3b82f6',scanning:'#2693bd',exploiting:'#22c55e',report:'#eab308',
  recon:'#3b82f6',exploration:'#22c55e',exploitation:'#22c55e',
  'post-exploitation':'#a855f7','lateral-movement':'#f97316',scripting:'#ef4444',
  reporting:'#eab308'};
// HC-style underline tag: uppercase mono label with a 2px hue underline, no box (quieter than a
// filled pill — the engagement name stays loudest). Label colour blended 60% toward --text-primary.
const engTag=(hue,label)=>`<span class="eng-tag" `+
  `style="border-bottom-color:${hue};color:${mix(hue,60,'var(--text-primary)')}">`+
  `${esc(label)}</span>`;
function renderPicker(){
  const list=document.getElementById('picker-list');
  if(list) list.innerHTML=ENGS.map(e=>{
    const on=e.id===ENG, n=(+e.findings||0);
    // Tags: type (friendly label, default pentest bronze) and phase (unknown → neutral gray, never
    // blue) as HC-style underline tags when present, then the findings count as plain muted text.
    let badges='';
    if(e.engagement_type) badges+=engTag(TYPE_HUE[e.engagement_type]||TYPE_HUE.pentest,ENG_LABEL[e.engagement_type]||(''+e.engagement_type).replace(/_/g,' '));
    if(e.current_phase) badges+=engTag(PHASE_HUE[e.current_phase]||'#94a3b8',e.current_phase);
    // Findings badge = just the count (the widest chip was "N findings", which overran the
    // fixed-width card and clipped/scrolled the picker). title + aria-label keep the meaning
    // for hover and screen readers even though the visible text is only the number.
    const fLbl=`${n} ${n===1?'finding':'findings'}`;
    badges+=`<span class="eng-count" title="${fLbl}" aria-label="${fLbl}">${n}</span>`;
    // No visible id row: the card shows the friendly name + tags only. The engagement id is
    // still available on hover (card title) and via the header picker; it is not shown as its
    // own row (operator asked to drop it — and with the demo ids now == names, it was redundant).
    const archBtn=`<button class="eng-arch" data-arch="${esc(e.id)}" data-on="${e.archived?'0':'1'}" `+
      `title="${e.archived?'Unarchive':'Archive'} this engagement" aria-label="${e.archived?'Unarchive':'Archive'} engagement">`+
      `${e.archived?'&#8634;':'&#10005;'}</button>`;
    return `<div class="eng-card${on?' active':''}${e.archived?' archived':''}" role="option" tabindex="0" aria-selected="${on}" `+
      `data-id="${esc(e.id)}" title="${esc(e.id)}">`+
      `<span class="eng-card-name">${esc(e.name||e.id)}</span>`+
      `<div class="eng-card-badges">`+badges+`</div>`+archBtn+
      `</div>`;
  }).join('');
  const lbl=document.getElementById('picker-label');
  if(lbl) lbl.textContent=ENG||'Select engagement';
}
function openPicker(){ if(ENGS.length<1) return; _pickerOpen=true;
  const m=document.getElementById('picker-menu'), b=document.getElementById('picker-btn');
  if(m) m.hidden=false; if(b) b.setAttribute('aria-expanded','true'); }
function closePicker(){ _pickerOpen=false;
  const m=document.getElementById('picker-menu'), b=document.getElementById('picker-btn');
  if(m) m.hidden=true; if(b) b.setAttribute('aria-expanded','false'); }
function togglePicker(){ _pickerOpen?closePicker():openPicker(); }
function selectEngagement(id){
  closePicker();
  if(!id||id===ENG) return;
  // same side-effects the old <select> onchange fired: clear LAST to force a re-render even
  // if payloads match, then refresh + reload the active tab's engagement-scoped data.
  ENG=id; LAST=''; renderPicker(); refresh();
  if(TAB==='assets') loadAssets();
  if(TAB==='coverage') loadCoverage();
  if(TAB==='audit') loadAudit();
}
function _wirePicker(){
  const menu=document.getElementById('picker-menu');
  if(menu){
    menu.addEventListener('click',ev=>{
      const ab=ev.target.closest('[data-arch]');
      if(ab){ ev.stopPropagation(); archiveEngagement(ab.dataset.arch, ab.dataset.on==='1'); return; }
      const c=ev.target.closest('.eng-card');
      if(c) selectEngagement(c.dataset.id);
    });
    const amb=document.getElementById('asset_modal_body');
    if(amb) amb.addEventListener('click',ev=>{   // delegated so a re-rendered modal keeps working; data-attr avoids inline-handler injection
      const wb=ev.target.closest('[data-wd]');
      if(wb){ withdrawFinding(wb.dataset.wd); return; }
      const sh=ev.target.closest('[data-sev-toggle]');   // collapse/expand a severity group
      if(sh){ const g=sh.closest('.am-sevgroup'); if(g){ const o=g.dataset.open!=='1'; g.dataset.open=o?'1':'0'; sh.setAttribute('aria-expanded',o?'true':'false'); } return; }
      const fh=ev.target.closest('[data-find-toggle]');  // expand/collapse one finding's detail
      if(fh){ const r=fh.closest('.am-frow'); if(r){ const o=r.dataset.open!=='1'; r.dataset.open=o?'1':'0'; fh.setAttribute('aria-expanded',o?'true':'false'); } }
    });
    menu.addEventListener('keydown',ev=>{
      if(ev.key!=='Enter'&&ev.key!==' ') return;
      if(ev.target.closest('[data-arch]')) return;   // let the archive <button> activate natively (its click delegates)
      const c=ev.target.closest('.eng-card');
      if(c){ ev.preventDefault(); selectEngagement(c.dataset.id); }
    });
  }
  document.addEventListener('click',ev=>{
    const p=document.getElementById('picker');
    if(_pickerOpen && p && !p.contains(ev.target)) closePicker();
  });
  document.addEventListener('keydown',ev=>{ if(ev.key==='Escape'&&_pickerOpen) closePicker(); });
}
let SHOW_ARCHIVED=false;
// Reload the engagement roster while PRESERVING the active selection. loadEngagements()
// re-derives ENG (from an always-empty location.hash, so it collapses to ENGS[0]); a bare call
// would snap the lead back to the first engagement. Keep ENG when it still exists in the new
// roster; only fall back to loadEngagements' pick when the current one is gone (e.g. just
// archived and not showing archived). Then re-render + reload the active tab, like selecting.
async function _reloadRosterKeepingSelection(){
  const keep=ENG;
  await loadEngagements();
  if(keep && ENGS.some(e=>e.id===keep)) ENG=keep;
  LAST=''; renderPicker();
  // Reload only what's on screen: overview via refresh(), otherwise the active tab's loader —
  // not both (refresh() would re-fetch metrics for a hidden overview panel).
  if(TAB==='overview') refresh();
  else if(TAB==='assets') loadAssets();
  else if(TAB==='coverage') loadCoverage();
  else if(TAB==='audit') loadAudit();
  // Only stamp an engagement-scoped tab we just reloaded — never a global tab (health),
  // which this roster reload does not refetch.
  if(ENG && !_GLOBAL_TABS[TAB]) _tabLoaded[TAB]={eng:ENG,ts:Date.now()};
}
// Lead archives / unarchives a whole engagement (gap #2: e.g. one deleted on HC). Hides its
// card + findings + assets from the active roster; nothing is deleted, and "Show archived"
// brings it back for unarchive.
async function archiveEngagement(id,on){
  const verb=on?'Archive':'Unarchive';
  if(!confirm(verb+' engagement "'+id+'"? '+(on?'It will be hidden from the roster; nothing is deleted.':'It will return to the active roster.'))) return;
  try{
    await opApi('POST','/admin/engagements/'+encodeURIComponent(id)+'/'+(on?'archive':'unarchive'),{});
    await _reloadRosterKeepingSelection();
  }catch(e){ alert(verb+' failed: '+e.message); }
}
function toggleShowArchived(){
  SHOW_ARCHIVED=!SHOW_ARCHIVED;
  const b=document.getElementById('arch-toggle');
  if(b){ b.classList.toggle('on',SHOW_ARCHIVED); b.setAttribute('aria-pressed',SHOW_ARCHIVED); }
  _reloadRosterKeepingSelection();
}
async function loadEngagements(){
  const r=await fetch('/v1/metrics'+(SHOW_ARCHIVED?'?include_archived=1':''),{headers:{'Accept':'application/json'}});
  if(!r.ok) throw new Error('auth');
  const d=await r.json(); ENGS=d.engagements||[];
  const pick=document.getElementById('picker');
  // Show the picker whenever there's at least one engagement: it is both the switcher AND the
  // per-engagement archive surface, so a single (e.g. deleted-on-HC) engagement must still be
  // reachable to archive it. Selection is wired once in _wirePicker() via event delegation.
  pick.style.display=ENGS.length>=1?'':'none';
  if(ENGS.length<1) closePicker();
  ENG=(location.hash||'').slice(1)||(ENGS[0]&&ENGS[0].id)||null;
  renderPicker();
}
function syncEmpties(){
  var noEng=!ENG;
  var ae=document.getElementById('assets_empty');
  if(ae){if(!ae.innerHTML)ae.innerHTML=NOENG_INNER;ae.hidden=!noEng;var ac=document.querySelector('#assets > .opcard');if(ac)ac.hidden=noEng;}
  var oe=document.getElementById('operators_empty');
  if(oe){if(!oe.innerHTML)oe.innerHTML=NOENG_INNER;oe.hidden=!noEng;document.querySelectorAll('#operators > .opcard').forEach(function(c){c.hidden=noEng;});}
}
async function refresh(){
  syncEmpties();
  if(!ENG){document.getElementById('app').innerHTML='<div class="empty">'+NOENG_INNER+'</div>';LAST='';return;}
  const seq=++SEQ;  // supersede any in-flight refresh (engagement switch or overlapping heartbeat)
  try{
    const r=await fetch('/v1/metrics?engagement_id='+encodeURIComponent(ENG),{headers:{'Accept':'application/json'}});
    if(seq!==SEQ) return;                       // a newer refresh started while we awaited — drop this one
    if(r.ok){
      const t=await r.text();
      if(seq!==SEQ) return;
      // Only re-render when the payload actually changed — the 8s heartbeat is usually a
      // no-op, and a full innerHTML rebuild would drop focus + in-panel scroll. Depends on
      // /v1/metrics being byte-deterministic for identical data (compute_metrics has no
      // timestamp/random field); a volatile field would just disable the skip, never break.
      // Render BEFORE caching so a parse/render failure doesn't poison LAST and wedge the view.
      const data=JSON.parse(t);
      if(t!==LAST){render(data);LAST=t;}
      _checkNotif(data);_PREV_METRICS=data;
      document.getElementById('livetext').textContent='Live';var _lv=document.querySelector('.live');if(_lv)_lv.classList.remove('off','paused');
    }
    else{document.getElementById('livetext').textContent='Paused';var _lv=document.querySelector('.live');if(_lv){_lv.classList.add('paused');_lv.classList.remove('off');}}
  }catch(e){if(seq===SEQ){document.getElementById('livetext').textContent='Offline';var _lv=document.querySelector('.live');if(_lv){_lv.classList.add('off');_lv.classList.remove('paused');}}}
}
// ── tabs + operator management (one lead login gates the whole surface) ───────
const _PANELS={overview:'app',assets:'assets',operators:'operators',coverage:'coverage',audit:'audit',report:'report',settings:'cp_settings_panel'};
let TAB='overview';
// Per-tab record of {engagement, time} of the last on-demand load, so switching back
// within _TAB_TTL skips the network round-trip (over the SSH tunnel to the box) and shows
// the already-rendered panel instantly. Panels are never blanked on switch, so even a
// stale tab shows its previous content while a fresh load (when due) lands.
let _tabLoaded={}, _TAB_TTL=15000;
// Tabs whose data is box-GLOBAL, not engagement-scoped. Their freshness cache must be
// keyed by a constant (not ENG) so switching engagement doesn't needlessly re-fetch them.
// (Health moved into the Settings view, so no main tab is global right now.)
const _GLOBAL_TABS={};
function _tabEngKey(name){ return _GLOBAL_TABS[name] ? '*' : ENG; }
function showTab(name){
  TAB=name;
  syncEmpties();
  for(const n in _PANELS){
    document.getElementById(_PANELS[n]).hidden=(n!==name);
    const b=document.getElementById('tab-'+n);
    // Real tabs (inside the nav tablist) use aria-selected; the Settings gear is a button that
    // lives outside the tablist, so it reflects state with aria-pressed instead (valid ARIA).
    if(b){b.classList.toggle('active',n===name);
      if(b.getAttribute('role')==='tab') b.setAttribute('aria-selected',n===name?'true':'false');
      else b.setAttribute('aria-pressed',n===name?'true':'false');}
  }
  // The engagement picker is meaningful on the engagement-scoped views (overview, assets).
  const pk=document.getElementById('picker');
  const pkShow=(name==='overview'||name==='assets'||name==='coverage'||name==='audit'||name==='report') && ENGS.length>=1;
  pk.style.display=pkShow?'':'none';
  if(!pkShow) closePicker();
  // Settings is a client-side tab (theme/time/notif/account are local; only its Health sub-tab
  // fetches). Render it every switch and skip the engagement-tab loader/TTL machinery below.
  if(name==='settings'){ renderSettingsPanel(); return; }
  // Instant switch: skip the reload while this tab's data is still fresh. A box-GLOBAL tab (if
  // any is ever added to _GLOBAL_TABS) keys its freshness on '*' so an engagement switch never
  // invalidates it; there are none right now (box health moved into the Settings tab).
  const _k=_tabEngKey(name), t=_tabLoaded[name];
  if(t && t.eng===_k && (Date.now()-t.ts)<_TAB_TTL) return;
  if(name==='operators'){ loadOperators(); loadAssignments(); loadSyncMode(); }
  else if(name==='assets'){ loadAssets(); }
  else if(name==='coverage'){ loadCoverage(); }
  else if(name==='audit'){ loadAudit(); }
  else if(name==='report'){ loadReport(); }   // engagement-scoped deliverables (sections catalogue + surus gate)
  else return;   // overview refreshes via the 8s poll — nothing to fetch on switch
  _tabLoaded[name]={eng:_k,ts:Date.now()};
}
// Manual refresh: force-reload whatever the lead is currently viewing so they never have to
// reload the whole browser to pull the latest push. Reloads the ACTIVE tab (bypassing the
// _tabLoaded TTL) and preserves the selected engagement — only (re)derives ENG when none is
// set, exactly like the 8s poll, so it never resets the picker to the first engagement.
async function refreshActive(){
  const btn=document.getElementById('refresh-btn');
  if(btn){btn.disabled=true;btn.classList.add('spin');}
  try{
    // On the Settings tab, only the Health sub-tab has server data; force a fresh box-health pull.
    if(TAB==='settings'){ if(_setSub==='health') await loadHealth(true); if(btn){btn.disabled=false;btn.classList.remove('spin');} return; }
    if(!ENG) await loadEngagements();
    if(TAB==='overview'){ await refresh(); }
    else if(TAB==='assets'){ await loadAssets(); }
    else if(TAB==='operators'){ await loadOperators(); await loadAssignments(); await loadSyncMode(); }
    else if(TAB==='coverage'){ await loadCoverage(); }
    else if(TAB==='audit'){ await loadAudit(); }
    else if(TAB==='report'){ await loadReport(); }   // re-fetch the sections catalogue + re-poll the Surus gate for the current engagement
    // Mark the just-loaded tab fresh so a quick switch-away-and-back skips a redundant refetch.
    // Only stamp a tab we actually reloaded: global tabs key on '*'; engagement tabs need an ENG.
    const _k=_tabEngKey(TAB); if(_k) _tabLoaded[TAB]={eng:_k,ts:Date.now()};
  }catch(e){}
  if(btn){btn.disabled=false;btn.classList.remove('spin');}
}
async function opApi(method,path,body){
  const opt={method,headers:{}};
  if(body){opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
  const r=await fetch(path,opt); let j={}; try{j=await r.json();}catch(e){}
  if(!r.ok) throw new Error(j.error||j.detail||('HTTP '+r.status));
  return j;
}
// Assign-Work cascade state: OPERATORS is the roster (drives the operator dropdown and its granted
// engagements); _asTargetCache holds each engagement's assets so switching Type re-derives target
// suggestions without a refetch.
let OPERATORS=[], _asTargetCache={};
async function loadOperators(){
  const tb=document.getElementById('op_roster'), msg=document.getElementById('op_rmsg'); msg.textContent='';
  try{
    const {operators}=await opApi('GET','/admin/operators');
    OPERATORS=operators; fillAssignOperators();
    if(!operators.length){tb.innerHTML='<tr><td colspan="4" class="opempty">No operators yet. Invite one above.</td></tr>';return;}
    tb.innerHTML=operators.map(o=>{
      const chips=(o.engagements||[]).map(e=>`<span class="opchip">${esc(e)}</span>`).join('')||'<span class="opchip" style="opacity:.6">none</span>';
      const badge=`<span class="opbadge ${o.status==='revoked'?'revoked':'active'}">${esc(o.status)}</span>`;
      const id=esc(o.id);  // operator ids are charset-validated server-side (no quotes)
      return `<tr><td><span class="id">${id}</span></td><td>${badge}</td><td>${chips}</td>
        <td><div class="opact"><input placeholder="engagement" id="opg_${id}">
        <button class="ghost" onclick="opGrant('${id}')">Grant</button>
        <button class="danger" onclick="opRevoke('${id}')">Revoke</button></div></td></tr>`;
    }).join('');
  }catch(e){msg.className='opmsg err';msg.textContent=e.message;
    tb.innerHTML='<tr><td colspan="4" class="opempty">Could not load roster.</td></tr>';}
}
async function opIssue(){
  const op=document.getElementById('op_id').value.trim();
  const engs=document.getElementById('op_engs').value.split(',').map(s=>s.trim()).filter(Boolean);
  const m=document.getElementById('op_msg'); m.className='opmsg'; m.textContent='';
  const tok=document.getElementById('op_token'); tok.className='optoken';
  if(!op){m.className='opmsg err';m.textContent='Operator ID required';return;}
  document.getElementById('op_issue').disabled=true;
  try{
    const r=await opApi('POST','/admin/operators',{operator_id:op,engagements:engs});
    m.className='opmsg ok';m.textContent='Token issued. Copy it now, it is shown only once:';
    tok.className='optoken show';tok.textContent=r.token;
    document.getElementById('op_id').value='';document.getElementById('op_engs').value='';
    loadOperators();
  }catch(e){m.className='opmsg err';m.textContent=e.message;}
  finally{document.getElementById('op_issue').disabled=false;}
}
async function opGrant(op){
  const eng=(document.getElementById('opg_'+op)?.value||'').trim(); if(!eng)return;
  try{await opApi('POST','/admin/operators/'+encodeURIComponent(op)+'/grant',{engagement_id:eng});loadOperators();}
  catch(e){const m=document.getElementById('op_rmsg');m.className='opmsg err';m.textContent=e.message;}
}
async function opRevoke(op){
  if(!confirm('Revoke '+op+'? Their certs stop being trusted immediately.'))return;
  try{await opApi('POST','/admin/operators/'+encodeURIComponent(op)+'/revoke');loadOperators();}
  catch(e){const m=document.getElementById('op_rmsg');m.className='opmsg err';m.textContent=e.message;}
}
// assignment-status colour, shared by the deconfliction map (mirrors the coverage
// panel: assigned=muted, in_progress=blue, done=green, declined=red).
const ASTAT={assigned:'var(--text-muted)',in_progress:'var(--blue)',done:'var(--green)',declined:'var(--red)'};
const statusCol=s=>ASTAT[s]||'var(--text-secondary)';
// presence-state colour (ITEM 9): online=green dot, idle=amber, stale/never=muted grey.
const PSTAT={online:'var(--green)',idle:'var(--yellow)',stale:'var(--text-muted)',never:'var(--text-muted)'};
const presCol=s=>PSTAT[s]||'var(--text-muted)';
// a small online/idle/stale dot for an operator, used on presence roster views.
const presDot=s=>`<span class="presdot" title="${esc(s||'')}" style="display:inline-block;width:7px;height:7px;border-radius:50%;background:${presCol(s)};margin-right:5px;vertical-align:middle"></span>`;
// priority pill (ITEM 9): urgent/high accented, low/normal muted; nothing for a blank/normal.
const PRIOCOL={urgent:'var(--red)',high:'var(--yellow)',normal:'var(--text-muted)',low:'var(--text-muted)'};
function prioPill(p){p=(p||'').toLowerCase();if(!p||p==='normal')return '';const c=PRIOCOL[p]||'var(--text-muted)';return `<span class="priopill" style="font-size:9px;text-transform:uppercase;letter-spacing:.05em;border:1px solid ${c};color:${c};border-radius:3px;padding:0 4px;margin-left:4px">${esc(p)}</span>`;}
// Lead reassigns a target's assignment to a different operator (ITEM 9). Prompts for the new
// operator id, POSTs the reassign, and reloads the map. Best-effort UI over the guarded endpoint.
async function reassignAssignment(id){
  const to=(window.prompt('Reassign assignment #'+id+' to operator id:')||'').trim();
  if(!to)return;
  try{await opApi('POST','/admin/assignments/'+encodeURIComponent(id)+'/reassign',{operator_id:to});
    if(typeof loadAssignments==='function')loadAssignments();}
  catch(e){alert('Reassign failed: '+e.message);}
}
function renderDecon(decon){
  const de=document.getElementById('decon_list');
  if(!de) return;
  if(!decon||!decon.length){de.innerHTML='<div class="opempty">No assignments yet.</div>';return;}
  de.innerHTML='<div class="deconlist">'+decon.map(t=>{
    const chips=(t.operators||[]).map(o=>{
      const rb=o.id!=null?`<button class="decon-reassign" title="Reassign #${o.id}" onclick="reassignAssignment(${o.id})" style="margin-left:4px;font-size:9px;background:none;border:1px solid var(--border);color:var(--text-muted);border-radius:3px;cursor:pointer">&#8646;</button>`:'';
      return `<span class="deconop" title="${esc(o.status)}" style="color:${statusCol(o.status)}">${esc(o.operator)}${prioPill(o.priority)}</span>${rb}`;
    }).join('');
    const eng=t.engagement_id?`<span class="eng">${esc(t.engagement_id)}</span>`:'';
    const tag=t.collision?`<span class="decontag">COLLISION &middot; ${(t.operators||[]).length}</span>`:'';
    return `<div class="deconrow${t.collision?' hot':''}"><span class="deconval">${esc(t.value)}${eng}</span><span class="deconops">${chips}</span>${tag}</div>`;
  }).join('')+'</div>';
}
// Download the deconfliction map (all operators, all engagements — matching what the
// panel shows) as report-ready CSV. Uses the same browser-cached lead Basic auth as
// opApi (no explicit header), and honours the server's Content-Disposition filename.
async function exportDecon(){
  const btn=document.getElementById('decon_dl'); const label=btn?btn.textContent:'';
  if(btn){btn.disabled=true;btn.textContent='Preparing…';}
  try{
    const r=await fetch('/admin/assignments/export',{headers:{'Accept':'text/csv'}});
    if(!r.ok) throw new Error('HTTP '+r.status);
    const blob=await r.blob();
    const cd=r.headers.get('content-disposition')||'';
    const m=/filename="([^"]+)"/.exec(cd);
    const url=URL.createObjectURL(blob);
    const a=document.createElement('a');
    a.href=url; a.download=m?m[1]:'deconfliction.csv';
    document.body.appendChild(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
    if(btn)btn.textContent=label;
  }catch(e){ if(btn)btn.textContent='Export failed'; setTimeout(()=>{if(btn)btn.textContent=label;},1600); }
  finally{ if(btn)btn.disabled=false; }
}
// ── asset triage grid: search/filter -> click a row for full detail ───────────
let ASSETS=[];
const SEVBG={critical:'var(--sev-critical)',high:'var(--sev-high)',medium:'var(--sev-medium)',low:'var(--sev-low)',info:'var(--sev-info)',unknown:'var(--text-muted)'};
async function loadAssets(){
  const tb=document.getElementById('asset_rows');
  if(!ENG){tb.innerHTML='<tr><td colspan="6" class="opempty">Select an engagement to see its assets.</td></tr>';ASSETS=[];renderAssets();return;}
  try{
    const a=await opApi('GET','/admin/assets?engagement_id='+encodeURIComponent(ENG));
    ASSETS=a.assets||[];
    renderAssets();
  }catch(e){tb.innerHTML=`<tr><td colspan="6" class="opempty">${esc(e.message)}</td></tr>`;}
}
function _assetMatch(r,q){
  if(!q)return true;
  const hay=(r.asset+' '+(r.tech||[]).join(' ')+' '+(r.cves||[]).join(' ')+' '+r.worst+(r.kev?' kev':'')).toLowerCase();
  return q.toLowerCase().split(/\s+/).filter(Boolean).every(tok=>hay.includes(tok));
}
function renderAssets(){
  const tb=document.getElementById('asset_rows');
  const q=(document.getElementById('asset_q').value||'').trim();
  const shown=ASSETS.filter(r=>_assetMatch(r,q));
  if(!shown.length){
    tb.innerHTML='<tr><td colspan="6" class="opempty">'+(ASSETS.length?'No assets match.':'No assets yet. Operators haven\'t pushed findings.')+'</td></tr>';
  }else{
    tb.innerHTML=shown.map(r=>{
      const bar=Math.max(4,Math.min(100,r.priority));
      const tech=(r.tech||[]).map(t=>`<span class="techchip">${esc(t)}</span>`).join('')||'<span class="muted">&mdash;</span>';
      const cves=((r.cves||[]).slice(0,3).map(c=>`<span class="cvechip">${cveWrap(c,esc(c))}</span>`).join('')
        +((r.cves||[]).length>3?`<span class="muted">+${r.cves.length-3}</span>`:'')
        +(r.kev?'<span class="kev">KEV</span>':''))||'<span class="muted">&mdash;</span>';
      const col=SEVBG[r.worst]||'var(--text-muted)';
      const ops=(r.operators||[]).map(o=>`<span class="covchip">${esc(o)}</span>`).join('')||'<span class="muted">&mdash;</span>';
      // Site URL for the name link — scheme hard-gated to http/https (default https), matching HC's hostUrl.
      const url=/^https?:\/\//i.test(r.asset)?r.asset:'https://'+r.asset;
      return `<tr class="asset-row" data-asset-open="${esc(r.asset)}" title="View all findings & details">
        <td><a class="id asset-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="Open ${esc(url)} in a new tab">${esc(r.asset)}</a></td>
        <td class="c-prio"><span class="prio">${r.priority}<span class="bar"><i style="width:${bar}%"></i></span></span></td>
        <td>${tech}</td><td>${cves}</td>
        <td class="c-sev"><span class="sevdot" style="color:${col};border:1px solid ${col}">${esc(r.worst)}</span></td>
        <td>${ops}</td></tr>`;
    }).join('');
  }
  document.getElementById('asset_count').textContent=
    `${shown.length} of ${ASSETS.length}`;
}
// Asset rows carry operator-controlled names via data-asset-* attributes (HTML-attr
// escaped by esc) and dispatch through event delegation — the name never lands in an
// inline JS handler where entity-decoding would let it break out of the string literal.
(function(){const tb=document.getElementById('asset_rows'); if(!tb)return;
  tb.addEventListener('click',e=>{
    if(e.target.closest('a')) return;   // the asset-name link opens the site in a new tab — never the modal
    const open=e.target.closest('[data-asset-open]');
    if(open){openAssetDetail(open.getAttribute('data-asset-open'));}
  });
})();
// ── asset detail (click a row -> everything the CP holds about that asset) ─────
let _assetModalEng=null;   // the engagement the open asset modal belongs to (may differ from live ENG)
async function openAssetDetail(asset){
  const ov=document.getElementById('asset_modal'), body=document.getElementById('asset_modal_body');
  _assetModalEng=ENG;      // pin it: the lead may switch engagements while the modal is open
  ov.hidden=false; body.innerHTML='<div class="opempty">Loading&hellip;</div>';
  try{
    const d=await opApi('GET','/admin/assets/detail?engagement_id='+encodeURIComponent(_assetModalEng)+
      '&asset='+encodeURIComponent(asset));
    body.innerHTML=renderAssetDetail(d);
  }catch(e){ body.innerHTML='<div class="opempty">'+esc(e.message)+'</div>'; }
}
function closeAssetDetail(){ document.getElementById('asset_modal').hidden=true; }
// Lead withdraws a finding (gap #2): hide it from the CP. Sticky — an operator re-push can't
// un-hide it; a lead can restore it via the API. Nothing is deleted. Targets the engagement the
// modal was opened for (_assetModalEng), NOT live ENG, in case the lead switched engagements.
async function withdrawFinding(fp){
  const eng=_assetModalEng||ENG;
  if(!eng||!fp) return;
  if(!confirm('Withdraw this finding? It will be hidden from the Command Post. Operators can still re-assert it, and nothing is deleted.')) return;
  try{
    await opApi('POST','/admin/findings/'+encodeURIComponent(fp)+'/withdraw',{engagement_id:eng});
    closeAssetDetail(); loadAssets(); refresh();
  }catch(e){ alert('Withdraw failed: '+e.message); }
}
function _kv(label,val){ return val?`<div><b>${label}</b> ${val}</div>`:''; }
const _AM_DASH='<span class="muted">&mdash;</span>';
function _kvrow(k,v){ return v?`<div class="kvrow"><span class="k">${esc(k)}</span><span class="v">${v}</span></div>`:''; }
function _amFmtV(v){ if(v==null)return ''; if(typeof v==='string')return v; if(typeof v==='object'){try{return JSON.stringify(v);}catch(e){return '';}} return String(v); }
function _amKvObj(o){ if(!o||typeof o!=='object')return '';
  // Arrays render as bulleted VALUE rows (not confusing 0:/1:/2: index keys); objects as key:value.
  if(Array.isArray(o)) return o.map(v=>_kvrow('•', esc(_amFmtV(v)))).filter(Boolean).join('');
  return Object.keys(o).map(k=>_kvrow(String(k), esc(_amFmtV(o[k])))).filter(Boolean).join(''); }
function _amBox(title,inner,spanAll){ return `<div class="bento-box${spanAll?' span-all':''}">
    <div class="bento-h">${esc(title)}</div>${inner||_AM_DASH}</div>`; }
// Link a CVE id to its NVD detail page; wraps the given rendered inner HTML in the anchor.
function cveWrap(id,inner){ return `<a class="cve-a" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}" target="_blank" rel="noopener noreferrer" title="Open ${esc(String(id))} on NVD">${inner}</a>`; }
// ── tags matched to the HC Chip: neutral unless a color carries meaning ───────
function tag(label,color){
  return color
    ? `<span class="tag" style="color:${color};background:transparent;border-color:color-mix(in srgb,${color} 45%,transparent)">${esc(label)}</span>`
    : `<span class="tag tag-n">${esc(label)}</span>`; }
// Colour a tag for any of the five real severities; only unknown/unrecognised stays neutral.
// (Explicit unknown test, not a --text-muted string sentinel: info now has its own --sev-info hue.)
function _sevTag(sev){ const c=SEVBG[sev]; return (c&&sev!=='unknown')?tag(String(sev),c):tag(String(sev)); }
// Security grade keeps a meaningful hue (A green … F red), same restraint as HC's CVE colors.
function _gradeHue(g){ return ({A:'var(--green)',B:'var(--green)',C:'var(--yellow)',D:'var(--orange)',E:'var(--red)',F:'var(--red)'})[String(g||'').toUpperCase()[0]]||null; }
// ── funnel data: render the loud recon blobs the HC pushes under host.extra as READABLE
//    sections instead of one raw JSON.stringify dump. Every renderer is defensive (guards the
//    shape and returns '' when empty) so a host missing a key just omits that section. ──────────
function _amPre(text){ return `<pre class="am-pre">${esc(String(text))}</pre>`; }
// scans: {tool:{tool,command,output,ran_at,exit_code}} → one card per tool (command + output).
function _amScans(scans){
  if(!scans||typeof scans!=='object'||Array.isArray(scans)) return '';
  const order=['nmap','ffuf','feroxbuster','nuclei','httpx','katana','gowitness'];
  const keys=Object.keys(scans).sort((a,b)=>{const ia=order.indexOf(a),ib=order.indexOf(b);return (ia<0?99:ia)-(ib<0?99:ib);});
  return keys.map(k=>{
    const s=scans[k]; if(!s||typeof s!=='object') return '';
    const meta=[s.exit_code!=null?('exit '+esc(String(s.exit_code))):'', s.ran_at?esc(String(s.ran_at)):''].filter(Boolean).join(' &middot; ');
    const cmd=s.command?`<div class="am-scan-cmd"><span class="k">$</span>${esc(String(s.command))}</div>`:'';
    const out=s.output?_amPre(s.output):'';
    return `<div class="am-scan"><div class="am-scan-h">${tag(String(s.tool||k))}<span class="muted">${meta}</span></div>${cmd}${out}</div>`;
  }).filter(Boolean).join('');
}
// Operator-run commands (the pushed command log) attributed to this asset by the host/IP/URL they
// resolved to. Rendered in the Scan Output box next to the funnel scans. Each entry carries its
// output (capped at ingest, collapsed like the Audit tab's); the full output stays in the audit log.
function _amCommands(cmds){
  if(!Array.isArray(cmds)||!cmds.length) return '';
  return cmds.map(c=>{
    const who=c.agent_name?esc(String(c.agent_name)):'operator';
    const meta=[who, c.exit_code!=null?('exit '+esc(String(c.exit_code))):'', c.ts?esc(String(c.ts)):''].filter(Boolean).join(' &middot; ');
    const tgt=c.target_url||c.target||c.target_host||c.target_ip||'';
    const tgtLine=tgt?`<div class="am-scan-tgt muted">&rarr; ${esc(String(tgt))}</div>`:'';
    const cmd=c.command?`<div class="am-scan-cmd"><span class="k">$</span>${esc(String(c.command))}</div>`:'';
    const out=c.output?String(c.output):'';
    const trunc=(c.output_full_len!=null && Number(c.output_full_len)>out.length);
    const outBlock=out
      ? `<details class="audit-out"><summary>Output${trunc?` <span class="audit-out-trunc">(truncated &middot; ${n(c.output_full_len)} chars)</span>`:''}</summary><pre>${esc(out)}</pre></details>`
      : '';
    return `<div class="am-scan"><div class="am-scan-h">${tag(c.blocked?'blocked':'command')}<span class="muted">${meta}</span></div>${cmd}${tgtLine}${outBlock}</div>`;
  }).join('');
}
// score + score_breakdown[{points,desc,key,bucket}] → EASM score line + points table (desc order).
function _amScoring(score, bd){
  const head=score!=null?`<div class="am-row"><b>EASM score</b> <b style="color:var(--text-primary)">${esc(String(score))}</b> / 100</div>`:'';
  const rows=(Array.isArray(bd)?bd.slice():[]).sort((a,b)=>(Number(b&&b.points)||0)-(Number(a&&a.points)||0));
  const tbl=rows.length?`<table class="bento-tbl"><thead><tr><th>Pts</th><th>Signal</th><th>Bucket</th></tr></thead><tbody>`+
    rows.map(r=>`<tr><td>${esc(String(r.points!=null?r.points:''))}</td>`+
      `<td class="wrap">${esc(String(r.desc||r.key||''))}</td>`+
      `<td>${r.bucket?tag(String(r.bucket)):_AM_DASH}</td></tr>`).join('')+`</tbody></table>`:'';
  return head+tbl;
}
// paths[] + fuzz[{path,status}] → one deduped Path/Status table of discovered content.
function _amContent(paths, ...hitLists){
  // ffuf (fuzz) + feroxbuster (ferox) hits are both [{path,status}]. Collect ALL distinct statuses
  // per path (a Set) so two scanners disagreeing on a path (e.g. 403 vs 200) both show, rather than
  // one silently winning.
  const map=new Map();
  const add=(p,s)=>{ const k=String(p); if(!map.has(k)) map.set(k,new Set()); if(s!=null&&s!=='') map.get(k).add(String(s)); };
  hitLists.forEach(a=>(Array.isArray(a)?a:[]).forEach(x=>{ if(x&&x.path!=null) add(x.path, x.status); }));
  (Array.isArray(paths)?paths:[]).forEach(p=>{ if(p!=null) add(p, null); });
  if(!map.size) return '';
  return `<table class="bento-tbl"><thead><tr><th>Path</th><th>Status</th></tr></thead><tbody>`+
    [...map].map(([p,set])=>{ const s=[...set].join(' / ');
      return `<tr><td class="wrap">${esc(p)}</td><td>${s?esc(s):_AM_DASH}</td></tr>`; }).join('')+`</tbody></table>`;
}
// nuclei/nikto: {count, findings:[{name,severity[,template]}]} → compact severity-tagged table.
// A summary of the scanners' hits (distinct from the enriched per-finding cards in the Findings box).
function _amScanFindings(blob, label){
  if(!blob||typeof blob!=='object') return '';
  const fs=Array.isArray(blob.findings)?blob.findings:[];
  if(!fs.length) return '';
  const hasTpl=fs.some(f=>f&&f.template);
  const rows=fs.map(f=>{
    const sev=String((f&&f.severity)||'').toLowerCase();
    const col=SEVBG[sev]||'var(--text-muted)';
    return `<tr><td><span class="sevdot" style="color:${col};border:1px solid ${col}">${esc(sev||'—')}</span></td>`+
      `<td class="wrap">${esc(String((f&&f.name)||''))}</td>`+
      (hasTpl?`<td>${f&&f.template?esc(String(f.template)):_AM_DASH}</td>`:'')+`</tr>`;
  }).join('');
  return `<div class="bento-sub">${esc(label)}${blob.count!=null?' &middot; '+esc(String(blob.count)):''}</div>`+
    `<table class="bento-tbl"><thead><tr><th>Sev</th><th>Finding</th>${hasTpl?'<th>Template</th>':''}</tr></thead><tbody>${rows}</tbody></table>`;
}
// host_scripts[{id,output}] → labelled output blocks (nmap NSE host scripts).
function _amHostScripts(hs){
  if(!Array.isArray(hs)||!hs.length) return '';
  return hs.map(s=>(s&&(s.id||s.output))?`<div class="am-row"><b>${esc(String(s.id||''))}</b></div>${s.output?_amPre(s.output):''}`:'').filter(Boolean).join('');
}
// extra.ports[{port,scheme,http_status,title,server}] → HTTP services table (folded into Ports box).
function _amWebPorts(wp){
  if(!Array.isArray(wp)||!wp.length) return '';
  return `<table class="bento-tbl"><thead><tr><th>Port</th><th>Scheme</th><th>Status</th><th>Title / Server</th></tr></thead><tbody>`+
    wp.map(p=>`<tr><td>${tag(String(p.port!=null?p.port:''))}</td>`+
      `<td>${p.scheme?esc(String(p.scheme)):_AM_DASH}</td>`+
      `<td>${p.http_status!=null?esc(String(p.http_status)):_AM_DASH}</td>`+
      `<td class="wrap">${[p.title,p.server].filter(Boolean).map(x=>esc(String(x))).join(' &middot; ')||_AM_DASH}</td></tr>`).join('')+`</tbody></table>`;
}
// Fallback dump: every extra key NOT already surfaced by a dedicated box (passed in `handled`) —
// so a key with no renderer (e.g. scalar `port`), an empty/malformed value whose box rendered
// nothing, or an unrecognised key still shows here instead of silently vanishing, exactly like the
// old raw _amKvObj dump did.
function _amOther(extra, handled){
  if(!extra||typeof extra!=='object') return '';
  return Object.keys(extra).filter(k=>!handled.has(k))
    .map(k=>_kvrow(String(k), esc(_amFmtV(extra[k])))).filter(Boolean).join('');
}
// Findings severity buckets — mirrors the HC Report/Team format (5 buckets, info its own group);
// colours come from the shared SEVBG map (no separate copy to drift).
const _FBUCKETS=['critical','high','medium','low','info'];
function _fbucket(s){ s=String(s||'info').toLowerCase(); return (s==='critical'||s==='high'||s==='medium'||s==='low')?s:'info'; }
function _CHEV(cls){ return `<svg class="${cls}" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>`; }
function renderAssetDetail(d){
  const h=d.host||{};
  const ex=h.extra||{};   // the funnel's loud recon blobs; rendered into the boxes below.
  const handled=new Set();   // extra keys surfaced by a dedicated box; the rest fall to "Other signals".
  // 1. Overview
  const httpLine=[h.scheme, (h.http_status!=null?String(h.http_status):''), h.title].filter(Boolean).map(esc).join(' &middot; ');
  const ipLine=[h.ip, h.ptr].filter(Boolean).map(esc).join(' / ');
  const netLine=[h.net_asn, h.net_org, h.hosting].filter(Boolean).map(esc).join(' &middot; ');
  const overview=[
    _kvrow('Asset', esc(String(d.asset||''))),
    _kvrow('HTTP', httpLine),
    _kvrow('Server', h.server?esc(String(h.server)):''),
    _kvrow('IP / PTR', ipLine),
    _kvrow('Network', netLine),
    _kvrow('OS', h.os?esc(String(h.os)):''),
    _kvrow('Login panel', h.login_panel?tag('yes'):''),
    _kvrow('WAF / CDN', h.waf?tag(String(h.waf)):''),
    _kvrow('Priority', `<b style="color:var(--text-primary)">${esc(d.priority)}</b> &middot; ${_sevTag(d.worst)} &middot; ${esc(d.count)} Finding(s)`),
  ].join('')||_AM_DASH;
  // 2. Tech — neutral tags (like the HC funnel row)
  const tech=(d.tech||[]).map(t=>tag(String(t))).join('')||_AM_DASH;
  // 3. Ports — neutral port badge (service + version alongside), with the funnel's HTTP services
  //    (host.extra.ports) folded in below as a Web services table so both live in one box.
  const ports=(h.ports||[]);
  const nmapTbl=ports.length
    ? `<table class="bento-tbl"><thead><tr><th>Port</th><th>Service</th><th>Version</th></tr></thead><tbody>`+
      ports.map(p=>`<tr><td>${tag(String(p.port!=null?p.port:''))}</td>`+
        `<td>${p.service?esc(String(p.service)):_AM_DASH}</td>`+
        `<td>${p.version?esc(String(p.version)):_AM_DASH}</td></tr>`).join('')+
      `</tbody></table>`
    : '';
  const webPorts=_amWebPorts(ex.ports);
  if(webPorts) handled.add('ports');   // shown as "Web services" in the Ports box
  const portsInner=(nmapTbl||webPorts)
    ? nmapTbl+(webPorts?`<div class="bento-sub">Web Services</div>${webPorts}`:'')
    : _AM_DASH;
  // 4. CVEs — asset findings' CVEs + KEV + host version_cves + shodan vulns (incl. operator-added),
  //    all deduped into one colored view so a manually-added host CVE shows here too.
  const _seenCve=new Set((d.cves||[]).map(c=>String(c).toUpperCase()));
  const _extraCve=[...(h.version_cves||[]), ...((h.shodan||{}).vulns||[])]
    .map(c=>String(c)).filter(c=>{const u=c.toUpperCase(); if(!c||_seenCve.has(u))return false; _seenCve.add(u); return true;});
  const cveChips=(d.cves||[]).map(c=>cveWrap(c,tag(String(c),'var(--red)'))).join('')
    +(d.kev?'<span class="kev" style="margin-right:6px">KEV</span>':'')
    +_extraCve.map(c=>cveWrap(c,tag(c,'var(--red)'))).join('');
  const cves=cveChips||_AM_DASH;
  // 5. Findings — grouped into collapsible severity buckets, matching the HC Report (FindingsTriage)
  //    and Team (TeamServerPanel) findings format: square-ended severity-coloured underline headers,
  //    default-collapsed, info folded into low; each finding expands to its full enrichment. Toggles
  //    are wired via delegated data-attr clicks on the modal body (see _wirePicker).
  const _fRow=(f)=>{
    // Endpoint + CVSS live in the row header (below), so they are omitted from the detail rows.
    const parts=[
      _kv('CVEs', (f.cve_ids&&f.cve_ids.length)?f.cve_ids.map(esc).join(', '):''),
      _kv('CWE', f.cwe?esc(String(f.cwe)):''),
      _kv('ATT&CK', f.attack_technique_id?esc(String(f.attack_technique_id)):''),
      _kv('Description', f.description?esc(f.description):''),
      _kv('Remediation', f.remediation?esc(f.remediation):''),
      _kv('Evidence', f.evidence?`<span class="mono">${esc(String(f.evidence))}</span>`:''),
      _kv('Command', f.command?`<span class="mono">${esc(String(f.command))}</span>`:''),
      _kv('Reported By', (f.reported_by&&f.reported_by.length)?f.reported_by.map(esc).join(', '):''),
      _kv('Last Seen', f.last_seen?esc(f.last_seen):''),
    ].join('');
    const wd=f.fingerprint?`<button class="am-wd" type="button" title="Withdraw this finding from the Command Post" data-wd="${esc(f.fingerprint)}">Withdraw</button>`:'';
    const asset=f.endpoint?`<span class="fasset">${esc(f.endpoint)}</span>`:'';
    const cvss=f.cvss!=null?`<span class="fcvss">CVSS ${esc(String(f.cvss))}</span>`:'';
    return `<div class="am-frow" data-open="0">
      <button type="button" class="am-frow-h" data-find-toggle aria-expanded="false">${_CHEV('chev')}
        <span class="ftitle">${esc(f.title)}</span>${asset}${cvss}
        <span class="fsrc">${esc(f.source)}</span></button>
      <div class="am-fdetail">${parts}${wd}</div></div>`;
  };
  const findsGrouped=_FBUCKETS.map(b=>{
    const list=(d.findings||[]).filter(f=>_fbucket(f.severity)===b);
    if(!list.length) return '';
    const col=SEVBG[b];
    return `<div class="am-sevgroup" data-open="0">
      <button type="button" class="am-sevhead" data-sev-toggle aria-expanded="false"
        style="color:${col};border-bottom:2px solid color-mix(in srgb,${col} 55%,transparent)">
        ${_CHEV('chev')}<span>${b} &middot; ${list.length}</span></button>
      <div class="am-sevbody">${list.map(_fRow).join('')}</div></div>`;
  }).join('')||'<div class="opempty">No findings recorded.</div>';
  const findsInner=`<div class="bento-scroll">${findsGrouped}</div>`;
  // 6. Security + TLS + Headers
  const sec=h.security||{};
  const _list=(a,sep)=>(Array.isArray(a)&&a.length)?a.map(x=>esc(String(x))).join(sep):'';
  const secRows=[
    _kvrow('Grade', sec.grade?tag('Grade '+String(sec.grade),_gradeHue(sec.grade)):''),
    _kvrow('Missing', _list(sec.missing, ', ')),
    _kvrow('Weak', _list(sec.weak, '; ')),
    _kvrow('Cookies', _list(sec.cookie_issues, '; ')),
    _kvrow('CORS', sec.cors?esc(String(sec.cors)):''),
  ].join('');
  const tlsRows=_amKvObj(h.tls), hdrRows=_amKvObj(h.headers);
  const _sub=(label,rows)=>rows?`<div class="kvrow"><span class="k" style="color:var(--text-primary)">${label}</span></div>`+rows:'';
  const thInner=(secRows||tlsRows||hdrRows)
    ? `<div class="bento-scroll">`+_sub('Security',secRows)+_sub('TLS',tlsRows)+_sub('Headers',hdrRows)+`</div>`
    : _AM_DASH;
  // 7. Signals (product/service fingerprints the funnel identified — flat labels)
  const sig=(h.fingerprints||[]).map(s=>tag(String(s))).join('')||_AM_DASH;
  // 8. Shodan (org / ports / hostnames / vulns — CP-whitelisted subset)
  const sh=h.shodan||{};
  const shVulns=(sh.vulns||[]).map(v=>tag(String(v),'var(--red)')).join('');
  const shodanInner=[
    _kvrow('Org', sh.org?esc(String(sh.org)):''),
    _kvrow('Ports', (sh.ports&&sh.ports.length)?sh.ports.map(p=>tag(String(p))).join(''):''),
    _kvrow('Hostnames', (sh.hostnames&&sh.hostnames.length)?sh.hostnames.map(x=>esc(String(x))).join(', '):''),
    _kvrow('Vulns', shVulns),
  ].join('')||_AM_DASH;
  // 9. Screenshots
  // Validate the WHOLE data-URI against a strict image allowlist — a prefix check alone
  // lets an attacker smuggle a script-bearing value past it and out of the src attribute.
  const shot=(h.shot&&/^data:image\/(png|jpe?g|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$/.test(String(h.shot)))
    ?`<img src="${h.shot}" alt="host screenshot" loading="lazy" style="max-width:100%;border-radius:6px;border:1px solid var(--border);display:block">`
    :(h.screenshot?'<div class="am-row">Captured on Operator Host</div>':_AM_DASH);
  // 10. Coverage
  const ops=(d.operators||[]).map(o=>tag(String(o))).join('')||_AM_DASH;
  // 11. Funnel data — the loud recon blobs the HC pushes under host.extra, rendered as READABLE
  //     sections (scan output, scoring, content discovery, host scripts) instead of one raw JSON
  //     dump, and folded into the boxes above where they belong (web services → Ports). Web ports
  //     are consumed in the Ports box above; the rest below. Each box is included only when it has
  //     content so a sparse host stays compact. Anything unrecognised falls to "Other signals".
  const scoringInner=_amScoring(ex.score, ex.score_breakdown);
  if(scoringInner){ handled.add('score'); handled.add('score_breakdown'); }
  const contentInner=_amContent(ex.paths, ex.fuzz, ex.ferox);   // ffuf + feroxbuster hits
  if(contentInner){ handled.add('paths'); handled.add('fuzz'); handled.add('ferox'); }
  const scanFindingsInner=_amScanFindings(ex.nuclei,'Nuclei')+_amScanFindings(ex.nikto,'Nikto');
  if(scanFindingsInner){ handled.add('nuclei'); handled.add('nikto'); }
  const hostScriptsInner=_amHostScripts(ex.host_scripts);
  if(hostScriptsInner) handled.add('host_scripts');
  const scansInner=_amScans(ex.scans);
  const cmdInner=_amCommands(d.commands);   // operator-run commands attributed to this asset
  if(scansInner) handled.add('scans');
  // Every extra key not surfaced above (unrendered like scalar `port`, empty/malformed, or unknown).
  const otherInner=_amOther(ex, handled);
  const funnelBoxes=[
    scoringInner?_amBox('Priority Scoring', `<div class="bento-scroll">${scoringInner}</div>`):'',
    scanFindingsInner?_amBox('Scanner Findings', `<div class="bento-scroll">${scanFindingsInner}</div>`):'',
    contentInner?_amBox('Content Discovery', `<div class="bento-scroll">${contentInner}</div>`):'',
    hostScriptsInner?_amBox('Host Scripts', `<div class="bento-scroll">${hostScriptsInner}</div>`):'',
    otherInner?_amBox('Other Signals', `<div class="bento-scroll">${otherInner}</div>`):'',
    (scansInner||cmdInner)?_amBox('Scan Output', `<div class="bento-scroll">${scansInner}${cmdInner?('<div class="am-scan-sub">Operator Commands</div>'+cmdInner):''}</div>`, true):'',
  ].filter(Boolean).join('');
  return `<h2 id="am_title">${esc(d.asset)}</h2>
    <div class="am-meta">Priority <b style="color:var(--text-primary)">${esc(d.priority)}</b> &middot; Worst ${_sevTag(d.worst)} &middot; ${esc(d.count)} Finding(s)</div>
    <div class="bento-grid">
      ${_amBox('Overview', overview)}
      ${_amBox('Tech', tech)}
      ${_amBox('Ports', portsInner)}
      ${_amBox('CVEs', cves)}
      ${_amBox('Signals', sig)}
      ${_amBox('Shodan', shodanInner)}
      ${_amBox('Security / TLS / Headers', thInner)}
      ${_amBox('Screenshots', shot)}
      ${_amBox('Coverage', ops)}
      ${funnelBoxes}
      ${_amBox(`Findings (${(d.findings||[]).length})`, findsInner, true)}
    </div>`;
}
document.addEventListener('keydown',e=>{ if(e.key==='Escape'){closeAssetDetail();} });
async function loadAssignments(){
  const tb=document.getElementById('as_list');
  try{
    const resp=await opApi('GET','/admin/assignments');
    const assignments=resp.assignments||[];
    tb.innerHTML=assignments.length?assignments.map(a=>`<tr><td><span class="id">${esc(a.operator_id)}</span></td>
      <td><span class="opchip">${esc(a.target_type)}</span> <span class="id">${esc(a.target_value)}</span></td>
      <td>${esc(a.note||'')}</td>
      <td><span class="opbadge ${a.status==='done'?'active':''}">${esc(a.status)}</span></td></tr>`).join('')
      :'<tr><td colspan="4" class="opempty">No assignments yet.</td></tr>';
    renderDecon(resp.deconfliction);
  }catch(e){/* roster msg already surfaces auth errors */}
}
// ── per-engagement sync mode (LEAD WINS) ─────────────────────────────────────
// Reflects/updates the engagement-wide policy for the currently selected engagement (ENG).
// Highlights the active mode button and shows who set it. Unset engagements default to 'auto'.
function _paintSyncMode(mode){
  const a=document.getElementById('sync_auto'), man=document.getElementById('sync_manual');
  if(a) a.classList.toggle('active',mode==='auto');
  if(man) man.classList.toggle('active',mode==='manual');
}
async function loadSyncMode(){
  const lbl=document.getElementById('sync_eng_label'), msg=document.getElementById('sync_msg');
  if(!lbl) return;
  if(!ENG){lbl.textContent='Select an engagement on the Overview tab first.';_paintSyncMode('');if(msg)msg.textContent='';return;}
  lbl.innerHTML='Engagement <span class="id">'+esc(ENG)+'</span>:';
  try{
    const p=await opApi('GET','/admin/engagements/'+encodeURIComponent(ENG)+'/sync-policy');
    _paintSyncMode(p.mode);
    if(msg){msg.className='opmsg';msg.textContent=p.set_by?('Set '+esc(p.mode)+' by '+esc(p.set_by)):('Default: '+esc(p.mode)+' (unset)');}
  }catch(e){if(msg){msg.className='opmsg err';msg.textContent=e.message;}}
}
async function setSyncMode(mode){
  const msg=document.getElementById('sync_msg');
  if(!ENG){if(msg){msg.className='opmsg err';msg.textContent='Select an engagement on the Overview tab first.';}return;}
  const a=document.getElementById('sync_auto'), man=document.getElementById('sync_manual');
  if(a)a.disabled=true; if(man)man.disabled=true;
  try{
    const p=await opApi('POST','/admin/engagements/'+encodeURIComponent(ENG)+'/sync-policy',{mode:mode});
    _paintSyncMode(p.mode);
    if(msg){msg.className='opmsg ok';msg.textContent='Sync mode set to '+esc(p.mode)+'.';}
  }catch(e){if(msg){msg.className='opmsg err';msg.textContent=e.message;}}
  finally{if(a)a.disabled=false; if(man)man.disabled=false;}
}
async function opAssign(){
  const op=document.getElementById('as_op').value.trim(), eng=document.getElementById('as_eng').value.trim();
  const type=document.getElementById('as_type').value, val=document.getElementById('as_val').value.trim();
  const note=document.getElementById('as_note').value.trim();
  const m=document.getElementById('as_msg'); m.className='opmsg'; m.textContent='';
  if(!op||!eng||!val){m.className='opmsg err';m.textContent='Operator, engagement and target are required';return;}
  document.getElementById('as_btn').disabled=true;
  try{
    await opApi('POST','/admin/assignments',{operator_id:op,engagement_id:eng,target_type:type,target_value:val,note:note});
    m.className='opmsg ok';m.textContent='Assigned.';
    document.getElementById('as_val').value='';document.getElementById('as_note').value='';
    loadAssignments();
  }catch(e){m.className='opmsg err';m.textContent=e.message;}
  finally{document.getElementById('as_btn').disabled=false;}
}
// ── Assign-Work cascade: Operator -> Engagement -> Type -> Target, filled in order ────────────
// Operator dropdown = non-revoked roster; picking one narrows Engagement to just that operator's
// granted engagements (the server rejects assigning into an un-granted engagement, so the dropdown
// mirrors that rule). Target is a datalist combobox: suggestions scoped to the engagement+type, but
// free text is still allowed since the server accepts any value (the target may not exist yet).
//
// The 8s poll re-runs this whole cascade on every tick, so each element rewrites its <option>s only
// when its content actually changed — otherwise rewriting innerHTML would collapse an open dropdown
// mid-selection. repaintIfChanged() is that guard: sig is a JSON encoding of the display-relevant
// state (JSON, not a \x1f-joined string, so an operator-pushed value that happens to contain the
// separator byte can't alias two distinct sets to the same sig and suppress a needed repaint).
function repaintIfChanged(el,sig,paint){ if(!el||el.dataset.sig===sig) return; paint(); el.dataset.sig=sig; }
function fillAssignOperators(){
  const sel=document.getElementById('as_op'); if(!sel)return;
  const active=OPERATORS.filter(o=>o.status!=='revoked');
  repaintIfChanged(sel, JSON.stringify(active.map(o=>o.id)), ()=>{
    const prev=sel.value;
    sel.innerHTML='<option value="">select operator&hellip;</option>'+
      active.map(o=>`<option value="${esc(o.id)}">${esc(o.id)}</option>`).join('');
    if(prev && active.some(o=>o.id===prev)) sel.value=prev;
  });
  asOnOperator(true);   // roster refresh (Grant / poll / Refresh): keep the in-progress engagement
}
// preserve=true keeps the current engagement across a roster refresh; a real operator change
// (the onchange handler passes nothing) resets it to the new operator's grants. The typed Target
// value is never cleared here — it survives refreshes regardless (only suggestions rebuild).
function asOnOperator(preserve){
  const op=document.getElementById('as_op').value, eng=document.getElementById('as_eng');
  const prevEng=preserve?eng.value:'';
  const o=OPERATORS.find(x=>x.id===op), engs=(o&&o.engagements)||[];
  // Skip the innerHTML rewrite on a poll tick when neither the selected operator nor its grants
  // changed, so an open engagement dropdown isn't collapsed (sig = op + its grants).
  repaintIfChanged(eng, JSON.stringify([op,engs]), ()=>{
    if(!op||!engs.length){
      eng.innerHTML='<option value="">'+(op?'no engagements granted':'select operator first&hellip;')+'</option>';
      eng.disabled=true;
    }else{
      eng.innerHTML='<option value="">select engagement&hellip;</option>'+
        engs.map(e=>`<option value="${esc(e)}">${esc(e)}</option>`).join('');
      eng.disabled=false;
      if(prevEng && engs.includes(prevEng)) eng.value=prevEng;
    }
  });
  asOnEngagement();
}
async function asOnEngagement(){ asSetPlaceholder(); await asRefreshTargets(); }
function asOnType(){ asSetPlaceholder(); asRefreshTargets(); }
function asSetPlaceholder(){
  const t=document.getElementById('as_type').value;
  document.getElementById('as_val').placeholder=
    ({cve:'CVE-2021-26855',host:'host.example.com',ip:'10.13.37.5',asset:'host or URL'})[t]||'target';
}
// Both the engagement change and the type change route through here, so a type switch that lands
// before the assets fetch resolves still awaits it (no empty-datalist race). Target value untouched.
async function asRefreshTargets(){
  const eng=document.getElementById('as_eng').value, dl=document.getElementById('as_val_dl');
  if(!eng){ if(dl){dl.innerHTML='';dl.dataset.sig='';} return; }
  await asLoadTargets(eng);
  asFillTargets();
}
// 20s TTL so operator-pushed assets/CVEs surface without a full reload; failures are NOT cached
// (a transient /admin/assets error retries on the next change instead of sticking empty).
async function asLoadTargets(eng){
  const c=_asTargetCache[eng];
  if(c && (Date.now()-c.ts)<20000) return;
  try{ const a=await opApi('GET','/admin/assets?engagement_id='+encodeURIComponent(eng)); _asTargetCache[eng]={ts:Date.now(),assets:a.assets||[]}; }
  catch(e){ /* leave uncached: retry on the next change */ }
}
function asFillTargets(){
  const dl=document.getElementById('as_val_dl'); if(!dl)return;
  const eng=document.getElementById('as_eng').value, type=document.getElementById('as_type').value;
  const assets=(_asTargetCache[eng]||{}).assets||[];
  let cands=[];
  if(type==='cve'){ const set=new Set(); assets.forEach(r=>(r.cves||[]).forEach(c=>set.add(c))); cands=[...set]; }
  else if(type==='ip'){ cands=assets.map(r=>r.asset).filter(_asIsIp); }
  else if(type==='host'){ cands=assets.map(r=>r.asset).filter(s=>!_asIsIp(s)); }
  else { cands=assets.map(r=>r.asset); }
  cands=[...new Set(cands)].filter(Boolean).sort().slice(0,300);
  // Guard the datalist repaint too: asRefreshTargets runs on every poll tick, and rewriting an open
  // suggestion popup would flicker/close it. Skip when the candidate set for this engagement+type is
  // unchanged (sig = eng + type + the candidate list).
  repaintIfChanged(dl, JSON.stringify([eng,type,cands]), ()=>{
    dl.innerHTML=cands.map(c=>`<option value="${esc(c)}"></option>`).join('');
  });
}
// Suggestion-bucket heuristic only (free text always wins): strip scheme + path, accept a dotted
// quad with octets <=255 and an optional :port, else treat a colon-bearing hex string as IPv6.
function _asIsIp(s){
  const h=String(s).replace(/^[a-z][a-z0-9+.-]*:\/\//i,'').split('/')[0];
  const m=h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?$/);
  if(m) return m.slice(1,5).every(o=>+o<=255);
  const h6=h.replace(/^\[/,'').replace(/\](?::\d+)?$/,'');   // strip [..] and an optional ]:port
  return h6.includes(':') && /^[0-9a-f:]+$/i.test(h6);
}
// ── coverage tab ─────────────────────────────────────────────────────────────
let _COV_ASSETS=[],_COV_BEST={};
function _covBest(map,key,st){
  const rank={done:0,in_progress:1,assigned:2};
  const prev=map[key]; if(!prev||rank[st]<rank[prev]) map[key]=st;
}
function _covMatch(r,q){
  if(!q)return true;
  const hay=(r.asset+' '+(r.tech||[]).join(' ')+' '+(r.cves||[]).join(' ')+' '+r.worst
    +' '+(r.operators||[]).join(' ')+((r.operators||[]).length?'':' uncovered')).toLowerCase();
  return q.toLowerCase().split(/\s+/).filter(Boolean).every(tok=>hay.includes(tok));
}
function _covRing(pct){
  const r=26,sw=6,c=2*Math.PI*r,fill=pct/100*c;
  return `<div class="cov-ring"><svg width="68" height="68" viewBox="0 0 68 68" aria-hidden="true">
    <circle cx="34" cy="34" r="${r}" fill="none" stroke="var(--bg-surface)" stroke-width="${sw}"/>
    <circle cx="34" cy="34" r="${r}" fill="none" stroke="var(--bronze)" stroke-width="${sw}"
      stroke-dasharray="${fill} ${c-fill}" stroke-linecap="round"
      transform="rotate(-90 34 34)"/></svg><div class="ring-label">${pct}%</div></div>`;
}
async function loadCoverage(){
  const bEl=document.getElementById('cov_board'),pEl=document.getElementById('cov_panels');
  if(!ENG){bEl.innerHTML='';pEl.innerHTML='<div class="empty" style="grid-column:1/-1">'+NOENG_INNER+'</div>';return;}
  try{
    const [met,ast,asg]=await Promise.all([
      opApi('GET','/v1/metrics?engagement_id='+encodeURIComponent(ENG)),
      opApi('GET','/admin/assets?engagement_id='+encodeURIComponent(ENG)),
      opApi('GET','/admin/assignments?engagement_id='+encodeURIComponent(ENG))]);
    _COV_ASSETS=ast.assets||[];
    _COV_BEST={};
    for(const a of (asg.assignments||[])){
      if(!a.operator_id||!a.target_value)continue;
      const tv=(a.target_value||'').trim(),tt=(a.target_type||'').toLowerCase();
      if(tt==='cve'){
        const cu=tv.toUpperCase();
        for(const r of _COV_ASSETS){ if((r.cves||[]).includes(cu)) _covBest(_COV_BEST,r.asset.toLowerCase(),a.status); }
      }else{ _covBest(_COV_BEST,tv.toLowerCase(),a.status); }
    }
    renderCovBoard(met);
    renderCovPanels(met);
  }catch(e){bEl.innerHTML='';pEl.innerHTML='<div class="empty" style="grid-column:1/-1"><div class="big">'+esc(e.message)+'</div></div>';}
}
// ── audit tab: consolidated per-operator audit log, with a per-operator verify badge ──
const _AICHECK=`<svg class="audit-ico" viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8.6l3.3 3.2L13 4.4"/></svg>`;
const _AICROSS=`<svg class="audit-ico" viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4.2 4.2l7.6 7.6M11.8 4.2l-7.6 7.6"/></svg>`;
const _EVSET=['executed','blocked','rejected','proposed','approved'];
function _auditTime(ts){return String(ts||'').replace('T',' ').replace(/(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$/,'');}
function auditRow(e){
  const et=(e.event_type||'').toLowerCase(), ec=e.exit_code;
  const evCls=_EVSET.includes(et)?et:'';
  const failed=et==='blocked'||(ec!=null&&ec!==0);
  const result=et==='blocked'?'blocked':(ec==null?'&mdash;':(ec===0?'ok':'exit '+n(ec)));
  const out=e.output||'';
  const trunc=(e.output_full_len!=null && e.output_full_len>out.length);
  const outBlock=out
    ? `<details class="audit-out"><summary>Output${trunc?` <span class="audit-out-trunc">(truncated &middot; ${n(e.output_full_len)} chars)</span>`:''}</summary><pre>${esc(out)}</pre></details>`
    : '';
  return `<tr><td class="c-seq">${n(e.seq)}</td>`
    +`<td class="c-time">${esc(_auditTime(e.ts))}</td>`
    +`<td><span class="ev ${evCls}">${esc(e.event_type||'—')}</span></td>`
    +`<td class="c-agent">${esc(e.agent_name||'—')}</td>`
    +`<td class="c-egress">${e.source_ip?esc(e.source_ip):'&mdash;'}</td>`
    +`<td><div class="audit-cmd">${esc(e.command||'—')}</div>`
      +`${e.target?`<div class="audit-tgt">${esc(e.target)}</div>`:''}${outBlock}</td>`
    +`<td class="audit-res ${failed?'bad':''}">${result}</td></tr>`;
}
function auditOp(o){
  const v=o.verified, s=o.state, ents=o.entries||[];    // v: true|false|null(empty); s: 3-state|null
  // 3-state when the off-box mirror is on (o.state), else legacy 2-state from o.verified.
  const tampered=(s==='TAMPERED')||(s==null&&v===false);
  const local=(s==='LOCAL_ONLY');
  // No mirror configured (s==null) + a self-consistent chain is keyless verification only,
  // NOT reconciled-and-off-box — present it amber "Self-consistent", matching the Overview
  // integrity badge. Green "Verified" is reserved for the reconciled 3-state path (s==='VERIFIED').
  const selfonly=(s==null&&v===true);
  // Phase-2 SIGNED dimension (o.signed): signed | unsigned | degraded | invalid | null.
  // ANTI-DOWNGRADE: an invalid signature is a red alarm and a stripped/degraded one is an
  // amber alarm; either FOLDS INTO the badge so a signed-then-stripped chain never renders
  // as a lone green "Verified", even when the keyless chain + off-box mirror reconciled.
  const sig=o.signed;
  const state=tampered?'bad':(sig==='invalid'?'bad':((local||selfonly||sig==='degraded')?'local':(v===null?'empty':'ok')));
  const label=tampered?'Tampered':(sig==='invalid'?'Signature Invalid':(local?'Local Only':(sig==='degraded'?'Signature Stripped':(selfonly?'Self-Consistent':(v===null?'Empty':'Verified')))));
  const icon=tampered?_AICROSS:(sig==='invalid'?_AICROSS:((local||sig==='degraded')?'&#8943;':(v===null?'':_AICHECK)));
  // On the good paths, a small pill states the signature verdict alongside the chain badge:
  // green "Signed" = origin proven end-to-end; muted "Unsigned" = rollout (chain + mirror
  // still hold, but no cryptographic proof of origin).
  const sigPill=sig==='signed'
    ? `<span class="sigchip ok" title="Batch-tip signature verifies against the operator's mTLS leaf key, anchored off-box to the step-ca CA: proof of origin against a store-write attacker.">Signed</span>`
    : (sig==='signed_local'
      ? `<span class="sigchip local" title="Batch-tip signature verifies, but the trust anchor is not proven off-box (no mirror, or the mirror was unreachable). Origin is verified against the presented key, not against a store-write attacker.">Signed&middot;Local</span>`
      : (sig==='unsigned'
        ? `<span class="sigchip muted" title="No batch-tip signature (rollout): the chain and off-box mirror still hold, but origin is not cryptographically proven.">Unsigned</span>`
        : ''));
  const blocked=ents.filter(e=>(e.event_type||'').toLowerCase()==='blocked').length;
  const run=ents.filter(e=>(e.event_type||'').toLowerCase()==='executed').length;
  const rows=ents.map(auditRow).join('')||'<tr><td colspan="7" class="opempty">No entries.</td></tr>';
  const chainWarn=tampered
    ? `<div class="audit-op-warn"><b>Chain verification failed.</b> A stored entry was edited, reordered, or dropped, or else the off-box mirror diverged (a wholesale rewrite or truncated tail). Preserve the store and investigate before trusting this operator&rsquo;s log.</div>`
    : (local
      ? `<div class="audit-op-note"><b>Awaiting mirror reconciliation.</b> The chain is self-consistent, but its off-box copy is still pending or unreachable, so a wholesale rewrite cannot yet be ruled out.</div>`
      : '');
  const sigWarn=sig==='degraded'
    ? `<div class="audit-op-warn"><b>Signature stripped.</b> This operator has signed a batch tip before, but the current chain tip carries no valid signature: an advance without signing, or a silently removed signature. Treat as suspicious until the operator re-signs.</div>`
    : (sig==='invalid'
      ? `<div class="audit-op-warn"><b>Signature invalid.</b> A stored tip signature no longer verifies against the current chain tip: the signed content was altered, or the signature/key is corrupt. Preserve the store and investigate.</div>`
      : '');
  const warn=chainWarn+sigWarn;
  const secAlarm=(tampered||sig==='invalid');
  return `<section class="audit-op ${secAlarm?'tampered':((local||sig==='degraded')?'localonly':'')}">
    <div class="audit-op-head">
      <span class="audit-op-badge ${state}">${icon}</span>
      <span class="audit-op-id">${esc(o.operator)}</span>
      <span class="audit-op-state ${state}">${label}</span>${sigPill}
      <span class="audit-op-meta"><span><b>${n(o.count)}</b> entr${o.count===1?'y':'ies'}</span>`
        +`${run?`<span><b>${n(run)}</b> run</span>`:''}`
        +`${blocked?`<span class="blk"><b>${n(blocked)}</b> blocked</span>`:''}</span>
    </div>${warn}
    <table class="audit-table"><thead><tr><th>#</th><th>Time</th>`
      +`<th>Event</th><th>Agent</th><th>Egress</th><th>Command</th><th>Result</th></tr></thead>`
      +`<tbody>${rows}</tbody></table></section>`;
}
function auditSummary(ops){
  const nOps=ops.length, nEnt=ops.reduce((a,o)=>a+(o.count||0),0);
  // 3-state aware: TAMPERED (mirror on) OR verified===false (mirror off) is the alarm;
  // LOCAL_ONLY is surfaced but is NOT an alarm (self-consistent, mirror just pending).
  const tampered=ops.filter(o=>o.state==='TAMPERED'||(o.state==null&&o.verified===false)).length;
  const local=ops.filter(o=>o.state==='LOCAL_ONLY').length;
  // Phase-2: an invalid or stripped (degraded) signature is a SEPARATE alarm axis from the
  // chain/mirror one — a signed-then-stripped operator is suspicious even with a clean chain.
  const sigAlarm=ops.filter(o=>o.signed==='invalid'||o.signed==='degraded').length;
  const signed=ops.filter(o=>o.signed==='signed').length;
  const alarm=tampered>0||sigAlarm>0;
  const lead=alarm
    ? `<span class="as-bad">${_AICROSS}</span><span>`
      +(tampered?`<b>${n(tampered)} of ${n(nOps)}</b> operator log${nOps===1?'':'s'} failed verification`:'')
      +(tampered&&sigAlarm?' &middot; ':'')
      +(sigAlarm?`<b>${n(sigAlarm)}</b> signature alarm${sigAlarm===1?'':'s'}`:'')
      +(local?` &middot; ${n(local)} awaiting mirror`:'')+`</span>`
    : (local
      ? `<span class="as-local">${_AICHECK}</span><span><b>${n(nOps-local)} of ${n(nOps)}</b> verified &middot; <b>${n(local)}</b> awaiting off-box mirror</span>`
      : `<span class="as-ok">${_AICHECK}</span><span><b>All ${n(nOps)}</b> operator log${nOps===1?'':'s'} verified &amp; reconciled</span>`);
  return `<div class="audit-summary ${alarm?'alarm':''}"><div class="as-lead">${lead}</div>`
    +`<div class="as-metrics"><span class="m"><b>${n(signed)}</b> signed</span>`
    +`<span class="m"><b>${n(nEnt)}</b> entries</span>`
    +`<span class="m"><b>${n(nOps)}</b> operator${nOps===1?'':'s'}</span></div></div>`;
}
async function loadAudit(){
  const el=document.getElementById('audit_body'), msg=document.getElementById('audit_msg'); msg.textContent='';
  const ah=document.querySelector('.audit-head');
  if(!ENG){el.innerHTML='<div class="empty">'+NOENG_INNER+'</div>';if(ah)ah.style.display='none';return;}
  try{
    const d=await opApi('GET','/v1/audit?engagement_id='+encodeURIComponent(ENG));
    const ops=d.operators||[];
    if(!ops.length){el.innerHTML='<div class="empty"><div class="big">No audit logs yet</div>No operator has synced their command history to this engagement.</div>';if(ah)ah.style.display='none';return;}
    if(ah)ah.style.display='';el.innerHTML=auditSummary(ops)+ops.map(auditOp).join('');
  }catch(e){msg.className='opmsg err';msg.textContent=e.message;el.innerHTML='<div class="empty"><div class="big">Could not load the audit log</div>'+esc(e.message)+'</div>';if(ah)ah.style.display='none';}
}

// -- box health (GET /v1/health, no engagement) + doctor runbook. Rendered inside the Settings
//    "Health" sub-tab (not a top-nav tab); loadHealth() caches its payload for _TAB_TTL. --
function _healthCls(st){
  const s=String(st||'').toLowerCase();
  if(s==='ok') return {c:'ok',col:'var(--green)',ic:_AICHECK};
  if(s==='warn') return {c:'local',col:'var(--yellow)',ic:'&#8943;'};
  if(s==='bad') return {c:'bad',col:'var(--red)',ic:_AICROSS};
  return {c:'empty',col:'var(--text-muted)',ic:'&#8943;'};   // off / unknown -> neutral
}
function healthSummary(d){
  const st=String(d.status||'unknown').toLowerCase();
  const bad=(st==='unhealthy'), warn=(st==='degraded');
  const lead=bad
    ? `<span class="as-bad">${_AICROSS}</span><span><b>${GK(st)}</b> &middot; one or more critical checks failed</span>`
    : (warn
      ? `<span class="as-local">${_AICHECK}</span><span><b>${GK(st)}</b> &middot; degraded &mdash; see checks below</span>`
      : `<span class="as-ok">${_AICHECK}</span><span><b>${GK(st)}</b> &middot; all checks passing</span>`);
  const gen=d.generated_at?`<div class="as-metrics"><span class="m">${esc(_auditTime(d.generated_at))}</span></div>`:'';
  return `<div class="audit-summary ${bad?'alarm':''}"><div class="as-lead">${lead}</div>${gen}</div>`;
}
// Guided "how to enable" for the two boot-wired hardening features the app CANNOT toggle itself
// (it holds no Docker socket and manages no host secrets by design). Rendered only when the check
// is 'off', as a collapsed runbook the lead runs ON the box, then re-checks via Refresh.
const _HL_CODE='font-family:var(--font-mono);font-size:12px;background:var(--bg-surface);border:1px solid var(--border);border-radius:5px;padding:2px 6px;color:var(--text-primary);';
function _hlStep(html){return '<li style="margin:6px 0">'+html+'</li>';}
function _hlCode(t){return '<code style="'+_HL_CODE+'white-space:pre-wrap;word-break:break-all">'+esc(t)+'</code>';}
function _healthEnableGuide(key){
  let steps='',warn='';
  if(key==='encryption'){
    steps=_hlStep('Generate a 32-byte key OWNED BY the app UID (10001) so the container can read it — chown needs root/sudo: '+_hlCode('head -c32 /dev/urandom > secrets/cp_dek && chmod 600 secrets/cp_dek && sudo chown 10001 secrets/cp_dek'))
      +_hlStep('In '+_hlCode('.env')+' set '+_hlCode('CP_BLOB_ENCRYPTION=on')+' and '+_hlCode('CP_DEK_HOST_FILE=./secrets/cp_dek'))
      +_hlStep('Apply on the box: '+_hlCode('scripts/cp-doctor.sh')+', then press Refresh');
    warn='Back up the key. If it is lost, already-encrypted data cannot be recovered. With encryption on but no readable key the app fails closed at boot — a persistent "Enabled but DEK not loaded" usually means the key file is not owned by UID 10001.';
  } else {  // mirror
    steps=_hlStep('Create an S3 Object-Lock bucket (see '+_hlCode('docs/deploy-aws.md')+'). The box uses its EC2 instance role over IMDS, so no AWS keys are stored')
      +_hlStep('In '+_hlCode('.env')+' set '+_hlCode('CP_MIRROR_BACKEND=s3')+' and '+_hlCode('CP_MIRROR_BUCKET=your-bucket')+' (region optional)')
      +_hlStep('Apply on the box: '+_hlCode('scripts/cp-doctor.sh')+', then press Refresh');
    warn='The mirror is the tamper-evidence anchor: keep the bucket in a separate trust domain (Object-Lock, no delete) so a compromised box cannot rewrite it.';
  }
  return '<details class="hl-guide"><summary>How to enable</summary>'
    +'<ol style="margin:8px 0 4px;padding-left:20px;color:var(--text-secondary);line-height:1.5">'+steps+'</ol>'
    +'<div class="hl-warn">'+esc(warn)+'</div>'
    +'<div class="hl-note">The app never runs this itself — it holds no Docker socket by design.</div>'
    +'</details>';
}
function healthChecks(d){
  const checks=d.checks||[];
  if(!checks.length) return '<div class="opempty">No checks reported.</div>';
  return checks.map(function(c){
    const m=_healthCls(c.status);
    const meta=[];
    if(c.days_left!=null) meta.push('<span><b>'+n(c.days_left)+'</b> days left</span>');
    if(c.pending!=null) meta.push('<span><b>'+n(c.pending)+'</b> pending</span>');
    const probs=(c.problems&&c.problems.length)
      ? `<div class="audit-op-warn">${c.problems.map(function(x){return esc(x);}).join(' &middot; ')}</div>`
      : '';
    const off=String(c.status||'').toLowerCase()==='off';
    const guide=(off&&(c.key==='encryption'||c.key==='mirror'))?_healthEnableGuide(c.key):'';
    return `<section class="audit-op ${m.c==='bad'?'tampered':(m.c==='local'?'localonly':'')}">`
      +`<div class="audit-op-head">`
        +`<span class="audit-op-badge ${m.c}">${m.ic}</span>`
        +`<span class="audit-op-id">${esc(c.label||c.key||'')}</span>`
        +`<span class="opbadge" style="color:${m.col};border-color:${m.col}">${GK(String(c.status||''))}</span>`
        +`<span class="audit-op-meta">${meta.join('')}</span>`
      +`</div>`
      +`<div class="audit-op-note" style="color:var(--text-secondary)">${esc(c.detail||'')}</div>${probs}${guide}`
    +`</section>`;
  }).join('');
}
function healthRunbook(rb){
  rb=rb||{};
  const note=String(rb.note||'');
  const codeStyle='font-family:var(--font-mono);font-size:12px;background:var(--bg-surface);border:1px solid var(--border);border-radius:5px;padding:2px 6px;color:var(--text-primary);white-space:nowrap;';
  return '<section class="audit-op"><div class="audit-op-head"><span class="audit-op-id">Doctor Runbook</span></div>'
    +'<div class="audit-op-note" style="border:0;padding:12px 18px;color:var(--text-secondary);line-height:1.65">'
    +(note?esc(note)+' ':'')
    +'To update and self-heal this Command Post, run <code style="'+codeStyle+'">scripts/cp-doctor.sh</code> on the box it runs on. It pulls the latest code, rebuilds, restarts, re-resolves nginx, and re-verifies. Add <code style="'+codeStyle+'">--check</code> to diagnose only, changing nothing. The app never runs this itself; it holds no Docker socket by design.'
    +'</div></section>';
}
let _healthData=null,_healthAt=0;
function _renderHealthBody(d){
  const el=document.getElementById('health_body'); if(!el) return;
  el.innerHTML=healthSummary(d)+healthChecks(d)+healthRunbook(d.runbook);
}
async function loadHealth(force){
  const el=document.getElementById('health_body'), msg=document.getElementById('health_msg');
  if(!el) return;   // Health sub-tab not currently rendered
  if(msg){msg.className='opmsg';msg.textContent='';}
  // Cache the last box-health payload: re-opening / re-rendering the Health sub-tab within the
  // tab TTL repaints from cache instead of re-hitting GET /v1/health over the SSH tunnel. The
  // in-panel Refresh button passes force=true to bypass the cache.
  if(!force && _healthData && (Date.now()-_healthAt)<_TAB_TTL){ _renderHealthBody(_healthData); return; }
  try{
    const d=await opApi('GET','/v1/health');
    _healthData=d; _healthAt=Date.now(); _renderHealthBody(d);
  }catch(e){
    // Drop the cache so a later re-render re-fetches (and re-surfaces the error) rather than
    // silently repainting a now-stale last-good payload as if the box were still up.
    _healthData=null; _healthAt=0;
    if(msg){msg.className='opmsg err';msg.textContent=e.message;}el.innerHTML='<div class="empty"><div class="big">Could not load health</div>'+esc(e.message)+'</div>';
  }
}

// -- report tab: per-engagement deliverables. Reuses HC's exact renderers via the
//    lead-gated /report/* routes; each report opens in a new tab. State is held in
//    the DOM (checkboxes / inputs), so there's nothing to persist. --
let _repSections=[];   // [{id,label}] Findings-report section catalogue (data-independent)
// Mirror HC's currentReportTheme(): read this dashboard's live CSS vars and forward them as
// the report theme so HC/CP palette parity holds (esp. the --sev-* Colorblind-Safe scale +
// the bronze accent). The builder re-validates every value through _SAFE_THEME_VALUE, so a
// junk/injected var can never reach the report CSS.
function currentReportTheme(){
  const cs=getComputedStyle(document.documentElement);
  const g=v=>cs.getPropertyValue(v).trim();
  const map={bg:'--bg-black',panel:'--bg-panel',surface:'--bg-surface',border:'--border',
    purple:'--bronze',purple_bright:'--bronze-bright',text:'--text-primary',muted:'--text-muted',
    green:'--green',red:'--red',orange:'--orange',yellow:'--yellow',blue:'--blue',
    sev_critical:'--sev-critical',sev_high:'--sev-high',sev_medium:'--sev-medium',
    sev_low:'--sev-low',sev_info:'--sev-info'};
  const out={};
  for(const k in map){ const val=g(map[k]); if(val) out[k]=val; }
  return out;
}
function _repSelected(){
  return _repSections.filter(s=>{const c=document.getElementById('repsec_'+s.id);return c&&c.checked;});
}
function _repSyncCount(){
  const sel=_repSelected().length, tot=_repSections.length;
  const c=document.getElementById('rep_sel_count'); if(c) c.textContent='· '+sel+'/'+tot;
  const b=document.getElementById('rep_toggle_all'); if(b) b.textContent=(sel===tot&&tot>0)?'Clear All':'Select All';
}
function repToggleAll(){
  const on=_repSelected().length!==_repSections.length;   // if not all on -> select all; else clear
  _repSections.forEach(s=>{const c=document.getElementById('repsec_'+s.id);if(c)c.checked=on;});
  _repSyncCount();
}
function _repParams(redact){
  // Base params: live theme + redact flag. Only 0/false/no opts out server-side; we send an
  // explicit 0 when the toggle is off so the default-ON never masks an intentional raw export.
  const p=currentReportTheme();
  p.redact = redact ? '1' : '0';
  return new URLSearchParams(p);
}
function openReport(style){
  if(!ENG){ const m=document.getElementById('report_msg'); if(m){m.className='opmsg err';m.textContent='Select an engagement first.';} return; }
  if(style==='exec'){
    const redact=document.getElementById('rep_findings_redact').checked;
    const p=_repParams(redact);
    p.set('style','exec');
    const title=(document.getElementById('rep_title').value||'').trim();
    const prep=(document.getElementById('rep_prepared').value||'').trim();
    const cls=document.getElementById('rep_class').value||'Confidential';
    if(title) p.set('title',title);
    if(prep) p.set('prepared_for',prep);
    p.set('classification',cls);
    // Section picker: empty/absent = all sections. Only send when a strict subset is chosen.
    const sel=_repSelected();
    if(sel.length && sel.length!==_repSections.length) p.set('sections',sel.map(s=>s.id).join(','));
    window.open('/report/'+encodeURIComponent(ENG)+'?'+p.toString(),'_blank');
  }else{
    const redact=document.getElementById('rep_tech_redact').checked;
    window.open('/report/'+encodeURIComponent(ENG)+'?'+_repParams(redact).toString(),'_blank');
  }
}
function openSurus(){
  if(!ENG) return;
  const redact=document.getElementById('rep_surus_redact').checked;
  window.open('/report/surus/'+encodeURIComponent(ENG)+'?'+_repParams(redact).toString(),'_blank');
}
async function loadReport(){
  const msg=document.getElementById('report_msg'); msg.className='opmsg'; msg.textContent='';
  const grid=document.getElementById('rep_sections');
  if(!ENG){ if(grid) grid.innerHTML='<div class="opempty">'+NOENG_INNER+'</div>'; return; }
  // 1. Section catalogue (data-independent; fetch once, then reuse).
  try{
    if(!_repSections.length){
      const d=await opApi('GET','/report/sections');
      _repSections=(d&&d.findings)||[];
    }
    // Render the section checklist ONCE — it is state held in the DOM. Re-rendering on
    // every loadReport() (Refresh, or a tab-return after the TTL) would reset every box to
    // checked and silently discard the lead's deselection. Only (re)build when it has not
    // been populated yet (first load, or a prior fetch failure left it without checkboxes).
    if(grid && !grid.querySelector('input[type=checkbox]')){
      grid.innerHTML = _repSections.length
        ? _repSections.map(s=>`<label class="rep-secitem"><input type="checkbox" id="repsec_${esc(s.id)}" checked onchange="_repSyncCount()"><span>${esc(s.label||s.id)}</span></label>`).join('')
        : '<div class="opempty">No sections.</div>';
    }
    _repSyncCount();
  }catch(e){ msg.className='opmsg err'; msg.textContent=e.message; }
  // 2. Surus gate: enable its button only once a Surus pass has produced findings.
  const btn=document.getElementById('rep_surus_btn'), hint=document.getElementById('rep_surus_hint');
  try{
    const s=await opApi('GET','/report/surus/status/'+encodeURIComponent(ENG));
    const has=!!(s&&s.has_run);
    if(btn) btn.disabled=!has;
    if(hint) hint.textContent = has ? 'opens in a new tab · Save as PDF' : 'Run Surus first: this report unlocks once a Surus pass has run.';
  }catch(e){ if(btn) btn.disabled=true; }
}

function renderCovBoard(m){
  const cov=m.coverage||{},byOp=cov.by_operator||[],gaps=cov.unassigned_priority||[];
  const ca=cov.assigned_assets||0,ta=cov.total_assets||0,pct=ta?Math.round(ca/ta*100):0;
  let nA=0,nW=0,nD=0;
  for(const op of byOp) for(const t of (op.targets||[])){
    if(t.status==='done')nD++; else if(t.status==='in_progress')nW++; else nA++; }
  document.getElementById('cov_board').innerHTML=`<div class="board">
    <div class="board-lead">
      ${_covRing(pct)}
      <div><div class="lead-n">${n(ca)}<span style="font-size:18px;color:var(--text-muted);font-weight:400">/${n(ta)}</span></div>
        <div class="lead-l">${GK('Assets Covered')}</div></div>
    </div>
    <div class="board-tier">
      <div class="tier-label">${GK('Assignments')}</div>
      <div class="tier-stats">
        ${stat(nA,'Assigned',nA>0?'var(--text-muted)':null)}
        ${stat(nW,'In Progress',nW>0?'var(--blue)':null)}
        ${stat(nD,'Done',nD>0?'var(--green)':null)}
      </div>
    </div>
    <div class="board-tier">
      <div class="tier-label${gaps.length?' act':''}">${GK('Attention')}</div>
      <div class="tier-stats">
        ${stat(gaps.length,'Priority Gaps',gaps.length>0?'var(--orange)':null)}
        ${stat(byOp.length,'Operators',null)}
      </div>
    </div>
  </div>`;
}
function renderCovPanels(m){
  const cov=m.coverage||{},byOp=cov.by_operator||[],gaps=cov.unassigned_priority||[];
  let opHtml='';
  if(byOp.length){
    opHtml='<div class="oprog">'+byOp.map(op=>{
      const tgts=op.targets||[],total=op.total||tgts.length||1;
      const done=op.done||0,wip=tgts.filter(t=>t.status==='in_progress').length,asgn=tgts.filter(t=>t.status==='assigned').length;
      const pD=done/total*100,pW=wip/total*100,pA=asgn/total*100;
      const chips=tgts.map(t=>{const col=ASTAT[t.status]||'var(--text-secondary)';
        return `<span class="covchip" style="border-color:${col};color:${col}" title="${esc(t.type)} \xb7 ${esc(t.status)}">${esc(t.value)}</span>`;}).join('');
      return `<div class="oprog-card">
        <div class="oprog-head">${opBadge(op.operator)}<span class="oprog-name">${esc(op.operator)}</span>
          <span class="oprog-count">${n(done)}/${n(total)} done</span></div>
        <div class="oprog-bar"><i class="seg-done" style="width:${pD}%"></i><i class="seg-wip" style="width:${pW}%"></i><i class="seg-asgn" style="width:${pA}%"></i></div>
        <div class="covtargets">${chips}</div>
      </div>`;}).join('')+'</div>';
  }else{opHtml='<div class="muted">No operators have been assigned targets yet.</div>';}
  let gapHtml='';
  if(gaps.length){
    gapHtml='<div class="covgapwrap">'+gaps.map(a=>{const c=SC[a.worst]||'var(--bronze)';
      return `<span class="covgap" style="border-color:${c}"><i style="background:${c}"></i>${esc(a.asset)} <b class="num">${n(a.count)}</b></span>`;}).join('')+'</div>';
  }else{gapHtml='<div class="muted">No unassigned critical/high assets.</div>';}
  // counts for the grid subtitle
  let sU=0,sA=0,sW=0,sD=0;
  for(const r of _COV_ASSETS){
    if(!(r.operators||[]).length){sU++;}
    else{const b=_COV_BEST[r.asset.toLowerCase()]||'assigned';
      if(b==='done')sD++; else if(b==='in_progress')sW++; else sA++;}
  }
  const gridSub=`${n(sU)} Uncovered\xb7 ${n(sA)} Assigned\xb7 ${n(sW)} Active\xb7 ${n(sD)} Done`;
  document.getElementById('cov_panels').innerHTML=
    `<div class="panel col-7">${H2('Operator Progress',`${n(byOp.length)} operator${byOp.length===1?'':'s'}`)}${opHtml}</div>`
    +`<div class="panel col-5">${H2('Priority Gaps','Critical & High with No Operator')}${gapHtml}</div>`
    +`<div class="panel col-12">${H2('All Assets',gridSub)}
      <div class="asset-tools"><input id="cov_q" class="asset-search" placeholder="Filter… e.g. uncovered, critical, operator name" oninput="renderCovGrid()" autocomplete="off">
        <span class="asset-count" id="cov_count"></span></div>
      <table class="optable asset-table"><thead><tr><th>Asset</th><th class="c-prio">Prio</th><th class="c-sev">Sev</th><th>Findings</th><th>Coverage</th><th>Operators</th></tr></thead>
        <tbody id="cov_rows"></tbody></table></div>`;
  renderCovGrid();
}
function renderCovGrid(){
  const tb=document.getElementById('cov_rows'); if(!tb)return;
  const q=(document.getElementById('cov_q')||{}).value||'';
  const shown=_COV_ASSETS.filter(r=>_covMatch(r,q));
  if(!shown.length){
    tb.innerHTML='<tr><td colspan="6" class="opempty">'+(_COV_ASSETS.length?'No assets match.':'No assets yet.')+'</td></tr>';
  }else{
    tb.innerHTML=shown.map(r=>{
      const ops=r.operators||[],key=r.asset.toLowerCase();
      let stClass,stLabel;
      if(!ops.length){stClass='s-none';stLabel='Uncovered';}
      else{const b=_COV_BEST[key]||'assigned';
        if(b==='done'){stClass='s-done';stLabel='Done';}
        else if(b==='in_progress'){stClass='s-wip';stLabel='In Progress';}
        else{stClass='s-asgn';stLabel='Assigned';}}
      const col=SEVBG[r.worst]||'var(--text-muted)';
      const bar=Math.max(4,Math.min(100,r.priority));
      const opChips=ops.map(o=>`<span class="covchip">${esc(o)}</span>`).join('')||'<span class="muted">—</span>';
      return `<tr>
        <td><span class="id">${esc(r.asset)}</span></td>
        <td class="c-prio"><span class="prio">${r.priority}<span class="bar"><i style="width:${bar}%"></i></span></span></td>
        <td class="c-sev"><span class="sevdot" style="color:${col};border:1px solid ${col}">${esc(r.worst)}</span></td>
        <td class="num">${n(r.count)}</td>
        <td><span class="covstat ${stClass}">${stLabel}</span></td>
        <td>${opChips}</td></tr>`;}).join('');
  }
  const ce=document.getElementById('cov_count');
  if(ce) ce.textContent=shown.length===_COV_ASSETS.length?`${shown.length} assets`:`${shown.length} of ${_COV_ASSETS.length}`;
}
// ── accent themes — 12 antiquity hues x 3 shades, ported from HC ────────────
const _HUE_DATA=[
['scarlet','Scarlet',['#ff6b4a','#ff9277','#c1331b','255,107,74'],['#e8482a','#ff6b4a','#9e2a16','232,72,42'],['#b8351c','#e8482a','#7a2012','184,53,28']],
['ember','Ember',['#f08a3c','#f7ab6b','#b35a16','240,138,60'],['#db6a1e','#f08a3c','#8f4512','219,106,30'],['#a8500f','#db6a1e','#6e360b','168,80,15']],
['saffron','Saffron',['#f2c84b','#f8de86','#b8902a','242,200,75'],['#e0b02f','#f2c84b','#94701c','224,176,47'],['#b08820','#e0b02f','#6e5414','176,136,32']],
['laurel','Laurel',['#9aad4e','#bccb7e','#5e6e26','154,173,78'],['#7c8f36','#9aad4e','#4a571f','124,143,54'],['#5e6e26','#7c8f36','#3a4518','94,110,38']],
['aegean','Aegean',['#45b0d6','#74cce8','#1f6e8c','69,176,214'],['#2693bd','#45b0d6','#185a73','38,147,189'],['#1c7196','#2693bd','#124a61','28,113,150']],
['lapis','Lapis',['#5a6fd6','#8593e6','#2e3a99','90,111,214'],['#3a4fbf','#5a6fd6','#232e8c','58,79,191'],['#2c3c99','#3a4fbf','#1c2670','44,60,153']],
['amethyst','Amethyst',['#a96fe0','#c39bec','#6d2db5','169,111,224'],['#8c4fd1','#a96fe0','#56229e','140,79,209'],['#6d35b0','#8c4fd1','#431a7e','109,53,176']],
['oxblood','Oxblood',['#e35a52','#f08a82','#9b1c1c','227,90,82'],['#c0352f','#e35a52','#7f1d1d','192,53,47'],['#9b1c1c','#c0352f','#5e1212','155,28,28']],
['bronze','Bronze',['#e0b063','#efce93','#a9742f','224,176,99'],['#c08a3e','#e0b063','#8a5e22','192,138,62'],['#94692c','#c08a3e','#6b4a1c','148,105,44']],
['verdigris','Verdigris',['#45c2b1','#73d6c8','#1f7a6b','69,194,177'],['#239e8c','#45c2b1','#155a4f','35,158,140'],['#1a7567','#239e8c','#0f4a40','26,117,103']],
['tyrian','Tyrian',['#cf5d9b','#e088b8','#9c2f6b','207,93,155'],['#ad3a78','#cf5d9b','#74214f','173,58,120'],['#84285a','#ad3a78','#531636','132,40,90']],
['steel','Steel',['#6f9fd1','#98bbe0','#3d6da3','111,159,209'],['#487fbb','#6f9fd1','#2c5180','72,127,187'],['#345f93','#487fbb','#1f4068','52,95,147']],
];
const _SHADES=['light','normal','dark'];
const _THEMES=[];
for(const h of _HUE_DATA){for(let i=0;i<3;i++){const s=h[2+i];
  _THEMES.push({id:h[0]+'-'+_SHADES[i],hue:h[0],shade:_SHADES[i],
    label:_SHADES[i]==='normal'?h[1]:(_SHADES[i][0].toUpperCase()+_SHADES[i].slice(1)+' '+h[1]),
    primary:s[0],bright:s[1],dim:s[2],rgb:s[3]});}}
const _DEFAULT_ACCENT='bronze-normal';
function _applyAccent(t){
  const r=document.documentElement.style;
  r.setProperty('--bronze',t.primary);r.setProperty('--bronze-bright',t.bright);
  r.setProperty('--bronze-dim',t.dim);r.setProperty('--bronze-bg','rgba('+t.rgb+',0.14)');
  // Persist the resolved vars so the pre-paint <head> script can apply them next load (no flash).
  try{localStorage.setItem('cp.accentvars',JSON.stringify([t.primary,t.bright,t.dim,t.rgb]));}catch(e){}
}
function _saveAccent(id){try{localStorage.setItem('cp.accent',id);}catch(e){}}
function _getAccent(){try{return localStorage.getItem('cp.accent')||_DEFAULT_ACCENT;}catch(e){return _DEFAULT_ACCENT;}}
function _loadAccent(){const t=_THEMES.find(x=>x.id===_getAccent());if(t)_applyAccent(t);}
// ── mode (dark / light / beige) ─────────────────────────────────────────────
function _applyMode(m){document.documentElement.setAttribute('data-mode',m);}
function _saveMode(m){try{localStorage.setItem('cp.mode',m);}catch(e){}}
function _getMode(){try{const m=localStorage.getItem('cp.mode');
  if(m==='light'||m==='dark')return m;
  if(m==='beige')return _isBeigeUnlocked()?'beige':'dark';
  }catch(e){}return 'dark';}
function _loadMode(){_applyMode(_getMode());}
// Konami code unlocks beige mode
const _KONAMI=[38,38,40,40,37,39,37,39,66,65];let _kIdx=0;
function _isBeigeUnlocked(){try{return localStorage.getItem('cp.beige')==='1';}catch(e){return false;}}
function _unlockBeige(){try{localStorage.setItem('cp.beige','1');}catch(e){}
  const b=document.getElementById('cp_settings_panel');if(b&&!b.hidden)renderSettingsPanel();}
document.addEventListener('keydown',function(e){
  if(e.keyCode===_KONAMI[_kIdx]){_kIdx++;if(_kIdx===_KONAMI.length){_kIdx=0;_unlockBeige();}}
  else _kIdx=e.keyCode===_KONAMI[0]?1:0;
});
// ── time formatting ─────────────────────────────────────────────────────────
function _getDateFmt(){try{return localStorage.getItem('cp.datefmt')||'iso';}catch(e){return 'iso';}}
function _getTimeFmt(){try{return localStorage.getItem('cp.timefmt')||'24';}catch(e){return '24';}}
function _getTz(){try{return localStorage.getItem('cp.tz')||'local';}catch(e){return 'local';}}
function _setDateFmt(f){try{localStorage.setItem('cp.datefmt',f);}catch(e){}}
function _setTimeFmt(f){try{localStorage.setItem('cp.timefmt',f);}catch(e){}}
function _setTz(z){try{localStorage.setItem('cp.tz',z);}catch(e){}}
// Timezone options — mirrors HC time.ts TIMEZONES (Local + UTC + US zones).
const _TZ=[['local','Local (browser)'],['UTC','UTC'],['America/New_York','Eastern (EST/EDT)'],['America/Chicago','Central (CST/CDT)'],['America/Denver','Mountain (MST/MDT)'],['America/Los_Angeles','Pacific (PST/PDT)'],['America/Anchorage','Alaska (AKST/AKDT)'],['Pacific/Honolulu','Hawaii (HST)']];
// Zone-correct Y/M/D/h/m via Intl.formatToParts so a timezone day-rollover is respected.
function _zparts(d){
  const z=_getTz();
  try{
    const o={year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false};
    if(z&&z!=='local')o.timeZone=z;
    const r={};for(const p of new Intl.DateTimeFormat('en-US',o).formatToParts(d))if(p.type!=='literal')r[p.type]=p.value;
    let h=parseInt(r.hour,10);if(h===24)h=0;
    return {Y:+r.year,M:+r.month,D:+r.day,h:h,mi:+r.minute};
  }catch(e){return {Y:d.getFullYear(),M:d.getMonth()+1,D:d.getDate(),h:d.getHours(),mi:d.getMinutes()};}
}
function fmtDate(iso){
  if(!iso)return '';const d=new Date(iso);if(isNaN(d))return String(iso);
  const fmt=_getDateFmt(),z=_zparts(d),Y=z.Y,M=z.M,D=z.D;
  const mn=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  const p=n=>(n<10?'0':'')+n;
  if(fmt==='us')return p(M)+'/'+p(D)+'/'+Y;
  if(fmt==='eu')return p(D)+'/'+p(M)+'/'+Y;
  if(fmt==='us-long')return mn[M-1]+' '+D+', '+Y;
  if(fmt==='eu-long')return D+' '+mn[M-1]+' '+Y;
  return Y+'-'+p(M)+'-'+p(D);}
function fmtTime(iso){
  if(!iso)return '';const d=new Date(iso);if(isNaN(d))return String(iso);
  const z=_zparts(d),h=z.h,m=z.mi,p=n=>(n<10?'0':'')+n;
  if(_getTimeFmt()==='12'){const h12=h%12||12;return h12+':'+p(m)+' '+(h<12?'AM':'PM');}
  return p(h)+':'+p(m);}
// ── notifications ───────────────────────────────────────────────────────────
let _PREV_METRICS=null;
function _notifOn(){try{return localStorage.getItem('cp.notif')==='1';}catch(e){return false;}}
function _setNotifOn(v){try{localStorage.setItem('cp.notif',v?'1':'0');}catch(e){}}
function _notifPref(k){try{return localStorage.getItem('cp.notif.'+k)!=='0';}catch(e){return true;}}
function _setNotifPref(k,v){try{localStorage.setItem('cp.notif.'+k,v?'1':'0');}catch(e){}}
async function _enableNotif(){
  if(!('Notification' in window))return false;
  if(Notification.permission==='granted'){_setNotifOn(true);return true;}
  if(Notification.permission==='denied')return false;
  const p=await Notification.requestPermission();
  if(p==='granted'){_setNotifOn(true);return true;}
  _setNotifOn(false);return false;}
function _sendNotif(title,body){
  if(!_notifOn()||!('Notification' in window)||Notification.permission!=='granted')return;
  try{new Notification(title,{body});}catch(e){}}
function _checkNotif(m){
  if(!_notifOn()||!_PREV_METRICS)return;
  const pk=_PREV_METRICS.kpis||{},nk=m.kpis||{};
  if(_notifPref('findings')&&(nk.findings||0)>(pk.findings||0))
    _sendNotif('New Findings',((nk.findings||0)-(pk.findings||0))+' new findings pushed');
  if(_notifPref('kev')&&(nk.kev||0)>(pk.kev||0))
    _sendNotif('KEV Detected','New known-exploited vulnerability');
  // Operator-join is now REAL presence (ITEM 9): diff the set of operators currently ONLINE
  // against the previous poll's online set, instead of inferring a join from the findings-
  // contributor count. An operator coming online (heartbeat/activity) fires the notification.
  const _onlineSet=x=>new Set(((x&&x.presence)||[]).filter(p=>p&&p.state==='online').map(p=>p.operator_id));
  const nOn=_onlineSet(m),pOn=_onlineSet(_PREV_METRICS);
  const joined=[...nOn].filter(o=>!pOn.has(o));
  if(_notifPref('operators')&&joined.length)
    _sendNotif('Operator Online',joined.length===1?joined[0]+' came online':joined.length+' operators came online');
  const nD=(m.coverage||{}).assigned_assets||0,pD=(_PREV_METRICS.coverage||{}).assigned_assets||0;
  if(_notifPref('coverage')&&nD>pD)
    _sendNotif('Coverage Update','Asset coverage increased to '+nD);}
// ── settings tab ─────────────────────────────────────────────────────────────
// Settings is a normal tab now (showTab('settings') shows #cp_settings_panel and calls
// renderSettingsPanel); there is no overlay to toggle/close.
// Settings sub-tabs — mirrors HC's SettingsPanel: a horizontal bar switches which section
// card(s) render below. Each entry is [id, label, icon-svg]. Icons are the same engraved-duotone
// glyphs HC uses (SubtabIcon.tsx): Appearance = the contrast disc, Time & Locale = the clock,
// Health = the medicus cross (HC's system-health emblem). Notifications and Lead account have no
// HC settings icon, so they use matching bell / user glyphs in the same 15px/1.7 language.
// Health is folded in here (was a top nav tab).
const _SET_SUBS=[
  ['appearance','Appearance','<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><path d="M12 3.5a8.5 8.5 0 0 0 0 17z"/></g><circle cx="12" cy="12" r="8.5"/><path d="M12 3.5V20.5"/></svg>'],
  ['locale','Time & Locale','<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><circle cx="12" cy="12" r="8.5"/></g><circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.6 2.2"/></svg>'],
  ['notifications','Notifications','<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><path d="M6.5 16.5c1-1.1 1.5-2.4 1.5-4.5 0-2.8 1.8-5 4-5s4 2.2 4 5c0 2.1.5 3.4 1.5 4.5Z"/></g><path d="M6.5 16.5c1-1.1 1.5-2.4 1.5-4.5 0-2.8 1.8-5 4-5s4 2.2 4 5c0 2.1.5 3.4 1.5 4.5H6.5Z"/><path d="M10.2 19.4a2 2 0 0 0 3.6 0"/></svg>'],
  ['account','Lead Account','<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><circle cx="12" cy="8" r="3.6"/></g><circle cx="12" cy="8" r="3.6"/><path d="M5.5 20c0.6-3.4 3.2-5.2 6.5-5.2s5.9 1.8 6.5 5.2"/></svg>'],
  ['health','Health','<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><g fill="currentColor" fill-opacity="0.22" stroke="none"><path d="M9.8 3.4h4.4v6h6v4.4h-6v6H9.8v-6h-6V9.4h6z"/></g><path d="M9.8 3.4h4.4v6h6v4.4h-6v6H9.8v-6h-6V9.4h6z"/></svg>'],
];
let _setSub='appearance';
function _pickSetSub(id){ _setSub=id; renderSettingsPanel(); }
function renderSettingsPanel(){
  // Cipher chrome labels only when branded (matches the top-nav greekify gate); plain uppercase
  // otherwise, so the sub-tab bar never shows greek while the Latin nav does.
  const _brand=document.body.classList.contains('cp-brand');
  const _ch=s=>_brand?GK(s):esc(String(s).toUpperCase());
  if(!_SET_SUBS.some(s=>s[0]===_setSub)) _setSub='appearance';   // guard an unknown sub-tab id
  // Sub-tab bar (reuses the .tab/.tab-ico chrome). aria-label keeps the readable Latin name so a
  // screen reader never announces the cipher.
  document.getElementById('settings_subtabs').innerHTML=_SET_SUBS.map(function(s){
    const on=s[0]===_setSub;
    return `<button class="tab${on?' active':''}" role="tab" aria-selected="${on}" aria-label="${esc(s[1])}" id="settab-${s[0]}" onclick="_pickSetSub('${s[0]}')"><span class="tab-ico">${s[2]}</span>${_ch(s[1])}</button>`;
  }).join('');
  // Build ONLY the active sub-tab's section (its inputs/option-lists aren't computed otherwise).
  let body='';
  if(_setSub==='appearance'){
    const cur=_getMode(),accent=_getAccent(),beige=_isBeigeUnlocked();
    // Appearance-mode icons ported from HC SettingsPanel: sun (Light), scroll (Beige), moon (Dark), padlock (locked Beige).
    const _msvg='<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">';
    const MSVG={
      light:_msvg+'<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M2 12h2M20 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4"/></svg>',
      beige:_msvg+'<path d="M19 17V5a2 2 0 0 0-2-2H4"/><path d="M8 21h12a2 2 0 0 0 2-2v-1a1 1 0 0 0-1-1H11a1 1 0 0 0-1 1v1a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v2a1 1 0 0 0 1 1h3"/></svg>',
      dark:_msvg+'<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>'};
    const _lockSvg=_msvg+'<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
    const mBtns=['light','beige','dark'].map(m=>{
      if(m==='beige'&&!beige)return `<button class="mode-btn locked" disabled title="Locked. An old war-code opens this mode.">${_lockSvg}Beige</button>`;
      return `<button class="mode-btn${m===cur?' active':''}" onclick="_pickMode('${m}')">${MSVG[m]}${m[0].toUpperCase()+m.slice(1)}</button>`;
    }).join('');
    // theme grid: one row per hue x three shades (dark/normal/light), matches HC SettingsPanel
    let grid='<div class="theme-head"><span class="theme-hlabel"></span><span>Dark</span><span>Normal</span><span>Light</span></div>';
    for(const h of _HUE_DATA){
      grid+=`<div class="theme-row"><span class="theme-hlabel">${_ch(h[1])}</span>`;
      for(const shade of ['dark','normal','light']){
        const id=h[0]+'-'+shade, si=_SHADES.indexOf(shade), s=h[2+si];
        const lbl=shade==='normal'?h[1]:(shade[0].toUpperCase()+shade.slice(1)+' '+h[1]);
        grid+=`<button class="tsw${id===accent?' active':''}" style="background:${s[0]}" onclick="_pickAccent('${id}')" title="${lbl}" aria-label="${lbl}"></button>`;
      }
      grid+='</div>';
    }
    body=`<div class="sgroup">
      <div class="srow"><label>Mode</label><div class="mode-btns">${mBtns}</div></div>
      <div class="srow" style="align-items:start"><label style="padding-top:4px">Accent</label><div class="theme-grid">${grid}</div></div></div>`;
  } else if(_setSub==='locale'){
    const dfmt=_getDateFmt(),tfmt=_getTimeFmt();
    const dOpts=[['iso','YYYY-MM-DD'],['us','MM/DD/YYYY'],['eu','DD/MM/YYYY'],['us-long','Mon DD, YYYY'],['eu-long','DD Mon YYYY']];
    const dSel=dOpts.map(o=>`<option value="${o[0]}"${o[0]===dfmt?' selected':''}>${o[1]}</option>`).join('');
    const tSel=`<option value="24"${tfmt==='24'?' selected':''}>24-hour</option><option value="12"${tfmt==='12'?' selected':''}>12-hour</option>`;
    const ztz=_getTz();
    const zSel=_TZ.map(z=>`<option value="${z[0]}"${z[0]===ztz?' selected':''}>${z[1]}</option>`).join('');
    body=`<div class="sgroup">
      <div class="srow"><label>Date Format</label><select onchange="_setDateFmt(this.value);_refreshTimestamps()">${dSel}</select></div>
      <div class="srow"><label>Clock</label><select onchange="_setTimeFmt(this.value);_refreshTimestamps()">${tSel}</select></div>
      <div class="srow"><label>Timezone</label><select onchange="_setTz(this.value);_refreshTimestamps()">${zSel}</select></div></div>`;
  } else if(_setSub==='notifications'){
    const nOn=_notifOn(),nDenied=('Notification' in window)&&Notification.permission==='denied';
    const nEvents=[['findings','New Findings Pushed'],['kev','KEV Detected'],['operators','Operator Joined'],['coverage','Coverage Changed']];
    let nHtml='';
    if(nDenied){nHtml='<div class="notif-denied">Notifications blocked by browser. Allow in site settings to enable.</div>';}
    else{
      nHtml+=`<div class="notif-row"><input type="checkbox" id="notif_main" ${nOn?'checked':''} onchange="_toggleNotif(this.checked)"><label for="notif_main" class="notif-main">Enable Desktop Notifications</label></div>`;
      nHtml+=nEvents.map(e=>`<div class="notif-row" style="padding-left:22px;opacity:${nOn?1:0.4}"><input type="checkbox" id="notif_${e[0]}" ${_notifPref(e[0])?'checked':''} ${nOn?'':'disabled'} onchange="_setNotifPref('${e[0]}',this.checked)"><label for="notif_${e[0]}">${e[1]}</label></div>`).join('');
    }
    // Desktop (per-browser) notifications above; server-push alerts (box-wide, lead-managed)
    // below — the latter is fetched from /v1/settings/notifier and configured live.
    body=`<div class="sgroup">${nHtml}</div>
      <div class="sgroup svr-alerts">
        <div class="srv-h">Server-Push Alerts<span class="srv-sub">Box-wide &middot; Slack / webhook / email &middot; delivered by this Command Post</span></div>
        <div id="svr_alerts"><div class="opempty">Loading&hellip;</div></div>
      </div>`;
  } else if(_setSub==='account'){
    body=`<div class="sgroup">
      <div class="srow"><label>New Username</label><input id="acct_user" type="text" placeholder="(blank = keep)" autocomplete="username"></div>
      <div class="srow"><label>New Password</label><input id="acct_pw" type="password" placeholder="(blank = keep)" autocomplete="new-password"></div>
      <div class="srow"><label>Confirm</label><input id="acct_pw2" type="password" autocomplete="new-password"></div>
      <div class="srow"><label>Current Password</label><input id="acct_cur" type="password" autocomplete="current-password"></div>
      <div class="srow"><label></label><button class="acct-save" onclick="_submitAccount()">Save Account</button></div>
      <div class="srow"><label></label><span id="acct_msg" class="acct-msg"></span></div></div>`;
  } else {   // health
    body=`<div class="audit-head" style="margin:2px 0 16px"><h2>App Health<button onclick="loadHealth(true)" title="Re-pull box health now" style="float:right;background:transparent;color:var(--text-secondary);border:1px solid var(--border);border-radius:6px;padding:3px 11px;font-size:11px;cursor:pointer;font-family:var(--font-sans)">Refresh</button></h2>
      <p class="audit-sub">Live status of this Command Post box: database, config, encryption, audit chain, mirror, notifier, and CA bundle, with the doctor runbook to self-heal on the host.</p></div>
      <div id="health_msg" class="opmsg"></div>
      <div id="health_body"><div class="opempty">Loading&hellip;</div></div>`;
  }
  document.getElementById('settings_body').innerHTML=body;
  // The Health section pulls live box status (lead-gated /v1/health) once it's shown.
  if(_setSub==='health') loadHealth();
  // The server-push alerts form pulls its (masked) config once the Notifications tab is shown.
  if(_setSub==='notifications') loadNotifierSettings();
}

// -- server-push alerts (notifier): lead-managed, hot-reloaded. Fetches the masked config from
//    GET /v1/settings/notifier, PUTs edits (blank password keeps the stored one), and POSTs a
//    live test. Only the events in event_choices are offered as subscriptions. --
async function loadNotifierSettings(){
  const el=document.getElementById('svr_alerts'); if(!el) return;
  try{ _renderNotifierForm(await opApi('GET','/v1/settings/notifier')); }
  catch(e){ el.innerHTML='<div class="opmsg err">'+esc(e.message)+'</div>'; }
}
function _naField(id,label,val,type,ph){
  return `<div class="srow"><label>${esc(label)}</label><input id="na_${id}" type="${type||'text'}" value="${esc(val||'')}" placeholder="${esc(ph||'')}" autocomplete="off"></div>`;
}
function _renderNotifierForm(d){
  const el=document.getElementById('svr_alerts'); if(!el) return;
  const on=d.enabled;
  const chosen=new Set(d.events||[]);
  const evs=(d.event_choices||[]).map(function(k){
    return `<div class="notif-row"><input type="checkbox" id="na_ev_${esc(k)}" ${chosen.has(k)?'checked':''}><label for="na_ev_${esc(k)}">${esc(k)}</label></div>`;
  }).join('');
  const status=on
    ? `<span class="na-on">Enabled</span> &middot; ${d.source==='stored'?('set by '+esc(d.set_by||'lead')):'from env'}`
    : `<span class="na-off">Disabled</span> &middot; add a Slack/webhook URL or SMTP host+recipient to turn it on`;
  el.innerHTML=`
    <div class="na-status">${status}</div>
    ${_naField('webhook','Webhook URL',d.webhook_url,'text','https://collector/hook (optional)')}
    ${_naField('slack','Slack URL',d.slack_url,'text','https://hooks.slack.com/services/... (optional)')}
    <div class="na-sep">SMTP (email)</div>
    ${_naField('smtp_host','SMTP Host',d.smtp_host,'text','smtp.example.com')}
    ${_naField('smtp_port','SMTP Port',d.smtp_port,'text','587')}
    ${_naField('smtp_user','SMTP User',d.smtp_user,'text','')}
    ${_naField('smtp_password','SMTP Password','','password',d.smtp_password_set?'(set — blank keeps it)':'')}
    ${_naField('smtp_from','From',d.smtp_from,'text','command-post@example.com')}
    ${_naField('smtp_to','To',d.smtp_to,'text','ops@example.com')}
    <div class="na-sep">Events</div>
    <div class="na-events">${evs}</div>
    <div class="srow" style="margin-top:12px"><label></label>
      <button class="acct-save" onclick="saveNotifier()">Save Alerts</button>
      <button class="acct-save" onclick="testNotifier()" title="Send a test using the values above (no save needed)">Send Test</button>
      <button class="acct-save na-reset" onclick="resetNotifier()" title="Remove the saved config and revert to the box env default">Reset</button>
    </div>
    <div class="srow"><label></label><span id="na_msg" class="acct-msg"></span></div>`;
}
function _notifierFormBody(){
  const body={
    webhook_url:_naVal('webhook'), slack_url:_naVal('slack'),
    smtp_host:_naVal('smtp_host'), smtp_port:_naVal('smtp_port')||'587',
    smtp_user:_naVal('smtp_user'), smtp_from:_naVal('smtp_from'), smtp_to:_naVal('smtp_to'),
    events:Array.from(document.querySelectorAll('#svr_alerts input[id^="na_ev_"]'))
              .filter(function(c){return c.checked;}).map(function(c){return c.id.slice('na_ev_'.length);}),
  };
  const pw=document.getElementById('na_smtp_password'); if(pw&&pw.value) body.smtp_password=pw.value;
  return body;
}
function _naVal(id){const e=document.getElementById('na_'+id);return e?e.value.trim():'';}
async function saveNotifier(){
  const msg=document.getElementById('na_msg'); if(msg){msg.className='acct-msg';msg.textContent='Saving…';}
  try{ _renderNotifierForm(await opApi('PUT','/v1/settings/notifier',_notifierFormBody()));
       const m=document.getElementById('na_msg'); if(m){m.className='acct-msg ok';m.textContent='Saved.';} }
  catch(e){ if(msg){msg.className='acct-msg err';msg.textContent=e.message;} }
}
async function testNotifier(){
  const msg=document.getElementById('na_msg'); if(msg){msg.className='acct-msg';msg.textContent='Sending test…';}
  // Test the CURRENT form values (merged over the saved config server-side for a blank password),
  // so a lead can verify edits without saving first.
  try{ const r=await opApi('POST','/v1/settings/notifier/test',_notifierFormBody());
       const parts=(r.results||[]).map(function(x){return x.backend+': '+(x.ok?'ok':('FAILED — '+x.detail));});
       if(msg){msg.className='acct-msg '+(r.ok?'ok':'err');msg.textContent=(r.ok?'Test delivered. ':'Test had failures. ')+(parts.join('  |  ')||'(nothing configured)');} }
  catch(e){ if(msg){msg.className='acct-msg err';msg.textContent=e.message;} }
}
async function resetNotifier(){
  const msg=document.getElementById('na_msg'); if(msg){msg.className='acct-msg';msg.textContent='Resetting…';}
  try{ _renderNotifierForm(await opApi('DELETE','/v1/settings/notifier'));
       const m=document.getElementById('na_msg'); if(m){m.className='acct-msg ok';m.textContent='Reset to env default.';} }
  catch(e){ if(msg){msg.className='acct-msg err';msg.textContent=e.message;} }
}
function _pickMode(m){_saveMode(m);_applyMode(m);renderSettingsPanel();}
function _pickAccent(id){_saveAccent(id);const t=_THEMES.find(x=>x.id===id);if(t)_applyAccent(t);renderSettingsPanel();}
async function _toggleNotif(on){
  if(on){const ok=await _enableNotif();if(!ok){_setNotifOn(false);}}
  else _setNotifOn(false);
  renderSettingsPanel();}
async function _submitAccount(){
  const u=document.getElementById('acct_user').value.trim();
  const p=document.getElementById('acct_pw').value;
  const p2=document.getElementById('acct_pw2').value;
  const cur=document.getElementById('acct_cur').value;
  const msg=document.getElementById('acct_msg');
  const say=(t,cls)=>{msg.className='acct-msg'+(cls?' '+cls:'');msg.textContent=t;};
  if(!u&&!p){say('Enter a new username or password.','err');return;}
  if(p&&p!==p2){say('Passwords do not match.','err');return;}
  if(!cur){say('Enter your current password to confirm.','err');return;}
  try{
    const r=await fetch('/admin/account',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({current_password:cur,new_username:u,new_password:p})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){say(d.error||('Failed ('+r.status+')'),'err');return;}
    ['acct_user','acct_pw','acct_pw2','acct_cur'].forEach(id=>{document.getElementById(id).value='';});
    // The old Basic credentials are now invalid. fetch() polls would just 401 silently, so
    // force a top-level reload: that navigation 401s and the browser shows its native sign-in
    // prompt for the new credentials.
    say('Saved. Reloading to sign in again with your new credentials...','ok');
    setTimeout(()=>location.reload(),1500);
  }catch(e){say('Network error.','err');}
}
function _refreshTimestamps(){if(TAB==='overview')refresh();if(TAB==='coverage')loadCoverage();}
// ── init ────────────────────────────────────────────────────────────────────
_loadMode();_loadAccent();_wirePicker();
(async()=>{try{await loadEngagements();}catch(e){document.getElementById('livetext').textContent='Offline';var _lv=document.querySelector('.live');if(_lv)_lv.classList.add('off');}await refresh();})();
setInterval(async()=>{try{if(!ENG)await loadEngagements();}catch(e){}await refresh();},8000);
// Intro splash — matches the Hannibal app: ~2.3s hold, click/key to skip, then fade out.
(function(){
  var sp=document.querySelector('.splash');
  if(!sp||!document.body.classList.contains('cp-brand')){if(sp)sp.style.display='none';return;}
  var reduce=window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches, done=false;
  function dismiss(){if(done)return;done=true;sp.classList.add('leaving');
    window.removeEventListener('keydown',dismiss);window.removeEventListener('pointerdown',dismiss);
    setTimeout(function(){sp.style.display='none';},440);}
  setTimeout(dismiss,reduce?400:2300);
  window.addEventListener('keydown',dismiss);window.addEventListener('pointerdown',dismiss);
})();
// Greek-cipher the chrome tab labels so they match the wordmark (aria-label keeps them readable to AT).
if(document.body.classList.contains('cp-brand')){
  document.querySelectorAll('.tabs .tab').forEach(function(t){
    var ico=t.querySelector('.tab-ico');   // preserve the duotone icon span — GK() below only reskins the label text
    var lbl=t.textContent.trim();
    if(!t.getAttribute('aria-label'))t.setAttribute('aria-label',lbl);
    t.innerHTML=(ico?ico.outerHTML:'')+GK(lbl);
  });
}
/* Random glitch burst on the COMMΔΠD POST wordmark — mirrors the HC banner logo: a 430ms
   chromatic-split + jitter every 20-60s. */
(function(){var el=document.querySelector('.logo');if(!el)return;
  function tick(){setTimeout(function(){el.classList.add('glitching');
    setTimeout(function(){el.classList.remove('glitching');tick();},430);},20000+Math.random()*40000);}
  tick();})();
</script>
</body></html>"""
