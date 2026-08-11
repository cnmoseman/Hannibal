"""Command Post ops dashboard — the view a red-team lead and an exec want.

Styled to match the Hannibal app (dark Apple-grays, bronze war-elephant accent,
SF-Pro/Inter sans, semantic severity colors). Server-rendered shell that hydrates
from GET /v1/metrics and refreshes in place (no reload): KPI scorecard, severity
donut, exploitability + CVE/KEV exposure, blast-radius assets, tool mix, command
tempo, discovery timeline, operator contribution, and off-box audit integrity. All
charts are hand-drawn SVG (no external libraries, CSP-safe).

render() takes the aggregates only to keep the app-factory call site unchanged; the
real data comes from the metrics endpoint the client fetches on load.
"""

from __future__ import annotations

from typing import Iterable


def _key_row(y: int = 17, h: int = 16, step: int = 18, width: int = 600) -> str:
    """Greek-key (meander) path — ported verbatim from the app's Phalanx keyRow so
    the Command Post header friezes match Hannibal's exactly."""
    w = step - 4
    n = width // step + 2
    return " ".join(
        f"M{i*step} {y+h} V{y} H{i*step+w} V{y+h-4} H{i*step+4} V{y+4} H{i*step+w-4}"
        for i in range(n))


_MEANDER_SVG = (
    '<svg viewBox="0 0 600 50" fill="none" preserveAspectRatio="xMinYMid meet" '
    'aria-hidden="true" focusable="false" style="height:46px;width:100%;display:block">'
    f'<path d="{_key_row()}" stroke="currentColor" stroke-width="1.5"/>'
    '<line x1="0" y1="9" x2="600" y2="9" stroke="currentColor" stroke-width="1.5"/>'
    '<line x1="0" y1="43" x2="600" y2="43" stroke="currentColor" stroke-width="1.5"/>'
    '</svg>'
)


def render(aggregates: Iterable) -> str:  # noqa: ARG001 (data comes from /v1/metrics)
    return _PAGE.replace("__MEANDER__", _MEANDER_SVG)


_PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Command Post · Hannibal</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Cinzel:wght@500;600;700;800&display=swap">
<style>
  :root {
    --bg-black:#161618; --bg-panel:#1c1c1e; --bg-surface:#242427; --bg-elevated:#2c2c2f;
    --border:rgba(255,255,255,0.10); --border-hover:rgba(255,255,255,0.20);
    --text-primary:#f5f5f7; --text-secondary:#a1a1a6; --text-muted:#909096;
    --bronze:#c08a3e; --bronze-bright:#e0b063; --bronze-dim:#8a5e22; --bronze-bg:rgba(192,138,62,0.14);
    --red:#ff453a; --orange:#ff9f0a; --yellow:#ffd60a; --green:#30d158; --blue:#0a84ff;
    --radius-sm:7px; --radius:11px; --radius-lg:16px;
    --shadow-sm:0 1px 2px rgba(0,0,0,0.32); --shadow:0 6px 22px rgba(0,0,0,0.36);
    --ease-out:cubic-bezier(0.23,1,0.32,1);
    --font-sans:-apple-system,BlinkMacSystemFont,'SF Pro Text','SF Pro Display','Inter','Segoe UI','Helvetica Neue',Arial,sans-serif;
    --font-mono:'JetBrains Mono','SF Mono','Fira Code','Cascadia Code','Consolas',monospace;
    --font-display:'Cinzel','Trajan Pro',Georgia,'Times New Roman',serif;
  }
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
    background:linear-gradient(135deg,var(--bronze-bright) 0%,var(--bronze) 52%,var(--bronze-bright) 100%);
    -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;color:transparent;
    filter:drop-shadow(0 1px 8px color-mix(in srgb,var(--bronze) 35%,transparent));}
  .status-text{font-size:11px;letter-spacing:0.13em;color:var(--text-muted);font-weight:500;}

  /* thin controls strip below the header */
  .subbar{border-bottom:1px solid var(--border);background:var(--bg-black);}
  .subbar-in{max-width:1240px;margin:0 auto;padding:9px 24px;display:flex;align-items:center;justify-content:flex-end;gap:14px;}
  select{background:var(--bg-surface);color:var(--text-primary);border:1px solid var(--border);
    border-radius:var(--radius-sm);padding:6px 10px;font-family:var(--font-sans);font-size:12px;}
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
    color:var(--bronze-bright);background:var(--bronze-bg);border:1px solid rgba(192,138,62,0.35);text-transform:uppercase;}
  .integrity{display:flex;align-items:center;gap:10px;}
  .integrity .badge{width:30px;height:30px;border-radius:8px;display:grid;place-items:center;}
  .integrity.ok .badge{background:rgba(48,209,88,0.13);border:1px solid rgba(48,209,88,0.4);color:var(--green);}
  .integrity.bad .badge{background:rgba(255,69,58,0.13);border:1px solid rgba(255,69,58,0.4);color:var(--red);}
  .integrity .t{font-size:12px;color:var(--text-secondary);}
  .integrity .t b{color:var(--text-primary);display:block;}
  .empty{padding:60px 20px;text-align:center;color:var(--text-muted);}
  .empty .big{font-size:15px;color:var(--text-secondary);margin-bottom:6px;}
  .foot{margin:16px 0 40px;font-size:11px;color:var(--text-muted);text-align:center;}
  .muted{color:var(--text-muted);}
  /* Visually-hidden but exposed to assistive tech (heading outline + labels). */
  .sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;
    clip:rect(0 0 0 0);white-space:nowrap;border:0;}
</style></head>
<body>
<header>
  <h1 class="sr-only">Hannibal Command Post</h1>
  <div class="cp-header">
    <div class="frieze left" aria-hidden>__MEANDER__</div>
    <div class="frieze right" aria-hidden>__MEANDER__</div>
    <div class="cp-title">
      <div class="logo" data-text="&#294;&#916;&#928;&#928;&#921;&#914;&#916;&#321;" role="img" aria-label="Hannibal">&#294;&#916;&#928;&#928;&#921;&#914;&#916;&#321;</div>
      <div class="status-text">OFFE&#928;S&#921;VE SECUR&#921;TY &#916;SS&#921;ST&#916;&#928;T &middot; COMM&#916;&#928;D POST</div>
    </div>
  </div>
  <div class="subbar"><div class="subbar-in">
    <select id="picker" aria-label="Engagement" style="display:none"></select>
    <div class="live" role="status" aria-live="polite"><span class="dot" aria-hidden="true"></span><span id="livetext">Live</span></div>
  </div></div>
</header>
<main class="wrap">
  <div id="app"><div class="empty"><div class="big">Loading engagement&hellip;</div></div></div>
</main>
<footer class="foot">Aggregate view &middot; data-only, cross-operator &middot; refreshes every 8s</footer>
<script>
const SC={critical:'var(--red)',high:'var(--orange)',medium:'var(--yellow)',low:'var(--text-muted)',info:'var(--text-muted)',unknown:'var(--text-muted)'};
// esc escapes & < > " — sufficient because operator-supplied values only ever land
// in HTML text content or DOUBLE-quoted attributes here. If you ever place such a
// value in a single-quoted or unquoted attribute, also escape ' or it becomes injectable.
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const n=x=>Number(x||0).toLocaleString();
// Brand cipher (matches src/greekify.ts): ALL-CAPS chrome labels get the wordmark
// letterforms. DATA (assets, CVEs, agents, engagement ids, numbers) is never ciphered.
const GKMAP={A:'Δ',N:'Π',B:'Β',I:'Ι',H:'Ħ',L:'Ł'};
const gk=s=>String(s==null?'':s).replace(/[ANBIHL]/g,c=>GKMAP[c]);
const GK=s=>esc(gk(String(s==null?'':s).toUpperCase()));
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
        <div class="lead-sub">across ${n(k.assets)} asset${k.assets===1?'':'s'} &middot; ${n(opCount)} operator${opCount===1?'':'s'}</div></div>
    </div>
    <div class="board-tier">
      <div class="tier-label act">${GK('Act now')}</div>
      <div class="tier-stats">
        ${stat(k.critical_high,'Priority C+H',k.critical_high>0?'var(--orange)':null)}
        ${stat(k.kev,'Known-Exploited',k.kev>0?'var(--red)':null,k.kev>0?'KEV':'')}
        ${stat(k.exploitable,'Exploitable',k.exploitable>0?'var(--red)':null)}
      </div>
    </div>
    <div class="board-tier">
      <div class="tier-label">${GK('Progress')}</div>
      <div class="tier-stats">
        ${stat(k.commands,'Commands',k.commands>0?'var(--bronze-bright)':null)}
        ${stat(k.promoted,'Report-Ready',k.promoted>0?'var(--green)':null)}
      </div>
    </div>
  </div>`;

  // severity donut
  const sev=(m.severity||[]).map(s=>({name:s.name,count:s.count,color:SC[s.name]||'var(--text-muted)'}));
  const sevLegend=sev.map(s=>`<div class="row"><i style="background:${s.color}"></i><span class="nm">${GK(s.name)}</span><b>${n(s.count)}</b></div>`).join('')||'<span class="muted">no findings</span>';
  const donutPanel=`<div class="panel col-4">${H2('Severity')}<div class="donut-wrap">${donut(sev,k.findings)}<div class="legend">${sevLegend}</div></div></div>`;

  // top assets (blast radius)
  const assets=(m.top_assets||[]).map(a=>({label:a.asset,count:a.count,color:SC[a.worst]||'var(--bronze)'}));
  const assetPanel=`<div class="panel col-6">${H2('Top Assets','by finding count, worst-severity colored')}${assets.length?bars(assets,{mono:true}):'<span class="muted">—</span>'}</div>`;

  // tool mix
  const tools=(m.by_tool||[]).map(t=>({label:t.tool,count:t.count}));
  const toolPanel=`<div class="panel col-6">${H2('Findings by Tool','source coverage')}${tools.length?bars(tools,{mono:true}):'<span class="muted">—</span>'}</div>`;

  // command tempo
  const cm=m.commands||{total:0,ok:0,blocked:0,by_agent:[]};
  const tempoMeter=donut([{count:cm.ok,color:'var(--green)'},{count:cm.blocked,color:'var(--red)'}],cm.total,'Cmds');
  const agents=(cm.by_agent||[]).map(a=>({label:a.agent,count:a.count,color:'var(--bronze)'}));
  const cmdPanel=`<div class="panel col-6">${H2('Command Tempo',`${n(cm.ok)} ok &middot; ${n(cm.blocked)} blocked/failed`)}
    <div class="tempo"><div class="meter">${tempoMeter}</div><div style="flex:1;min-width:180px">${agents.length?bars(agents):'<span class="muted">no commands pushed</span>'}</div></div></div>`;

  // exploitability + CVE
  const cve=m.cve||{count:0,kev:0,top:[]};
  const ex=m.exploitability||{exploitable:0,not_exploitable:0,unassessed:0};
  const cveChips=(cve.top||[]).map(c=>`<span class="chip ${c.kev?'kev':''}" title="${c.kev?'CISA KEV':''}"><b>${esc(c.id)}</b>${c.kev?' KEV':''}</span>`).join('')||'<span class="muted">no CVEs</span>';
  const cvePanel=`<div class="panel col-8">${H2('Exploitability & CVEs',`${n(cve.count)} CVEs &middot; ${n(cve.kev)} known-exploited`)}
    <div class="exrow">
      <div class="exstat ex-yes"><div class="n">${n(ex.exploitable)}</div><div class="l">${GK('Exploitable')}</div></div>
      <div class="exstat ex-no"><div class="n">${n(ex.not_exploitable)}</div><div class="l">${GK('Not Exploitable')}</div></div>
      <div class="exstat ex-un"><div class="n">${n(ex.unassessed)}</div><div class="l">${GK('Unassessed')}</div></div>
    </div>
    <div class="chips">${cveChips}</div></div>`;

  // timeline
  const tl=m.timeline||[];const tmax=Math.max(1,...tl.map(d=>Math.max(d.findings,d.commands)));
  const spark=tl.length?`<div class="spark">`+tl.map(d=>`<div class="col" title="${esc(d.day)}: ${d.findings} findings, ${d.commands} commands"><div class="f" style="height:${d.findings/tmax*56}px"></div><div class="c" style="height:${d.commands/tmax*56}px"></div><div class="d">${esc((d.day||'').slice(5))}</div></div>`).join('')+`</div>`:'<span class="muted">—</span>';
  const tlPanel=`<div class="panel col-6">${H2('Discovery Timeline',`<i style="display:inline-block;width:8px;height:8px;background:var(--bronze);border-radius:2px"></i> findings &nbsp;<i style="display:inline-block;width:8px;height:8px;background:var(--blue);border-radius:2px"></i> commands`)}${spark}</div>`;

  // operators
  const ops=(m.operators||[]).map(o=>({label:o.id,count:o.findings,color:'var(--bronze)'}));
  const opPanel=`<div class="panel col-8">${H2('Operators','findings contributed')}${ops.length?bars(ops.map(o=>({label:o.label,count:o.count,color:'var(--bronze)'}))):'<span class="muted">—</span>'}</div>`;

  // audit integrity
  const ok=m.audit_ok;
  const integ=`<div class="panel col-4">${H2('Audit Integrity')}<div class="integrity ${ok===false?'bad':'ok'}"><div class="badge">${ok===false?'&#10007;':'&#10003;'}</div><div class="t"><b>${GK(ok===false?'Tamper detected':(ok===null?'Not verified':'Chain verified'))}</b>hash-chained, off-box</div></div></div>`;

  document.getElementById('app').innerHTML =
    `${board}<div class="grid">${donutPanel}${cvePanel}${assetPanel}${toolPanel}${cmdPanel}${tlPanel}${opPanel}${integ}</div>`;
}

let ENG=null, ENGS=[], LAST='', SEQ=0;
async function loadEngagements(){
  const r=await fetch('/v1/metrics',{headers:{'Accept':'application/json'}});
  if(!r.ok) throw new Error('auth');
  const d=await r.json(); ENGS=d.engagements||[];
  const pick=document.getElementById('picker');
  if(ENGS.length>1){pick.style.display='';pick.innerHTML=ENGS.map(e=>`<option value="${esc(e.id)}">${esc(e.id)} (${e.findings})</option>`).join('');
    pick.onchange=()=>{ENG=pick.value;LAST='';refresh();};}
  ENG=(location.hash||'').slice(1)||(ENGS[0]&&ENGS[0].id)||null;
  if(pick.value!==ENG && ENG) pick.value=ENG;
}
async function refresh(){
  if(!ENG){document.getElementById('app').innerHTML='<div class="empty"><div class="big">No engagements yet</div>Operators haven\'t synced findings to this Command Post.</div>';LAST='';return;}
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
      if(t!==LAST){render(JSON.parse(t));LAST=t;}
      document.getElementById('livetext').textContent='Live';
    }
    else{document.getElementById('livetext').textContent='Paused';}
  }catch(e){if(seq===SEQ)document.getElementById('livetext').textContent='Offline';}
}
(async()=>{try{await loadEngagements();}catch(e){document.getElementById('livetext').textContent='Offline';}await refresh();})();
setInterval(async()=>{try{if(!ENG)await loadEngagements();}catch(e){}await refresh();},8000);
</script>
</body></html>"""
