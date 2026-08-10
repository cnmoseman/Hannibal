"""Command Post ops dashboard — the view a red-team lead and an exec want.

Styled to match the Hannibal app (dark Apple-grays, bronze war-elephant accent,
SF-Pro/Inter sans, semantic severity colors). Server-rendered shell that hydrates
from GET /v1/metrics and refreshes in place (no reload) — KPI scorecard, severity
donut, MITRE ATT&CK kill-chain coverage, blast-radius assets, tool mix, command
tempo, CVE/KEV exposure, discovery timeline, operator contribution, and off-box
audit integrity. All charts are hand-drawn SVG (no external libraries, CSP-safe).

render() takes the aggregates only to keep the app-factory call site unchanged; the
real data comes from the metrics endpoint the client fetches on load.
"""

from __future__ import annotations

from typing import Iterable


def render(aggregates: Iterable) -> str:  # noqa: ARG001 (data comes from /v1/metrics)
    return _PAGE


_PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Command Post · Hannibal</title>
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
  }
  *{box-sizing:border-box;} html,body{margin:0;}
  body{background:var(--bg-black);color:var(--text-primary);font-family:var(--font-sans);
    font-size:14px;line-height:1.45;-webkit-font-smoothing:antialiased;}
  .wrap{max-width:1240px;margin:0 auto;padding:26px 24px 72px;}
  a{color:inherit;}
  .num{font-family:var(--font-mono);font-variant-numeric:tabular-nums;}

  /* top bar */
  .topbar{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:22px;flex-wrap:wrap;}
  .brand{display:flex;align-items:center;gap:12px;}
  .mark{width:34px;height:34px;border-radius:9px;display:grid;place-items:center;flex:0 0 auto;
    background:linear-gradient(160deg,rgba(224,176,99,0.20),rgba(192,138,62,0.06));
    border:1px solid rgba(192,138,62,0.45);box-shadow:inset 0 1px 0 rgba(255,255,255,0.06);
    color:var(--bronze-bright);font-weight:600;font-size:18px;}
  .wordmark{display:flex;flex-direction:column;line-height:1.1;}
  .wordmark b{font-weight:600;font-size:17px;letter-spacing:-0.02em;}
  .wordmark span{font-size:11px;letter-spacing:0.14em;text-transform:uppercase;color:var(--bronze);font-weight:600;}
  .controls{display:flex;align-items:center;gap:14px;}
  select{background:var(--bg-surface);color:var(--text-primary);border:1px solid var(--border);
    border-radius:var(--radius-sm);padding:6px 10px;font-family:var(--font-sans);font-size:12px;}
  .live{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text-secondary);white-space:nowrap;}
  .live .dot{width:7px;height:7px;border-radius:50%;background:var(--green);
    animation:pulse 2.4s var(--ease-out) infinite;}
  @keyframes pulse{0%{box-shadow:0 0 0 0 rgba(48,209,88,0.5);}70%{box-shadow:0 0 0 7px rgba(48,209,88,0);}100%{box-shadow:0 0 0 0 rgba(48,209,88,0);}}
  @media(prefers-reduced-motion:reduce){.live .dot{animation:none;}}

  /* KPI scorecard */
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px;}
  .kpi{background:var(--bg-panel);border:1px solid var(--border);border-radius:var(--radius);
    padding:14px 16px;box-shadow:var(--shadow-sm);position:relative;overflow:hidden;}
  .kpi::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--accent,transparent);}
  .kpi .n{font-family:var(--font-mono);font-size:28px;font-weight:600;letter-spacing:-0.02em;line-height:1;color:var(--val,var(--text-primary));font-variant-numeric:tabular-nums;}
  .kpi .l{font-size:11px;letter-spacing:0.05em;text-transform:uppercase;color:var(--text-muted);margin-top:7px;}
  .kpi .sub{font-size:11px;color:var(--text-secondary);margin-top:2px;}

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

  /* ATT&CK kill-chain */
  .chain{display:flex;gap:0;overflow-x:auto;padding-bottom:2px;}
  .stage{flex:1 1 0;min-width:48px;position:relative;padding:0 2px;text-align:center;}
  .stage:not(:last-child)::after{content:"";position:absolute;top:17px;right:-1px;width:8px;height:2px;background:var(--border);}
  .stage .node{width:34px;height:34px;margin:0 auto 7px;border-radius:10px;display:grid;place-items:center;
    font-family:var(--font-mono);font-size:14px;font-weight:600;
    background:var(--bronze-bg);border:1px solid rgba(192,138,62,0.45);color:var(--bronze-bright);}
  .stage.off .node{background:var(--bg-surface);border-color:var(--border);color:var(--text-muted);}
  .stage .tn{font-size:9.5px;color:var(--text-secondary);line-height:1.22;}
  .stage.off .tn{color:var(--text-muted);}

  /* command tempo */
  .tempo{display:flex;gap:18px;align-items:center;flex-wrap:wrap;}
  .meter{flex:0 0 auto;}
  .chips{display:flex;flex-wrap:wrap;gap:6px;}
  .chip{font-size:11px;padding:3px 9px;border-radius:999px;background:var(--bg-surface);border:1px solid var(--border);color:var(--text-secondary);}
  .chip b{color:var(--text-primary);font-family:var(--font-mono);}
  .chip.kev{background:rgba(255,69,58,0.12);border-color:rgba(255,69,58,0.4);color:#ff8a82;}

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
  .foot{margin-top:16px;font-size:11px;color:var(--text-muted);text-align:center;}
  .muted{color:var(--text-muted);}
</style></head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand"><div class="mark">&#294;</div>
      <div class="wordmark"><b>Hannibal</b><span>Command Post</span></div></div>
    <div class="controls">
      <select id="picker" style="display:none"></select>
      <div class="live"><span class="dot"></span><span id="livetext">Live</span></div>
    </div>
  </div>
  <div id="app"><div class="empty"><div class="big">Loading engagement…</div></div></div>
  <div class="foot">Aggregate view &middot; data-only, cross-operator &middot; refreshes every 8s</div>
</div>
<script>
const SC={critical:'var(--red)',high:'var(--orange)',medium:'var(--yellow)',low:'var(--text-muted)',info:'var(--text-muted)',unknown:'var(--text-muted)'};
const TACTICS=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation','Defense Evasion','Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact'];
const TSHORT={'Reconnaissance':'Recon','Resource Development':'Resource Dev','Initial Access':'Initial Access','Execution':'Execution','Persistence':'Persistence','Privilege Escalation':'Priv Esc','Defense Evasion':'Defense Evasion','Credential Access':'Cred Access','Discovery':'Discovery','Lateral Movement':'Lateral Move','Collection':'Collection','Command and Control':'C2','Exfiltration':'Exfil','Impact':'Impact'};
// esc escapes & < > " — sufficient because operator-supplied values only ever land
// in HTML text content or DOUBLE-quoted attributes here. If you ever place such a
// value in a single-quoted or unquoted attribute, also escape ' or it becomes injectable.
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const n=x=>Number(x||0).toLocaleString();

function donut(parts,total){
  const size=132,sw=15,r=(size-sw)/2,cx=size/2,C=2*Math.PI*r;let off=0,arcs='';
  const tt=parts.reduce((a,p)=>a+p.count,0)||1;
  parts.forEach(p=>{const len=p.count/tt*C;arcs+=`<circle cx="${cx}" cy="${cx}" r="${r}" fill="none" stroke="${p.color}" stroke-width="${sw}" stroke-dasharray="${len} ${C-len}" stroke-dashoffset="${-off}" transform="rotate(-90 ${cx} ${cx})"/>`;off+=len;});
  return `<div class="donut"><svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
    <circle cx="${cx}" cy="${cx}" r="${r}" fill="none" stroke="var(--bg-surface)" stroke-width="${sw}"/>${arcs}</svg>
    <div class="center"><div><div class="n">${n(total)}</div><div class="l">Findings</div></div></div></div>`;
}
function bars(items,opts){opts=opts||{};const max=Math.max(1,...items.map(i=>i.count));
  return `<div class="bars">`+items.map(i=>{const pc=i.count/max*100;const bc=i.color||'var(--bronze)';
    const lb=opts.mono?`<span class="lb mono" title="${esc(i.label)}">${esc(i.label)}</span>`:`<span class="lb" title="${esc(i.label)}">${esc(i.label)}</span>`;
    return `<div class="bar">${lb}<span class="v">${n(i.count)}${i.suffix||''}</span><div class="track"><i style="width:${pc}%;background:${bc}"></i></div></div>`;}).join('')+`</div>`;}

function kpi(v,l,sub,accent,val){return `<div class="kpi" style="${accent?`--accent:${accent};`:''}${val?`--val:${val};`:''}"><div class="n">${n(v)}</div><div class="l">${esc(l)}</div>${sub?`<div class="sub">${sub}</div>`:''}</div>`;}

function render(m){
  const k=m.kpis||{};
  const kpis=[
    kpi(k.findings,'Findings'),
    kpi(k.critical_high,'Priority (C+H)','needs triage',k.critical_high>0?'var(--red)':'var(--border)',k.critical_high>0?'var(--orange)':null),
    kpi(k.kev,'Known-Exploited','CISA KEV — act now',k.kev>0?'var(--red)':'var(--border)',k.kev>0?'var(--red)':null),
    kpi(k.assets,'Assets Affected'),
    kpi(k.commands,'Commands Run','operational tempo','var(--bronze)'),
    kpi(k.techniques,'ATT&CK Techniques',(k.tactics||0)+' of 14 tactics','var(--bronze)','var(--bronze-bright)'),
    kpi(k.promoted,'Report-Ready','promoted findings',k.promoted>0?'var(--green)':'var(--border)',k.promoted>0?'var(--green)':null),
  ].join('');

  // severity donut
  const sev=(m.severity||[]).map(s=>({name:s.name,count:s.count,color:SC[s.name]||'var(--text-muted)'}));
  const sevLegend=sev.map(s=>`<div class="row"><i style="background:${s.color}"></i><span class="nm">${esc(s.name)}</span><b>${n(s.count)}</b></div>`).join('')||'<span class="muted">no findings</span>';
  const donutPanel=`<div class="panel col-4"><h2>Severity</h2><div class="donut-wrap">${donut(sev,k.findings)}<div class="legend">${sevLegend}</div></div></div>`;

  // ATT&CK kill-chain (ordered tactics; covered = bronze, else greyed)
  const cover={};(m.attack||[]).forEach(a=>cover[a.tactic]=a);
  const chain=TACTICS.map(t=>{const c=cover[t];const on=!!c;
    const tip=on?esc(t+': '+(c.labels||c.techniques||[]).join(', ')):esc(t+': not exercised');
    return `<div class="stage ${on?'':'off'}" title="${tip}"><div class="node">${on?c.count:'&middot;'}</div><div class="tn">${esc(TSHORT[t]||t)}</div></div>`;}).join('');
  const chainPanel=`<div class="panel col-8"><h2>MITRE ATT&CK Kill-Chain Coverage<span class="hint">${k.techniques} techniques &middot; ${k.tactics}/14 tactics</span></h2><div class="chain">${chain}</div></div>`;

  // top assets (blast radius)
  const assets=(m.top_assets||[]).map(a=>({label:a.asset,count:a.count,color:SC[a.worst]||'var(--bronze)'}));
  const assetPanel=`<div class="panel col-6"><h2>Top Assets<span class="hint">by finding count, worst-severity colored</span></h2>${assets.length?bars(assets,{mono:true}):'<span class="muted">—</span>'}</div>`;

  // tool mix
  const tools=(m.by_tool||[]).map(t=>({label:t.tool,count:t.count}));
  const toolPanel=`<div class="panel col-6"><h2>Findings by Tool<span class="hint">source coverage</span></h2>${tools.length?bars(tools,{mono:true}):'<span class="muted">—</span>'}</div>`;

  // command tempo
  const cm=m.commands||{total:0,ok:0,blocked:0,by_agent:[]};
  const tempoMeter=donut([{count:cm.ok,color:'var(--green)'},{count:cm.blocked,color:'var(--red)'}],cm.total);
  const agents=(cm.by_agent||[]).map(a=>({label:a.agent,count:a.count,color:'var(--bronze)'}));
  const cmdPanel=`<div class="panel col-6"><h2>Command Tempo<span class="hint">${n(cm.ok)} ok &middot; ${n(cm.blocked)} blocked/failed</span></h2>
    <div class="tempo"><div class="meter">${tempoMeter.replace('Findings','Cmds')}</div><div style="flex:1;min-width:180px">${agents.length?bars(agents):'<span class="muted">no commands pushed</span>'}</div></div></div>`;

  // CVE / KEV
  const cve=m.cve||{count:0,kev:0,top:[]};
  const cveChips=(cve.top||[]).map(c=>`<span class="chip ${c.kev?'kev':''}" title="${c.kev?'CISA KEV':''}"><b>${esc(c.id)}</b>${c.kev?' KEV':''}</span>`).join('')||'<span class="muted">no CVEs</span>';
  const cvePanel=`<div class="panel col-6"><h2>CVE / Exploitability<span class="hint">${n(cve.count)} CVEs &middot; ${n(cve.kev)} known-exploited</span></h2><div class="chips">${cveChips}</div></div>`;

  // timeline
  const tl=m.timeline||[];const tmax=Math.max(1,...tl.map(d=>Math.max(d.findings,d.commands)));
  const spark=tl.length?`<div class="spark">`+tl.map(d=>`<div class="col" title="${esc(d.day)}: ${d.findings} findings, ${d.commands} commands"><div class="f" style="height:${d.findings/tmax*56}px"></div><div class="c" style="height:${d.commands/tmax*56}px"></div><div class="d">${esc((d.day||'').slice(5))}</div></div>`).join('')+`</div>`:'<span class="muted">—</span>';
  const tlPanel=`<div class="panel col-5"><h2>Discovery Timeline<span class="hint"><i style="display:inline-block;width:8px;height:8px;background:var(--bronze);border-radius:2px"></i> findings &nbsp;<i style="display:inline-block;width:8px;height:8px;background:var(--blue);border-radius:2px"></i> commands</span></h2>${spark}</div>`;

  // operators
  const ops=(m.operators||[]).map(o=>({label:o.id,count:o.findings,color:'var(--bronze)'}));
  const opPanel=`<div class="panel col-4"><h2>Operators<span class="hint">findings contributed</span></h2>${ops.length?bars(ops.map(o=>({label:o.label,count:o.count,color:'var(--bronze)'}))):'<span class="muted">—</span>'}</div>`;

  // audit integrity
  const ok=m.audit_ok;
  const integ=`<div class="panel col-3"><h2>Audit Integrity</h2><div class="integrity ${ok===false?'bad':'ok'}"><div class="badge">${ok===false?'&#10007;':'&#10003;'}</div><div class="t"><b>${ok===false?'Tamper detected':(ok===null?'Not verified':'Chain verified')}</b>hash-chained, off-box</div></div></div>`;

  document.getElementById('app').innerHTML =
    `<div class="kpis">${kpis}</div><div class="grid">${donutPanel}${chainPanel}${assetPanel}${toolPanel}${cmdPanel}${cvePanel}${tlPanel}${opPanel}${integ}</div>`;
}

let ENG=null, ENGS=[];
async function loadEngagements(){
  const r=await fetch('/v1/metrics',{headers:{'Accept':'application/json'}});
  if(!r.ok) throw new Error('auth');
  const d=await r.json(); ENGS=d.engagements||[];
  const pick=document.getElementById('picker');
  if(ENGS.length>1){pick.style.display='';pick.innerHTML=ENGS.map(e=>`<option value="${esc(e.id)}">${esc(e.id)} (${e.findings})</option>`).join('');
    pick.onchange=()=>{ENG=pick.value;refresh();};}
  ENG=(location.hash||'').slice(1)||(ENGS[0]&&ENGS[0].id)||null;
  if(pick.value!==ENG && ENG) pick.value=ENG;
}
async function refresh(){
  if(!ENG){document.getElementById('app').innerHTML='<div class="empty"><div class="big">No engagements yet</div>Operators haven\'t synced findings to this Command Post.</div>';return;}
  try{
    const r=await fetch('/v1/metrics?engagement_id='+encodeURIComponent(ENG),{headers:{'Accept':'application/json'}});
    if(r.ok){render(await r.json());document.getElementById('livetext').textContent='Live';}
    else{document.getElementById('livetext').textContent='Paused';}
  }catch(e){document.getElementById('livetext').textContent='Offline';}
}
(async()=>{try{await loadEngagements();}catch(e){document.getElementById('livetext').textContent='Offline';}await refresh();})();
setInterval(async()=>{try{if(!ENG)await loadEngagements();}catch(e){}await refresh();},8000);
</script>
</body></html>"""
