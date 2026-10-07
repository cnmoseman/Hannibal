"""Static CSS + JS assets for the full OSINT report builder (report_full.py).

Pure string constants — the report chrome styles and the client-side scripts — pulled
out of report_full.py to keep that module focused on HTML assembly. Imported back into
report_full (and re-exported there), so existing `from ...report_full import _REPORT_*`
callers keep working unchanged. Each constant keeps the design-note comment that
documented it."""

_REPORT_RULES = """
*{box-sizing:border-box}
html{scrollbar-width:thin;scrollbar-color:var(--border) var(--bg)}
body::-webkit-scrollbar{width:11px;height:11px}
body::-webkit-scrollbar-track{background:var(--bg)}
body::-webkit-scrollbar-thumb{background:var(--border);border-radius:6px;border:2px solid var(--bg)}
body::-webkit-scrollbar-thumb:hover{background:var(--muted)}
body{background:var(--bg);color:var(--text);font-family:var(--sans);margin:0;padding:40px 32px;line-height:1.6}
.wrap{max-width:960px;margin:0 auto}
h1{font-family:var(--mono);font-size:24px;color:var(--bronze-bright);margin:0 0 4px;letter-spacing:.02em}
h2{font-family:var(--mono);font-size:15px;color:var(--bronze-bright);margin:32px 0 12px;
   border-bottom:1px solid var(--border);padding-bottom:6px;letter-spacing:.05em;text-transform:uppercase}
h3{font-family:var(--mono);font-size:13px;color:var(--text);margin:18px 0 8px}
.meta{font-family:var(--mono);font-size:11px;color:var(--muted)}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}
.card{background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:14px 18px;min-width:150px}
.card .n{font-family:var(--mono);font-size:22px;color:var(--bronze-bright)}
.card .l{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.block{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:14px 16px;margin:10px 0}
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:11px;margin-top:8px}
th{text-align:left;color:var(--muted);text-transform:uppercase;font-size:10px;letter-spacing:.04em;
   padding:5px 8px;border-bottom:1px solid var(--border)}
td{padding:5px 8px;border-bottom:1px solid var(--border);color:var(--text);overflow-wrap:break-word;word-break:normal;vertical-align:top}
tr:last-child td{border-bottom:none}
.pw{color:var(--red)}
.hash{color:var(--yellow)}
.htype{color:var(--muted)}
.chip{display:inline-block;font-family:var(--mono);font-size:10px;padding:2px 8px;border-radius:3px;
   background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.4);color:var(--red);margin:0 6px 4px 0}
.cve-refs{margin-top:8px;display:flex;flex-wrap:wrap;gap:0}
.cve-ref{display:inline-block;font-family:var(--mono);font-size:10px;padding:2px 8px;border-radius:3px;
   background:rgba(59,130,246,.10);border:1px solid rgba(59,130,246,.35);color:var(--blue);
   margin:0 6px 4px 0;text-decoration:none}
.cve-ref:hover{background:rgba(59,130,246,.20)}
.dim{color:var(--muted);font-size:11px;font-family:var(--mono)}
.empty{color:var(--muted);font-family:var(--mono);font-size:12px;font-style:italic}
.leaked{font-size:11px;color:var(--text);margin-top:4px}
.foot{margin-top:40px;font-family:var(--mono);font-size:10px;color:var(--muted);
   border-top:1px solid var(--border);padding-top:12px}
.brand{font-family:var(--mono);font-size:13px;color:var(--bronze-bright);letter-spacing:.18em;
   margin-bottom:14px;opacity:.9}
.toolbar{position:fixed;top:16px;right:20px;display:flex;gap:8px}
.toolbar button,.toolbar .dl{font-family:var(--mono);font-size:11px;cursor:pointer;padding:6px 12px;border-radius:5px;
   background:var(--surface);border:1px solid var(--bronze);color:var(--bronze-bright);text-decoration:none;display:inline-block}
.toolbar button:hover,.toolbar .dl:hover{background:var(--bronze);color:#fff}
.tools{position:sticky;top:0;z-index:5;background:var(--bg);padding:10px 0 12px;border-bottom:1px solid var(--border);margin:14px 0 8px}
.searchbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
#q{flex:1;min-width:220px;font-family:var(--mono);font-size:12px;padding:8px 10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:var(--text)}
#q:focus{outline:none;border-color:var(--bronze)}
.tbtn{font-family:var(--mono);font-size:10px;cursor:pointer;padding:6px 10px;border-radius:5px;background:var(--surface);border:1px solid var(--border);color:var(--muted)}
.tbtn:hover{color:var(--text);border-color:var(--bronze)}
.fchips{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.fchip{font-family:var(--mono);font-size:10px;cursor:pointer;padding:3px 9px;border-radius:999px;background:var(--surface);border:1px solid var(--bronze);color:var(--bronze-bright);user-select:none}
.fchip.off{opacity:.45;border-color:var(--border);color:var(--muted)}
details.sec{border:1px solid var(--border);border-radius:6px;margin:8px 0;background:var(--panel)}
details.sec>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:8px;padding:10px 14px;font-family:var(--mono);font-size:13px;color:var(--bronze-bright);letter-spacing:.04em;text-transform:uppercase}
details.sec>summary::-webkit-details-marker{display:none}
details.sec>summary::before{content:'\\25B8';color:var(--muted);font-size:10px}
details.sec[open]>summary::before{content:'\\25BE'}
.sec-c{margin-left:auto;font-size:10px;color:var(--muted);background:var(--surface);border:1px solid var(--border);border-radius:999px;padding:1px 8px}
.sec-body{padding:2px 14px 14px}
.sdgrid{display:flex;flex-wrap:wrap;gap:5px}
.sd{font-family:var(--mono);font-size:11px;background:var(--surface);border:1px solid var(--border);border-radius:3px;padding:2px 7px;color:var(--text)}
.sd small{color:var(--muted);margin-left:6px}
.atk{margin-top:3px;font-size:9px;color:var(--muted)}
.atkid{display:inline-block;font-family:var(--mono);font-size:9px;padding:0 4px;margin:0 3px 2px 0;
   border:1px solid var(--blue);border-radius:3px;color:var(--blue);text-decoration:none}
.atkid:hover{background:var(--blue);color:#fff}
"""


# ── Uniform report chrome — shared by ALL report types (OSINT, engagement, parser) ──
# A fixed light "bronze" palette (Hannibal's default accent, themes.ts bronze-normal)
# that overrides the app's runtime theme so every report renders as the same clean
# white/bronze document on screen AND in PDF. Declared AFTER _report_root_css so it
# wins; fonts still come from that block. Append to every report's CSS.
_REPORT_THEME_CSS = """
:root{
  --bg:#ffffff;--panel:#ffffff;--surface:#faf6ef;--border:#e6ddcd;
  --bronze:#c08a3e;--bronze-bright:#a9742f;--bronze-dim:#8a5e22;--text:#1c1813;--muted:#7a6f5d;
  --green:#15803d;--red:#c0352f;--orange:#c2410c;--yellow:#b45309;--blue:#2563eb;
  --sev-critical:#cc1b28;--sev-high:#b45000;--sev-medium:#8a7000;--sev-low:#00795a;--sev-info:#0063a6;
}
"""


# Suppress the browser's auto print header/footer (URL/blob link, date, page numbers):
# margin:0 leaves no @page margin box for them, and page whitespace is restored via
# body padding. print-color-adjust forces the light surfaces + accents to print.
_REPORT_PRINT_CSS = """
html,body{-webkit-print-color-adjust:exact !important;print-color-adjust:exact !important;color-adjust:exact !important}
@page{margin:0}
@media print{
  body{padding:14mm}
  .toolbar,.tools,#q,.tbtn,.fchips{display:none !important}
  details.sec>.sec-body{display:block !important}
  tr,.rsn,.card{break-inside:avoid;page-break-inside:avoid}
  h2,summary{break-after:avoid}
}
"""


# ── Report v2 navigation chrome (only appended when REPORT_V2) ────────────────
# Clickable summary tiles, a severity roll-up strip, and a fixed sticky table-of-
# contents rail with scroll-spy. The rail sits in the left gutter on wide screens
# and collapses to a "☰ Contents" overlay on narrow ones; hidden entirely in print.
_REPORT_V2_CSS = """
a.card{text-decoration:none;transition:border-color .12s,transform .12s}
a.card:hover{border-color:var(--bronze);transform:translateY(-1px)}
.sevstrip{display:flex;gap:20px;flex-wrap:wrap;margin:10px 0 6px;align-items:baseline;
  padding:8px 0;border-top:1px solid var(--border);border-bottom:1px solid var(--border)}
.sevtile{display:inline-flex;gap:6px;align-items:baseline;text-decoration:none}
.sevtile .n{font-family:var(--mono);font-size:15px;font-weight:600}
.sevtile .l{font-size:10px;color:var(--muted);letter-spacing:.04em;text-transform:uppercase}
.sevtile.z{opacity:.35}
.sevtile.crit .n{color:var(--sev-critical)}.sevtile.high .n{color:var(--sev-high)}
.sevtile.med .n{color:var(--sev-medium)}
.sevtile.low .n{color:var(--sev-low)}
.sevtile.kev .n{color:var(--red)}
.sevtile.clean .n{color:var(--green)}
.toc{position:fixed;top:70px;left:16px;width:214px;max-height:calc(100vh - 92px);overflow-y:auto;
  background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:10px 8px;z-index:6;
  scrollbar-width:thin;scrollbar-color:var(--border) transparent}
.toc::-webkit-scrollbar{width:8px}
.toc::-webkit-scrollbar-track{background:transparent}
.toc::-webkit-scrollbar-thumb{background:var(--border);border-radius:4px}
.toc::-webkit-scrollbar-thumb:hover{background:var(--muted)}
.toc h4{margin:2px 6px 8px;font-family:var(--mono);font-size:10px;letter-spacing:.08em;
  text-transform:uppercase;color:var(--muted)}
.toc a{display:flex;align-items:center;gap:7px;padding:4px 8px;border-radius:5px;font-family:var(--mono);
  font-size:11px;color:var(--muted);text-decoration:none;border-left:2px solid transparent}
.toc a:hover{color:var(--text);background:var(--surface)}
.toc a.active{color:var(--bronze-bright);border-left-color:var(--bronze);background:var(--surface)}
.toc a .tc{margin-left:auto;font-size:9px;color:var(--muted)}
.toc a .dot{width:6px;height:6px;border-radius:50%;flex:none;background:var(--border)}
.toc a .dot.crit{background:var(--sev-critical)}.toc a .dot.high{background:var(--sev-high)}
.toc a .dot.med{background:var(--sev-medium)}
.toc a .dot.low{background:var(--sev-low)}
.toc-toggle{display:none}
@media (max-width:1439px){
  .toc{display:none;top:56px;box-shadow:0 8px 30px rgba(0,0,0,.28)}
  body.toc-open .toc{display:block}
  .toc-toggle{display:inline-block}
}
@media print{.toc,.toc-toggle{display:none !important}}
/* Slim sticky bar: one tight row, chip wall hidden until "Filter" is toggled. */
.tools{padding:8px 0 !important;margin:10px 0 6px !important}
.tools .searchbar{gap:6px}
#q{padding:6px 10px}
#fchips{display:none;margin-top:8px}
body.chips-open #fchips{display:flex}
#filterToggle.on{color:var(--bronze-bright);border-color:var(--bronze)}
a.tbtn{text-decoration:none;display:inline-flex;align-items:center}
#dlBtn{color:var(--bronze-bright);border-color:var(--bronze)}
#dlBtn:hover{background:var(--bronze);color:#fff}
#dlBtn.busy{opacity:.8;pointer-events:none;animation:dlpulse 1.1s ease-in-out infinite}
@keyframes dlpulse{50%{opacity:.4}}
"""


# ── Folded-findings chrome (only appended when REPORT_DEDUPE) ─────────────────
# Each Nuclei template becomes one collapsible group; the affected hosts sit in a
# nested <details>. The print rule force-reveals every host list so the PDF is
# never missing data even though the groups render collapsed on screen.
_REPORT_DEDUPE_CSS = """
.ndgroup{background:var(--surface);border:1px solid var(--border);border-radius:6px;margin:6px 0}
.ndgroup>details>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:10px;
  padding:8px 12px;font-family:var(--mono);font-size:12px}
.ndgroup>details>summary::-webkit-details-marker{display:none}
.ndgroup>details>summary::before{content:'\\25B8';color:var(--muted);font-size:9px}
.ndgroup>details[open]>summary::before{content:'\\25BE'}
.ndsev{font-weight:600;text-transform:uppercase;font-size:10px;min-width:62px}
.ndname{color:var(--text);flex:1;word-break:break-word}
.ndcount{margin-left:auto;font-size:10px;color:var(--muted);background:var(--panel);
  border:1px solid var(--border);border-radius:999px;padding:1px 9px;white-space:nowrap}
.ndhosts{padding:2px 12px 12px 34px}
.ndhost{font-family:var(--mono);font-size:11px;color:var(--text);word-break:break-all;padding:1px 0}
@media print{.ndhosts{display:block !important}}
"""


_REPORT_SCRIPT = """<script>
(function(){
  var q=document.getElementById('q');
  function refresh(){
    var term=(q&&q.value||'').trim().toLowerCase();
    document.querySelectorAll('details.sec').forEach(function(sec){
      if(sec.dataset.off==='1'){sec.style.display='none';return;}
      var rows=sec.querySelectorAll('.srow'),shown=0;
      rows.forEach(function(r){
        var ok=!term||r.textContent.toLowerCase().indexOf(term)!==-1;
        r.style.display=ok?'':'none';if(ok)shown++;
      });
      sec.style.display=(term&&rows.length&&!shown)?'none':'';
      var c=sec.querySelector('.sec-c');if(c&&rows.length)c.textContent=shown;
      if(term&&shown)sec.open=true;
    });
  }
  if(q)q.addEventListener('input',refresh);
  document.querySelectorAll('.fchip').forEach(function(ch){
    ch.addEventListener('click',function(){
      ch.classList.toggle('off');
      var sec=document.querySelector('details.sec[data-sec="'+ch.dataset.sec+'"]');
      if(sec)sec.dataset.off=ch.classList.contains('off')?'1':'';
      refresh();
    });
  });
  var ex=document.getElementById('expand'),co=document.getElementById('collapse');
  if(ex)ex.onclick=function(){document.querySelectorAll('details.sec').forEach(function(s){if(s.dataset.off!=='1')s.open=true;});};
  if(co)co.onclick=function(){document.querySelectorAll('details.sec').forEach(function(s){s.open=false;});};

  // Click-to-sort: each report table's column headers sort that column (numeric-
  // aware, toggling asc/desc). Plays nice with the search filter — row display
  // state is preserved across reordering.
  function cellText(row,i){var c=row.children[i];return c?(c.textContent||'').trim():'';}
  function asNum(s){var n=parseFloat(s.replace(/[, ]/g,''));return (/^[0-9., ]+%?$/.test(s)&&!isNaN(n))?n:null;}
  // Severity/tier columns must sort by rank (critical>high>medium>low>info), never A-Z.
  var SEV={critical:0,crit:0,high:1,medium:2,med:2,moderate:2,low:3,info:4,informational:4,none:5,clean:5};
  function sevRank(s){return SEV[s.toLowerCase().trim()];}
  document.querySelectorAll('table').forEach(function(tbl){
    var ths=tbl.querySelectorAll('thead th');
    ths.forEach(function(th,i){
      th.style.cursor='pointer'; if(!th.title)th.title='Click to sort';
      th.addEventListener('click',function(){
        var tb=tbl.tBodies[0]; if(!tb)return;
        var rows=[].slice.call(tb.children).filter(function(r){return r.tagName==='TR';});
        var asc=th.getAttribute('data-sort')!=='asc';
        ths.forEach(function(o){o.removeAttribute('data-sort');var s=o.querySelector('.sort-ar');if(s)s.remove();});
        rows.sort(function(a,b){
          var x=cellText(a,i),y=cellText(b,i),sx=sevRank(x),sy=sevRank(y),nx=asNum(x),ny=asNum(y),v;
          if(sx!==undefined&&sy!==undefined)v=sx-sy;                 // severity/tier by rank, not A-Z
          else if(nx!==null&&ny!==null)v=nx-ny;
          else v=x.localeCompare(y,undefined,{numeric:true,sensitivity:'base'});
          return asc?v:-v;
        });
        rows.forEach(function(r){tb.appendChild(r);});
        th.setAttribute('data-sort',asc?'asc':'desc');
        var ar=document.createElement('span');ar.className='sort-ar';ar.textContent=asc?' ▲':' ▼';th.appendChild(ar);
      });
    });
  });

  // Open every disclosure (sections AND folded finding-groups) so the print/PDF
  // output and "Expand all" reveal all content, including grouped host lists.
  window.ohOpenAll=function(){document.querySelectorAll('details').forEach(function(s){s.open=true;});};
})();
</script>"""


# TOC interactions + the narrow-screen "☰ Contents" overlay toggle. Appended only when
# REPORT_V2. Clicking a TOC entry highlights ONLY that entry (no scroll-spy) and lets native
# <details> fragment-navigation open + scroll to it; the floating Contents panel stays pinned.
_REPORT_V2_SCRIPT = """<script>
(function(){
  var links=[].slice.call(document.querySelectorAll('.toc a[data-target]'));
  if(links.length){
    // Highlight ONLY the entry the operator clicks — no scroll-spy auto-highlighting. The
    // clicked entry pops its section open and stays highlighted; the floating Contents panel
    // STAYS pinned (position:fixed) and follows you as you scroll (close it with ☰ Contents).
    links.forEach(function(a){a.addEventListener('click',function(){
      links.forEach(function(x){x.classList.remove('active');});
      a.classList.add('active');
      var t=document.getElementById(a.getAttribute('data-target'));if(t)t.open=true;
    });});
  }
  // Severity tiles: open the target <details> on click (plain href='#' links don't
  // trigger the TOC handler above, leaving the section collapsed and invisible).
  document.querySelectorAll('a.sevtile[href^="#"]').forEach(function(a){
    a.addEventListener('click',function(){
      var id=a.getAttribute('href').slice(1);
      var t=document.getElementById(id);if(t&&t.tagName==='DETAILS')t.open=true;
    });
  });
  var tg=document.getElementById('tocToggle');
  if(tg)tg.onclick=function(){document.body.classList.toggle('toc-open');};
  // "Filter" reveals/hides the per-section chip row (hidden by default).
  var ft=document.getElementById('filterToggle');
  if(ft)ft.onclick=function(){
    var open=document.body.classList.toggle('chips-open');
    ft.classList.toggle('on',open);
    ft.textContent=open?'Filter ▴':'Filter ▾';
  };
  // Download the .zip via fetch so the button can show a "Preparing…" state while the
  // server builds the bundle — a plain <a download> gives no feedback during that wait.
  var dl=document.getElementById('dlBtn');
  if(dl)dl.addEventListener('click',function(ev){
    ev.preventDefault();
    if(dl.getAttribute('data-busy'))return;
    dl.setAttribute('data-busy','1');
    var orig=dl.innerHTML;
    dl.classList.add('busy');
    dl.innerHTML='Preparing…';
    function done(msg,ms){
      dl.classList.remove('busy');dl.innerHTML=msg;
      setTimeout(function(){dl.innerHTML=orig;dl.removeAttribute('data-busy');},ms);
    }
    fetch(dl.href).then(function(r){
      if(!r.ok)throw new Error('HTTP '+r.status);
      return r.blob();
    }).then(function(blob){
      var url=URL.createObjectURL(blob);
      var a=document.createElement('a');
      a.href=url;a.download=dl.getAttribute('data-filename')||'report.zip';
      document.body.appendChild(a);a.click();a.remove();
      setTimeout(function(){URL.revokeObjectURL(url);},1500);
      done('Downloaded',2500);
    }).catch(function(){done('Failed — retry',3500);});
  });
})();
</script>"""


# Compact self-contained chrome for the standalone Surus report — just the severity
# strip and a fixed Download-PDF toolbar. (We intentionally do NOT pull in _REPORT_V2_CSS
# here: that block's TOC/tools-bar selectors would be dead weight on this one-section doc.)
_SURUS_REPORT_CSS = """
.sevstrip{display:flex;gap:20px;flex-wrap:wrap;margin:14px 0 6px;align-items:baseline;
  padding:9px 0;border-top:1px solid var(--border);border-bottom:1px solid var(--border)}
.sevtile{display:inline-flex;gap:6px;align-items:baseline}
.sevtile .n{font-family:var(--mono);font-size:16px;font-weight:600}
.sevtile .l{font-size:10px;color:var(--muted);letter-spacing:.04em;text-transform:uppercase}
.sevtile.z{opacity:.32}
.sevtile.crit .n{color:var(--sev-critical)}.sevtile.high .n{color:var(--sev-high)}
.sevtile.med .n{color:var(--sev-medium)}.sevtile.low .n{color:var(--sev-low)}
.sevtile.clean .n{color:var(--green)}
.rtoolbar{position:fixed;top:16px;right:20px;display:flex;gap:8px;z-index:5}
.rtoolbar a{font-family:var(--mono);font-size:11px;cursor:pointer;padding:6px 12px;border-radius:5px;
  background:var(--surface);border:1px solid var(--bronze);color:var(--bronze-bright);text-decoration:none}
.rtoolbar a:hover{background:var(--bronze);color:#fff}
h2 .sec-c{margin-left:8px;font-family:var(--mono);font-size:11px;color:var(--muted);
  background:var(--surface);border:1px solid var(--border);border-radius:999px;padding:1px 9px}
@media print{.rtoolbar{display:none !important}}
"""
