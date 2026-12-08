// Docs viewer: renders the Markdown user guide (docs/guide/*.md) in the site's own chrome,
// so the guide has one source of truth. Open as guide.html?p=02-installation.
const NAV = [
  ['Getting started', [['01-overview', 'Overview'], ['02-installation', 'Installation'], ['03-configuration', 'Configuration'], ['04-core-concepts', 'Core concepts']]],
  ['Working in Hannibal', [['05-engagements', 'Engagements'], ['06-hannibal-chat', 'Hannibal Chat'], ['07-commands', 'Commands'], ['08-osint', 'OSINT & recon funnel'], ['09-surus', 'Surus recon engine'], ['10-parser', 'Parser'], ['11-tools', 'Tools'], ['12-report', 'Report'], ['13-settings', 'Settings']]],
  ['Safety', [['15-authorization-and-safety', 'Authorization & safety'], ['14-audit-log', 'Audit log']]],
  ['Reference', [['17-keyboard-and-palette', 'Keyboard & palette'], ['18-llm-providers', 'LLM providers'], ['22-cve-sources', 'CVE sources'], ['19-adding-a-tool', 'Adding a tool'], ['20-architecture', 'Architecture'], ['21-troubleshooting', 'Troubleshooting']]],
];
// Autonomous mode (16) documents the legacy Autopilot tab, hidden in the app and outside recon scope.
// It stays reachable by direct link but is left out of the contents and search.
const HIDDEN = [['16-autonomous-mode', 'Autonomous mode']];
// The Command Post (team server) guide is a second set, copied from command-post/docs/ so the site can serve it.
// Its page ids carry a "cp/" prefix: guide.html?p=cp/02-installation.
const CP_NAV = [
  ['Getting started', [['cp/01-overview', 'Overview'], ['cp/02-installation', 'Installation'], ['cp/03-configuration', 'Configuration'], ['cp/04-core-concepts', 'Core concepts']]],
  ['The dashboard', [['cp/05-dashboard', 'Dashboard tour'], ['cp/06-overview-tab', 'Overview tab'], ['cp/07-operators-tab', 'Operators tab'], ['cp/08-coverage-tab', 'Coverage tab'], ['cp/09-assets-tab', 'Assets tab'], ['cp/10-deconfliction', 'Deconfliction'], ['cp/11-settings', 'Settings']]],
  ['Operators & sync', [['cp/12-enrolling-operators', 'Enrolling operators'], ['cp/13-sync-protocol', 'Sync protocol']]],
  ['Security & operations', [['cp/14-security-model', 'Security model'], ['cp/15-audit-chain', 'Audit chain'], ['cp/16-deployment', 'Deployment'], ['cp/deploy-aws', 'AWS runbook'], ['cp/17-data-model', 'Data model']]],
  ['Reference', [['cp/18-api-reference', 'API reference'], ['cp/19-architecture', 'Architecture'], ['cp/20-troubleshooting', 'Troubleshooting']]],
];
const PAGES = NAV.flatMap(([, items]) => items);
const CP_PAGES = CP_NAV.flatMap(([, items]) => items);
const isCp = (id) => id.startsWith('cp/');
const file = (id) => (isCp(id) ? 'guide/command-post/' + id.slice(3) : 'guide/' + id) + '.md';
let CP = false; // which set the page being rendered belongs to; relative links resolve inside it

const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const slug = (s) => s.toLowerCase().replace(/[^\w\- ]+/g, '').trim().replace(/ /g, '-');

// Guide pages link to each other as "NN-name.md"; point those at the viewer instead.
function href(u) {
  if (/^(https?:|mailto:|#)/.test(u)) return u;
  // Screenshots live in docs/guide/assets; guide pages in either set may reach them by any relative path.
  const shot = u.match(/^(?:(?:\.\.\/)+docs\/guide\/)?assets\/([\w.-]+\.(?:webp|png|jpg|svg))$/);
  if (shot) return 'guide/assets/' + shot[1];
  const m = u.match(/^(?:\.\/|guide\/)?(README|\d{2}-[\w-]+)\.md(#.*)?$/);
  if (m && CP) return 'guide.html?p=cp/' + m[1] + (m[2] || '');
  if (m) return 'guide.html' + (m[1] === 'README' ? '' : '?p=' + m[1]) + (m[2] || '');
  if (!CP && /command-post\/docs\/guide\/README\.md$/.test(u)) return 'guide.html?p=cp/README';
  if (CP && /^\.\.\/deploy-aws\.md/.test(u)) return 'guide.html?p=cp/deploy-aws' + (u.split('#')[1] ? '#' + u.split('#')[1] : '');
  if (CP && u.startsWith('../')) return 'https://github.com/cnmoseman/hannibal/blob/main/command-post/docs/' + u.slice(3);
  return (CP ? 'guide/command-post/' : 'guide/') + u;
}

function inline(s) {
  const keep = [];
  const stash = (h) => '\u0000' + (keep.push(h) - 1) + '\u0000';
  s = s.replace(/`([^`]+)`/g, (m, c) => stash('<code>' + esc(c) + '</code>'));
  s = esc(s);
  s = s.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, (m, a, u) => stash(`<img src="${href(u)}" alt="${a}">`));
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, t, u) =>
    stash(`<a href="${href(u)}"${/^https?:/.test(u) ? ' rel="noopener"' : ''}>`) + t + '</a>');
  s = s.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/(^|[^\w*])\*([^*\s][^*]*?)\*(?!\w)/g, '$1<em>$2</em>');
  s = s.replace(/(^|[^\w])_([^_\s][^_]*?)_(?!\w)/g, '$1<em>$2</em>');
  return s.replace(/\u0000(\d+)\u0000/g, (m, i) => keep[i]);
}

// Split a table row into cells. Pipes inside code spans and escaped pipes (\|) are parked on a
// placeholder first, so no regex lookbehind is needed (Safari before 16.4 cannot parse one).
const cells = (row) => row.trim().replace(/^\||\|$/g, '')
  .replace(/`[^`]*`/g, (c) => c.replace(/\|/g, '\u0001')).replace(/\\\|/g, '\u0001').split('|')
  .map((c) => c.replace(/\u0001/g, '|').trim());

const STARTS = /^\s*(```|#{1,4}\s|>|\||([-*]|\d+\.)\s)/;

function blocks(lines) {
  let out = '';
  let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    let m;
    if (!l.trim()) { i++; continue; }
    if ((m = l.match(/^\s*```(\w*)/))) {
      const buf = [];
      for (i++; i < lines.length && !/^\s*```\s*$/.test(lines[i]); i++) buf.push(lines[i]);
      i++;
      // Only the enforcement-flow diagram has a drawn equivalent; any other mermaid block stays readable as source.
      // Shell blocks copy without their "# comment" lines (see site.js); every other language keeps them.
      const shell = /^(bash|sh|shell|console)$/.test(m[1]);
      out += m[1] === 'mermaid' && /Scope gate/.test(buf.join(' '))
        ? '<figure class="shot"><img src="assets/enforcement-flow-dark.svg" style="padding:18px" alt="Enforcement flow: operator commands and recon-run steps pass the scope gate, recon runs also need the oath, then execution and the audit trail"></figure>'
        : `<div class="codeblock"><button class="copy" type="button">Copy</button><pre${shell ? '' : ' data-keep="1"'}><code>${esc(buf.join('\n'))}</code></pre></div>`;
      continue;
    }
    if ((m = l.match(/^(#{1,4})\s+(.*)$/))) {
      const n = m[1].length;
      const id = slug(m[2]);
      out += n === 1 ? `<h1>${inline(m[2])}</h1>`
        : `<h${n} id="${id}">${inline(m[2])}<a class="anchor" href="#${id}" aria-label="Link to this section">#</a></h${n}>`;
      i++; continue;
    }
    if (/^\s*(-{3,}|\*{3,})\s*$/.test(l)) { out += '<hr>'; i++; continue; }
    if (l.startsWith('>')) {
      const buf = [];
      while (i < lines.length && lines[i].startsWith('>')) {
        const q = lines[i++].replace(/^> ?/, '');
        if (!/^_Screenshot pending/.test(q)) buf.push(q); // author to-do notes are not reader content
      }
      while (buf.length && !buf[0].trim()) buf.shift();
      if (!buf.length) continue;
      const a = buf[0].match(/^\[!(\w+)\]\s*$/);
      if (a) out += `<div class="alert ${a[1].toLowerCase()}"><b>${a[1]}</b>${blocks(buf.slice(1))}</div>`;
      else if (/^\[Documentation\]\(README\.md\)/.test(buf[0])) continue; // GitHub breadcrumb; the sidebar already shows position
      else out += `<blockquote>${blocks(buf)}</blockquote>`;
      continue;
    }
    if (l.trim().startsWith('|') && /^\s*\|?[\s:|-]*-[\s:|-]*\|?\s*$/.test(lines[i + 1] || '')) {
      const head = cells(l);
      const rows = [];
      for (i += 2; i < lines.length && lines[i].trim().startsWith('|'); i++) rows.push(cells(lines[i]));
      out += '<div class="tablewrap"><table><thead><tr>' + head.map((c) => `<th>${inline(c)}</th>`).join('') + '</tr></thead><tbody>'
        + rows.map((r) => '<tr>' + r.map((c) => `<td>${inline(c)}</td>`).join('') + '</tr>').join('') + '</tbody></table></div>';
      continue;
    }
    if ((m = l.match(/^(\s*)([-*]|\d+\.)\s+/))) {
      const base = m[1].length;
      const ordered = /\d/.test(m[2]);
      const mark = new RegExp('^ {' + base + '}' + (ordered ? '\\d+\\.' : '[-*]') + '\\s+');
      const indent = (s) => s.match(/^ */)[0].length;
      const items = [];
      while (i < lines.length) {
        const s = lines[i];
        const mm = s.match(mark);
        if (mm) { items.push({ pad: mm[0].length, body: [s.slice(mm[0].length)], loose: false }); i++; continue; }
        if (!s.trim()) {
          let j = i;
          while (j < lines.length && !lines[j].trim()) j++;
          if (j < lines.length && (indent(lines[j]) > base || mark.test(lines[j]))) {
            if (!mark.test(lines[j])) { items[items.length - 1].body.push(''); items[items.length - 1].loose = true; }
            i = j; continue;
          }
          break;
        }
        if (indent(s) <= base) break;
        const it = items[items.length - 1];
        it.body.push(s.slice(Math.min(indent(s), it.pad)));
        i++;
      }
      const tag = ordered ? 'ol' : 'ul';
      out += `<${tag}>` + items.map((it) => {
        const h = blocks(it.body);
        return '<li>' + (it.loose ? h : h.replace(/^<p>([\s\S]*?)<\/p>/, '$1')) + '</li>';
      }).join('') + `</${tag}>`;
      continue;
    }
    const para = [l.trim()];
    for (i++; i < lines.length && lines[i].trim() && !STARTS.test(lines[i]); i++) para.push(lines[i].trim());
    // A paragraph that is only an image gets a class so it can span the column (no :has() needed).
    out += `<p${/^(\[)?!\[[^\]]*\]\([^)\s]+\)(\]\([^)\s]+\))?$/.test(para.join(' ')) ? ' class="figure"' : ''}>${inline(para.join(' '))}</p>`;
  }
  return out;
}

function sidebar(current) {
  const nav = CP ? CP_NAV : NAV;
  const index = CP ? 'cp/README' : 'README';
  const links = nav.map(([group, items]) => `<h2>${group}</h2>` + items.map(([id, title]) =>
    `<a href="guide.html?p=${id}"${id === current ? ' aria-current="page"' : ''}>${title}</a>`).join('')).join('');
  const home = `<a href="guide.html${CP ? '?p=cp/README' : ''}"${current === index ? ' aria-current="page"' : ''}>All pages</a>`;
  const sets = '<div class="sets" role="group" aria-label="Guide">'
    + `<a href="guide.html"${CP ? '' : ' aria-current="true"'}>Hannibal</a>`
    + `<a href="guide.html?p=cp/README"${CP ? ' aria-current="true"' : ''}>Command Post</a></div>`;
  const open = window.matchMedia('(min-width: 861px)').matches ? ' open' : '';
  const group = nav.find(([, items]) => items.some(([id]) => id === current));
  const here = group ? `${group[0]} · ${group[1].find(([id]) => id === current)[1]}` : `${CP ? 'Command Post' : 'Hannibal'} guide contents`;
  document.getElementById('side').innerHTML =
    '<div class="search"><input id="q" type="search" placeholder="Search the guides" aria-label="Search the guides" autocomplete="off"><kbd>/</kbd></div>'
    + '<ul class="hits" id="hits" hidden></ul>' + sets
    + `<details${open}><summary>${here}</summary>${home}${links}</details>`;
  // Bring the current page's link into view inside the sidebar's own scroll area (never scrolls the page).
  const side = document.getElementById('side');
  const active = side.querySelector('details a[aria-current]');
  if (active) side.scrollTop = Math.max(0, active.offsetTop - side.clientHeight / 2);
}

function pager(current) {
  const pages = CP ? CP_PAGES : PAGES;
  const i = pages.findIndex(([id]) => id === current);
  const prev = i > 0 ? pages[i - 1] : null;
  const next = i === -1 ? pages[0] : pages[i + 1];
  return '<nav class="pager" aria-label="Guide pages">'
    + (prev ? `<a href="guide.html?p=${prev[0]}"><span>Previous</span>${prev[1]}</a>` : '')
    + (next ? `<a class="next" href="guide.html?p=${next[0]}"><span>Next</span>${next[1]}</a>` : '') + '</nav>';
}

// Search: both guides are a few dozen small Markdown files, so index them in the browser on first use.
let index = null;
async function buildIndex() {
  const all = [...PAGES, ...CP_PAGES.map(([id, title]) => [id, 'Command Post · ' + title])];
  const pages = await Promise.all(all.map(async ([id, title]) => {
    const res = await fetch(file(id));
    return res.ok ? [id, title, await res.text()] : [id, title, ''];
  }));
  const out = [];
  for (const [id, title, md] of pages) {
    let cur = { id, title, heading: '', anchor: '', text: '' };
    for (const line of md.split('\n')) {
      const m = line.match(/^#{2,4}\s+(.*)$/);
      if (m) { out.push(cur); cur = { id, title, heading: m[1].replace(/[`*]/g, ''), anchor: '#' + slug(m[1]), text: '' }; }
      else if (!/^(#\s|>\s*\[Documentation\]|```|\|[\s:|-]+\|$)/.test(line)) cur.text += ' ' + line.replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/[`*|>]|^\s*[-#]+\s/g, ' ');
    }
    out.push(cur);
  }
  return out.map((e) => ({ ...e, text: e.text.replace(/\s+/g, ' ').trim(), hay: (e.heading + ' ' + e.text).toLowerCase() }));
}

async function search(q) {
  const hits = document.getElementById('hits');
  const terms = q.toLowerCase().split(/\s+/).filter((t) => t.length > 1);
  if (!terms.length) { hits.hidden = true; hits.innerHTML = ''; return; }
  index = index || buildIndex();
  let entries;
  try { entries = await index; } catch { index = null; hits.hidden = false; hits.innerHTML = '<li class="none">Search could not load the guide. Check your connection and try again.</li>'; return; }
  if (document.getElementById('q').value.trim() !== q) return; // a newer keystroke won
  const found = entries.filter((e) => terms.every((t) => e.hay.includes(t)))
    .map((e) => ({ e, rank: terms.filter((t) => e.heading.toLowerCase().includes(t) || e.title.toLowerCase().includes(t)).length }))
    .sort((a, b) => b.rank - a.rank).slice(0, 8);
  hits.hidden = false;
  hits.innerHTML = found.length ? found.map(({ e }) => {
    const at = Math.max(0, e.text.toLowerCase().indexOf(terms[0]) - 30);
    // Highlight on the raw text and escape each piece, so a term can never land inside an entity.
    const hit = new RegExp('(' + terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')', 'gi');
    const snip = e.text.slice(at, at + 110).split(hit).map((part, n) => (n % 2 ? `<mark>${esc(part)}</mark>` : esc(part))).join('');
    return `<li><a href="guide.html?p=${e.id}${e.anchor}"><b>${esc(e.title)}${e.heading ? ' · ' + esc(e.heading) : ''}</b><span>${at ? '…' : ''}${snip}</span></a></li>`;
  }).join('') : `<li class="none">Nothing in the guide matches “${esc(q)}”. Try a tool name or an error message.</li>`;
}

function wireSearch() {
  const q = document.getElementById('q');
  q.addEventListener('input', () => search(q.value.trim()));
  q.addEventListener('keydown', (e) => { if (e.key === 'Escape') { q.value = ''; search(''); q.blur(); } });
  document.addEventListener('keydown', (e) => {
    if (e.key !== '/' || e.metaKey || e.ctrlKey || /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) return;
    e.preventDefault();
    q.closest('nav').querySelector('details').open = true;
    q.focus();
  });
}

async function main() {
  let asked = new URLSearchParams(location.search).get('p');
  if (asked === 'README') asked = null; // the index page, same as no ?p= at all
  const known = asked === 'cp/README' || [...PAGES, ...HIDDEN, ...CP_PAGES].some(([id]) => id === asked);
  const page = known ? asked : 'README';
  CP = isCp(page);
  const article = document.getElementById('article');
  article.setAttribute('aria-busy', 'true');
  sidebar(asked && !known ? '' : page);
  wireSearch();
  if (asked && !known) {
    document.title = 'Page not found · Hannibal docs';
    article.removeAttribute('aria-busy');
    article.innerHTML = `<h1>No guide page called “${esc(asked)}”</h1>`
      + '<p>The link may be out of date. Pick a page from the contents, search the guides, or start from <a href="guide.html">the full list of pages</a>.</p>';
    return;
  }
  let res;
  try {
    res = await fetch(file(page));
  } catch (err) {
    res = null; // no response at all: opened from disk, or offline
  }
  article.removeAttribute('aria-busy');
  if (res && !res.ok) {
    article.innerHTML = '<h1>This guide page is missing</h1>'
      + `<p>The site has no file for “${esc(page)}” (the server answered ${res.status}). Pick another page from the contents, or start from <a href="guide.html">the full list of pages</a>.</p>`;
    return;
  }
  if (!res) {
    article.innerHTML = location.protocol === 'file:'
      ? '<h1>The guide needs a web server</h1>'
        + '<p>These pages are read from the Markdown files in <code>docs/guide/</code>, which a browser will not load from disk. '
        + 'From the repository root, run the command below and open <code>http://localhost:8080/guide.html</code>, or read the Markdown files directly.</p>'
        + '<div class="codeblock"><button class="copy" type="button">Copy</button><pre><code>python3 -m http.server 8080 -d docs</code></pre></div>'
      : '<h1>The guide could not be loaded</h1><p>The page did not arrive. Check your connection and reload.</p>';
    return;
  }
  try {
    const md = (await res.text()).replace(/\r\n?/g, '\n');
    article.innerHTML = blocks(md.split('\n')) + pager(page);
    const h1 = article.querySelector('h1');
    if (h1) document.title = `${h1.textContent} · Hannibal docs`;
    const heads = [...article.querySelectorAll('h2[id]')];
    if (heads.length > 1) {
      document.getElementById('toc').innerHTML = '<h2>On this page</h2>'
        + heads.map((h) => `<a href="#${h.id}">${esc(h.firstChild.textContent ? h.textContent.replace(/#$/, '') : '')}</a>`).join('');
      // Mark the section being read: the last heading that has scrolled past the top bar.
      const links = [...document.querySelectorAll('#toc a')];
      const mark = () => {
        let cur = -1;
        heads.forEach((h, n) => { if (h.getBoundingClientRect().top < 120) cur = n; });
        links.forEach((a, n) => (n === cur ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current')));
      };
      addEventListener('scroll', mark, { passive: true });
      mark();
    }
    if (location.hash) document.getElementById(decodeURIComponent(location.hash.slice(1)))?.scrollIntoView();
  } catch (err) {
    article.innerHTML = '<h1>This page could not be displayed</h1><p>Something in the page tripped the guide viewer. The Markdown source is in <code>docs/guide/</code> of the repository.</p>';
    console.error(err);
  }
}
main();
