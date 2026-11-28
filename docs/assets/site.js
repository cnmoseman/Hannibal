// Shared behaviour for the Hannibal site: copy buttons on code blocks and the config tabs.
function selectTab(tab) {
  const group = tab.closest('[data-tabs]');
  group.querySelectorAll('[role=tab]').forEach((b) => {
    b.setAttribute('aria-selected', b === tab);
    b.tabIndex = b === tab ? 0 : -1;
  });
  group.querySelectorAll('pre[data-panel]').forEach((p) => { p.hidden = p.dataset.panel !== tab.dataset.tab; });
}

document.addEventListener('click', (e) => {
  const copy = e.target.closest('.copy');
  if (copy) {
    const pre = copy.parentElement.querySelector('pre:not([hidden])');
    // Shell blocks copy without their "# comment" lines so a paste runs clean; config blocks keep them.
    const text = pre.innerText.split('\n').filter((l) => pre.dataset.keep || !/^\s*#( |$)/.test(l)).join('\n').trim();
    const flash = (label, ok) => {
      copy.textContent = label;
      copy.classList.toggle('done', ok);
      setTimeout(() => { copy.textContent = 'Copy'; copy.classList.remove('done'); }, 1800);
    };
    // The clipboard API is refused on insecure origins and when permission is denied: say so, don't fail silently.
    (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject())
      .then(() => flash('Copied', true), () => flash('Select and copy', false));
    return;
  }
  const tab = e.target.closest('[role=tab]');
  if (tab) selectTab(tab);
});

document.addEventListener('keydown', (e) => {
  const tab = e.target.closest?.('[role=tab]');
  if (!tab || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
  const tabs = [...tab.parentElement.querySelectorAll('[role=tab]')];
  const i = tabs.indexOf(tab);
  const next = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1
    : (i + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
  e.preventDefault();
  selectTab(tabs[next]);
  tabs[next].focus();
});

// Friezes: the same four classical ornaments as the Hannibal app header and the Command Post
// (ported from frontend/src/components/Phalanx.tsx). One variant per page load, rotating.
(() => {
  const W = 600;
  const count = (step) => Math.ceil(W / step) + 1;
  const times = (n, fn) => Array.from({ length: n }, (_, i) => fn(i)).join('');
  const rules = (...ys) => `<g stroke="currentColor" stroke-width="1.5">${ys.map((y) => `<line x1="0" y1="${y}" x2="${W}" y2="${y}"/>`).join('')}</g>`;
  const keyRow = (y, h, step = 18) => times(count(step), (i) => {
    const x = i * step; const w = step - 4;
    return `M${x} ${y + h} V${y} H${x + w} V${y + h - 4} H${x + 4} V${y + 4} H${x + w - 4} `;
  }).trim();
  const waveRow = (y, amp, step = 24) => `M0 ${y}` + times(count(step), () => ` q ${step / 4} ${-amp} ${step / 2} 0 q ${step / 4} ${amp} ${step / 2} 0`);
  const smoothWave = (y, amp, step, phase) => `M0 ${y}` + times(count(step), (i) => ` q ${step / 2} ${(i % 2 === 0) === phase ? -amp : amp} ${step} 0`);
  const battlement = (yTop, yBot, step, mW) => `M0 ${yBot}` + times(count(step), (i) => ` V${yTop} H${i * step + mW} V${yBot} H${i * step + step}`);
  const line = 'stroke="currentColor" fill="none" stroke-width="1.5"';
  const square = `${line} stroke-linejoin="miter" stroke-linecap="square"`;

  const variants = [
    // Egg & dart
    () => rules(2, 26, 47)
      + `<g ${line}>${times(count(30), (i) => `<ellipse cx="${i * 30 + 15}" cy="14" rx="8.5" ry="9.5"/>`)}</g>`
      + `<g fill="currentColor">${times(count(30) + 1, (i) => `<path d="M${i * 30 - 2.5} 5 L${i * 30 + 2.5} 5 L${i * 30} 17 Z"/>`)}`
      + times(count(12), (i) => (i % 2 === 0 ? `<circle cx="${i * 12 + 6}" cy="37" r="3.1"/>` : `<ellipse cx="${i * 12 + 6}" cy="37" rx="1.6" ry="5"/>`)) + '</g>',
    // Battlement fret
    () => rules(2, 26, 47) + `<path d="${battlement(7, 21, 26, 13)}" ${square}/><path d="${keyRow(30, 14, 20)}" ${square}/>`,
    // Guilloche
    () => rules(2, 26, 47)
      + `<g ${line} stroke-linecap="round" stroke-linejoin="round"><path d="${smoothWave(14, 7, 26, true)}"/><path d="${smoothWave(14, 7, 26, false)}"/></g>`
      + `<g fill="currentColor">${times(count(16), (i) => `<rect x="${i * 16 + 3}" y="31" width="9" height="10" rx="1"/>`)}</g>`,
    // Greek key
    () => `<g ${square}><line x1="0" y1="2" x2="${W}" y2="2"/><path d="${keyRow(6, 16)}"/><line x1="0" y1="26" x2="${W}" y2="26"/>`
      + `<path d="${waveRow(37, 4.5)}"/><line x1="0" y1="48" x2="${W}" y2="48"/></g>`
      + `<g fill="currentColor">${times(count(13), (i) => `<circle cx="${i * 13 + 4}" cy="48" r="1.5"/>`)}</g>`,
  ];

  let idx = 3;
  try {
    const prev = parseInt(localStorage.getItem('hannibal.site.frieze') ?? '-1', 10);
    // Range-check the stored value: anything unexpected restarts the rotation at the first variant.
    const last = Number.isInteger(prev) && prev >= 0 && prev < variants.length ? prev : -1;
    idx = (last + 1) % variants.length;
    localStorage.setItem('hannibal.site.frieze', String(idx));
  } catch { /* storage blocked: keep the Greek key */ }

  const art = variants[idx]();
  document.querySelectorAll('.frieze').forEach((el, n) => {
    // Bands tile the ornament across the full width; dividers show one centred strip.
    const band = el.classList.contains('band');
    el.innerHTML = band
      ? `<svg width="100%" height="100%" aria-hidden="true" focusable="false"><defs><pattern id="fz${n}" width="${W}" height="50" patternUnits="userSpaceOnUse" patternTransform="scale(0.64)">${art}</pattern></defs><rect width="100%" height="100%" fill="url(#fz${n})"/></svg>`
      : `<svg viewBox="0 0 ${W} 50" fill="none" preserveAspectRatio="xMidYMid meet" aria-hidden="true" focusable="false">${art}</svg>`;
  });
})();
