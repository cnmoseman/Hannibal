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
