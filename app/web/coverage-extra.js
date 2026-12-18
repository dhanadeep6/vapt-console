/* VC v10/v10.2: "Resolved source conflicts" and "End of support" lists on an asset's Coverage tab. */
(function () {
  'use strict';
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const assetId = () => ((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").match(/^\/assets\/([A-Za-z0-9_-]+)\/?$/) || [])[1];
  const onCoverage = () => new URLSearchParams(location.search).get('tab') === 'coverage';
  function headers() {
    const h = { Accept: 'application/json' };
    for (const st of [sessionStorage, localStorage]) {
      try { for (let i = 0; i < st.length; i++) { const k = st.key(i), v = st.getItem(k); if (/token/i.test(k) && v && v.length < 300) { h['x-api-token'] = v.replace(/^"|"$/g, ''); return h; } } } catch { /* ignore */ }
    }
    return h;
  }
  const link = (cve) => `<a href="https://nvd.nist.gov/vuln/detail/${esc(cve)}" target="_blank" rel="noopener noreferrer">${esc(cve)}</a>`;
  const table = (heads, rows) => `<div class="tbl"><table><thead><tr>${heads.map((x) => `<th>${esc(x)}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  let cached = null, busy = false;
  async function data(id) {
    if (cached && cached.id === id && Date.now() - cached.at < 60000) return cached.sw;
    const r = await fetch(`/api/assets/${encodeURIComponent(id)}`, { headers: headers(), credentials: 'same-origin' });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const j = await r.json();
    const s = j.latestOk || j.latest || j.scan || j;
    const sw = s?.coverage?.software || {};
    cached = { id, at: Date.now(), sw };
    return sw;
  }
  async function add() {
    const id = assetId();
    const content = document.getElementById('content');
    if (!id || !onCoverage() || busy || !content || content.querySelector('[data-v10-extra]') || !content.querySelector('.card')) return;
    busy = true;
    try {
      const sw = await data(id);
      if (content.querySelector('[data-v10-extra]')) return;
      const res = sw.resolvedRows || [], eol = sw.eolRows || [];
      const wrap = document.createElement('div');
      wrap.dataset.v10Extra = '1';
      wrap.innerHTML = `<section class="card"><div class="row between"><h2>Resolved source conflicts (${res.length})</h2></div>`
        + '<p class="section-note">The sources disagreed. Rule: if any source (NVD, the CVE List or Microsoft security update data) lists the installed version as affected, it is counted as a vulnerability and appears in Findings and Remediation.</p>'
        + `<div data-tt-id="cov-resolved">${res.length ? table(['Program', 'CVE', 'Decision', 'Why'], res.map((x) => [esc(x.program), link(x.cve), esc(x.decision), `<span class="small">${esc(x.detail)}</span>`])) : '<p class="muted">No source conflicts.</p>'}</div></section>`
        + `<section class="card"><div class="row between"><h2>End of support (${eol.length})</h2></div>`
        + '<p class="section-note">From endoflife.date. These no longer receive security updates; "no findings" for them does not mean safe.</p>'
        + `<div data-tt-id="cov-eol">${eol.length ? table(['Program', 'Installed', 'Release', 'Support ended', 'Latest release of that line'], eol.map((x) => [esc(x.program), `<span class="mono">${esc(x.installedVersion)}</span>`, esc(x.release), esc(x.date || 'yes'), esc(x.latest || '')])) : '<p class="muted">No installed program is known to be past end of support.</p>'}</div></section>`;
      const conflicts = [...content.querySelectorAll('h2')].find((h) => /^\s*Source conflicts/i.test(h.textContent));
      const anchor = conflicts ? conflicts.closest('.card, section') : null;
      if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(wrap, anchor.nextSibling); else content.appendChild(wrap);
    } catch { /* keep the page as it is */ } finally { busy = false; }
  }
  const start = () => { add(); new MutationObserver(() => add()).observe(document.getElementById('content') || document.body, { childList: true, subtree: true }); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
