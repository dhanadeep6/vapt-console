/*
 * VC v11: "Added" and "Removed" findings per scan job.
 *  - Scan jobs list: two extra columns per job (totals over all assets of the job).
 *  - Scan job page: a "Changes in this job" card, one row per asset, with a link to the asset.
 * Counts come from the job log lines the scanner already writes:
 *   "[ASSET] Finished in Ns - ok (A new, R no longer detected)"
 * A first scan of an asset has no previous scan to compare with and is shown as "baseline".
 */
(function () {
  'use strict';
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const LINE = /\[(.+?)\]\s+Finished in [^-]*-\s*(\w+)(?:[^(]*)?(?:\((\d+) new, (\d+) no longer detected\))?/;
  function headers() {
    const h = { Accept: 'application/json' };
    for (const st of [sessionStorage, localStorage]) {
      try { for (let i = 0; i < st.length; i++) { const k = st.key(i), v = st.getItem(k); if (/token/i.test(k) && v && v.length < 300) { h['x-api-token'] = v.replace(/^"|"$/g, ''); return h; } } } catch { /* ignore */ }
    }
    return h;
  }
  async function getJson(url) {
    const r = await fetch(url, { headers: headers(), credentials: 'same-origin' });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  }
  /** Parses the job log into per-asset changes. */
  function parse(logs) {
    const out = new Map();
    for (const l of Array.isArray(logs) ? logs : []) {
      const msg = typeof l === 'string' ? l : l?.message ?? l?.msg ?? '';
      const m = String(msg).match(LINE);
      if (!m) continue;
      out.set(m[1], { asset: m[1], status: m[2], added: m[3] !== undefined ? Number(m[3]) : null, removed: m[4] !== undefined ? Number(m[4]) : null });
    }
    return [...out.values()];
  }
  function totals(rows) {
    const cmp = rows.filter((r) => r.added !== null);
    return { assets: rows.length, compared: cmp.length, added: cmp.reduce((n, r) => n + r.added, 0), removed: cmp.reduce((n, r) => n + r.removed, 0) };
  }
  const memo = new Map();
  async function jobChanges(id) {
    const key = `vc-jobchg:${id}`;
    if (memo.has(id)) return memo.get(id);
    try { const c = JSON.parse(sessionStorage.getItem(key) || 'null'); if (c) { memo.set(id, c); return c; } } catch { /* ignore */ }
    const j = await getJson(`/api/jobs/${encodeURIComponent(id)}`);
    const rows = parse(j.logs || j.log || []);
    const status = String(j.job?.status || j.status || '');
    const res = { rows, status, done: !/running|queued|pending/i.test(status) };
    if (res.done) { memo.set(id, res); try { sessionStorage.setItem(key, JSON.stringify(res)); } catch { /* ignore */ } }
    return res;
  }
  const num = (n, cls) => `<span class="tag ${n ? cls : ''}">${n > 0 && cls === 'warn' ? '+' : n > 0 ? '-' : ''}${n}</span>`;

  // ---------- jobs list ----------
  async function decorateList() {
    const content = document.getElementById('content');
    if (!content) return;
    for (const table of content.querySelectorAll('table')) {
      if (table.dataset.sc) continue;
      const links = [...table.querySelectorAll('tbody a[href^="/scans/"]')].filter((a) => /^\/vapt\/scans\/[A-Za-z0-9_-]+\/?$/.test(a.getAttribute('href')));
      if (!links.length) continue;
      table.dataset.sc = '1';
      const hr = table.tHead?.rows[0];
      if (!hr) continue;
      for (const t of ['Added', 'Removed']) { const th = document.createElement('th'); th.textContent = t; th.title = t === 'Added' ? 'New findings compared with each asset\'s previous scan' : 'Findings no longer detected'; hr.appendChild(th); }
      const rows = [...table.tBodies[0].rows];
      for (const tr of rows) {
        if (tr.cells.length === 1 && tr.cells[0].colSpan > 1) { tr.cells[0].colSpan += 2; continue; }
        const a = tr.querySelector('a[href^="/scans/"]');
        const add = document.createElement('td'), rem = document.createElement('td');
        add.className = rem.className = 'sc-cell';
        add.textContent = rem.textContent = a ? '...' : '';
        tr.append(add, rem);
      }
      const queue = rows.map((tr) => [tr, tr.querySelector('a[href^="/scans/"]')]).filter(([, a]) => a).slice(0, 200);
      let i = 0;
      const worker = async () => {
        while (i < queue.length) {
          const [tr, a] = queue[i++];
          const id = a.getAttribute('href').split('/')[3];
          const [add, rem] = [tr.cells[tr.cells.length - 2], tr.cells[tr.cells.length - 1]];
          try {
            const c = await jobChanges(id);
            const t = totals(c.rows);
            if (!c.done) { add.textContent = rem.textContent = 'running'; continue; }
            if (!t.compared) {
              const ok = c.rows.some((r) => /^ok$/i.test(r.status));
              add.innerHTML = rem.innerHTML = ok ? '<span class="muted" title="First scan of these assets: nothing to compare with">baseline</span>' : '<span class="muted" title="No asset finished successfully in this job">-</span>';
              continue;
            }
            add.innerHTML = num(t.added, 'warn');
            rem.innerHTML = num(t.removed, 'ok');
          } catch { add.textContent = rem.textContent = '-'; }
        }
      };
      await Promise.all([worker(), worker(), worker(), worker()]);
    }
  }

  // ---------- job page ----------
  let assetMap = null;
  async function assetIds() {
    if (assetMap) return assetMap;
    assetMap = new Map();
    try { const j = await getJson('/api/assets'); for (const a of Array.isArray(j) ? j : j.items || []) if (a?.name && a?.id) assetMap.set(a.name, a.id); } catch { /* links optional */ }
    return assetMap;
  }
  let busy = false;
  async function decorateJob(id) {
    const content = document.getElementById('content');
    if (!content || busy || content.querySelector('[data-sc-job]') || !content.querySelector('.card')) return;
    busy = true;
    try {
      memo.delete(id);
      const c = await jobChanges(id);
      if (content.querySelector('[data-sc-job]')) return;
      const t = totals(c.rows);
      const ids = await assetIds();
      const sec = document.createElement('section');
      sec.className = 'card';
      sec.dataset.scJob = '1';
      const body = c.rows.length
        ? `<div class="sc-summary"><div class="cov-stat"><b>+${t.added}</b><span>added (new findings)</span></div><div class="cov-stat"><b>-${t.removed}</b><span>removed (no longer detected)</span></div><div class="cov-stat"><b>${t.compared} / ${t.assets}</b><span>assets compared with a previous scan</span></div></div>`
          + `<div data-tt-id="job-changes"><div class="tbl"><table><thead><tr><th>Asset</th><th>Status</th><th>Added</th><th>Removed</th></tr></thead><tbody>${c.rows.map((r) => {
            const id2 = ids.get(r.asset);
            const name = id2 ? `<a href="/assets/${esc(id2)}?tab=history">${esc(r.asset)}</a>` : esc(r.asset);
            return `<tr><td>${name}</td><td>${esc(r.status)}</td><td>${r.added === null ? (/^ok$/i.test(r.status) ? '<span class="muted">baseline</span>' : '-') : num(r.added, 'warn')}</td><td>${r.removed === null ? (/^ok$/i.test(r.status) ? '<span class="muted">baseline</span>' : '-') : num(r.removed, 'ok')}</td></tr>`;
          }).join('')}</tbody></table></div></div>`
        : `<p class="muted">${c.done ? 'No per-asset results were recorded in this job\'s log.' : 'The job is still running; changes appear when each asset finishes.'}</p>`;
      sec.innerHTML = `<div class="row between"><h2>Changes in this job</h2></div><p class="section-note">Compared with each asset's previous scan. "Baseline" = first scan of that asset.</p>${body}`;
      const first = content.querySelector('.card');
      first.parentNode.insertBefore(sec, first.nextSibling);
      if (!c.done) setTimeout(() => { sec.remove(); decorateJob(id); }, 5000);
    } catch { /* keep the page as it is */ } finally { busy = false; }
  }

  function run() {
    const p = (location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/");
    if (/^\/scans\/?$/.test(p) || /^\/(dashboard)?\/?$/.test(p)) decorateList();
    const m = p.match(/^\/scans\/([A-Za-z0-9_-]+)\/?$/);
    if (m) decorateJob(m[1]);
  }
  let pending = false;
  const schedule = () => { if (pending) return; pending = true; setTimeout(() => { pending = false; run(); }, 30); };
  const start = () => { run(); new MutationObserver(schedule).observe(document.getElementById('content') || document.body, { childList: true, subtree: true }); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
  if (typeof module !== 'undefined') module.exports = { parse, totals };
})();
