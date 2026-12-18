/* VC VAPT update 30/31 - "Activity history" card on the Dashboard (VC_ADMIN_V30, VC_REGIONAL_VIEW_V31).
   Data:   GET /api/analytics?days=N (scan history, comparisons and reviews already stored by the console)
   Names:  GET /api/chart-labels; administrators rename them with "Rename labels" (PUT /api/admin/chart-labels)
   Chart:  one column per day - incoming (new findings) above the axis, resolved below it (no longer detected by a
           scan + closed by a review). Hover or focus a day for its numbers; click / Enter pins it.
   Pure SVG + CSS classes (the page's security policy blocks inline styles and chart libraries). */
(() => {
  'use strict';
  if (window.__vcHistoryChart) return;
  window.__vcHistoryChart = true;
  const path = (location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '') || '/dashboard';
  if (path !== '/dashboard') return;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const num = (n) => Number(n || 0).toLocaleString();
  const token = () => { try { return sessionStorage.getItem('vc-token') || ''; } catch { return ''; } };
  const RANGES = [7, 30, 90];
  const DEFAULT_LABELS = { title: 'Activity history', incoming: 'Incoming', resolvedScan: 'Resolved by scan', resolvedReview: 'Closed by review', newlyExploited: 'Newly exploited', failedScan: 'Failed scan', scansOk: 'Scans ok' };
  let L = { ...DEFAULT_LABELS }, labelInfo = null;
  let days = (() => { try { const v = Number(localStorage.getItem('vc-hc-days')); return RANGES.includes(v) ? v : 30; } catch { return 30; } })();
  let data = null, pinned = null, busy = false;
  const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const short = (d) => { const [, m, dd] = d.split('-'); return `${Number(dd)} ${MON[Number(m) - 1]}`; };
  const longDate = (d) => { const x = new Date(`${d}T00:00:00`); return x.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' }); };
  const fmt = (s) => { const d = new Date(s); return Number.isNaN(d.getTime()) ? String(s || '-') : d.toLocaleString(); };

  async function call(url, opts = {}) {
    const r = await fetch(url, { method: opts.method || 'GET', credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'x-api-token': token() }, body: opts.body ? JSON.stringify(opts.body) : undefined });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j;
  }
  const load = () => call(`/api/analytics?days=${days}${new URLSearchParams(location.search).get('board') ? `&board=${encodeURIComponent(new URLSearchParams(location.search).get('board'))}` : ''}`); // VC_V53_SCOPE
  async function loadLabels() {
    try { labelInfo = await call('/api/chart-labels'); L = { ...DEFAULT_LABELS, ...(labelInfo.labels || {}) }; } catch { L = { ...DEFAULT_LABELS }; }
  }
  const isAdmin = async () => { try { const me = await window.__vcMe; return !!(me && me.role === 'admin'); } catch { return false; } };

  function niceMax(v) {
    if (v <= 0) return 0;
    const p = 10 ** Math.floor(Math.log10(v)), f = v / p;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p;
  }

  function svg(series) {
    const W = 960, H = 300, Lm = 52, R = 12, T = 14, B = 34;
    const pw = W - Lm - R, ph = H - T - B;
    const up = niceMax(Math.max(0, ...series.map((s) => s.incoming)));
    const down = niceMax(Math.max(0, ...series.map((s) => s.resolvedScan + s.resolvedReview)));
    if (!up && !down) return null;
    const total = up + down;
    const zero = T + (total ? ph * (up / total) : ph / 2);
    const k = total ? ph / total : 0;
    const n = series.length, slot = pw / n, bw = Math.max(2, Math.min(28, slot * 0.68));
    const every = Math.max(1, Math.ceil(n / 10));
    let g = '';
    const ticks = [];
    if (up) ticks.push([up, zero - up * k], [up / 2, zero - (up / 2) * k]);
    if (down) ticks.push([-down, zero + down * k], [-down / 2, zero + (down / 2) * k]);
    for (const [v, y] of ticks) g += `<line class="hc-grid" x1="${Lm}" x2="${W - R}" y1="${y.toFixed(1)}" y2="${y.toFixed(1)}"/><text class="hc-ylab" x="${Lm - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end">${v < 0 ? '\u2212' : ''}${num(Math.abs(v))}</text>`;
    series.forEach((s, i) => {
      const cx = Lm + slot * i + slot / 2, x = cx - bw / 2;
      const hi = s.incoming * k, hs = s.resolvedScan * k, hr = s.resolvedReview * k;
      const tip = `${longDate(s.date)}\n${L.incoming}: ${num(s.incoming)}${s.newlyExploited ? `\n${L.newlyExploited}: ${num(s.newlyExploited)}` : ''}\n${L.resolvedScan}: ${num(s.resolvedScan)}\n${L.resolvedReview}: ${num(s.resolvedReview)}${s.baseline ? `\nFirst-scan baseline: ${num(s.baseline)}` : ''}\n${L.scansOk}: ${num(s.scansOk)}${s.scansFailed ? `\n${L.failedScan}: ${num(s.scansFailed)}` : ''}${s.reverify ? ` (${num(s.reverify)} re-verify)` : ''}`;
      g += `<g class="hc-day${pinned === i ? ' on' : ''}" data-i="${i}" data-date="${s.date}" tabindex="0" role="button" aria-label="${esc(tip.replace(/\n/g, '; '))}"><title>${esc(tip)}</title>`
        + `<rect class="hc-hit" x="${(Lm + slot * i).toFixed(1)}" y="${T}" width="${slot.toFixed(1)}" height="${ph}"/>`;
      if (hi) g += `<rect class="hc-in" x="${x.toFixed(1)}" y="${(zero - hi).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(1, hi).toFixed(1)}" rx="2"/>`;
      if (hs) g += `<rect class="hc-rs" x="${x.toFixed(1)}" y="${zero.toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(1, hs).toFixed(1)}" rx="2"/>`;
      if (hr) g += `<rect class="hc-rr" x="${x.toFixed(1)}" y="${(zero + hs).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(1, hr).toFixed(1)}" rx="2"/>`;
      if (s.newlyExploited) g += `<circle class="hc-kev" cx="${cx.toFixed(1)}" cy="${(zero - hi - 6).toFixed(1)}" r="3.2"/>`;
      if (s.scansFailed) g += `<rect class="hc-fail" x="${(cx - 3).toFixed(1)}" y="${(H - B + 3).toFixed(1)}" width="6" height="3" rx="1"/>`;
      if (i % every === 0 || i === n - 1) g += `<text class="hc-xlab" x="${cx.toFixed(1)}" y="${H - 10}" text-anchor="middle">${esc(short(s.date))}</text>`;
      g += '</g>';
    });
    g += `<line class="hc-zero" x1="${Lm}" x2="${W - R}" y1="${zero.toFixed(1)}" y2="${zero.toFixed(1)}"/>`;
    return `<svg class="hc-svg" viewBox="0 0 ${W} ${H}" role="group" aria-label="${esc(L.incoming)} and resolved findings per day">${g}</svg>`;
  }

  function bars(rows, total) {
    return rows.map(([label, n, cls]) => `<div class="hc-bar-row"><span class="hc-bar-label" title="${esc(label)}">${esc(label)}</span><span class="hc-bar"><i class="${cls || ''}" data-w="${total ? Math.max(n ? 1.5 : 0, (n / total) * 100).toFixed(1) : 0}"></i></span><b>${num(n)}</b></div>`).join('');
  }

  function detail(i) {
    const el = document.getElementById('hc-detail');
    if (!el || !data) return;
    if (i === null || !data.series[i]) { el.innerHTML = '<span class="muted">Hover a day for details; click a day to keep it here.</span>'; return; }
    const s = data.series[i];
    const rev = Object.entries(s.reviews || {}).map(([k, v]) => `${esc(k)} ${num(v)}`).join(', ');
    el.innerHTML = `<b>${esc(longDate(s.date))}</b><span class="hc-chip in">+${num(s.incoming)} ${esc(L.incoming)}</span><span class="hc-chip rs">\u2212${num(s.resolvedScan)} ${esc(L.resolvedScan)}</span><span class="hc-chip rr">\u2212${num(s.resolvedReview)} ${esc(L.resolvedReview)}</span>`
      + `${s.newlyExploited ? `<span class="hc-chip kev">${num(s.newlyExploited)} ${esc(L.newlyExploited)}</span>` : ''}<span class="muted">${esc(L.scansOk)}: ${num(s.scansOk)}${s.scansFailed ? ` \u00b7 ${esc(L.failedScan)}: ${num(s.scansFailed)}` : ''}${s.baseline ? ` \u00b7 ${num(s.baseline)} baseline` : ''}${rev ? ` \u00b7 reviews: ${rev}` : ''}</span>`;
  }

  function render(card) {
    const d = data, t = d.totals;
    card.querySelector('.hc-title').textContent = L.title;
    const chart = svg(d.series);
    const totalNow = d.statusNow.reduce((a, x) => a + x.n, 0);
    const methodRows = Object.entries(d.methods).filter(([k]) => k !== 'Investigating').map(([k, n]) => [k.startsWith('No longer') ? L.resolvedScan : k, n, k]);
    const mTotal = methodRows.reduce((a, [, n]) => a + n, 0);
    const SC = { Open: 'hc-c-open', Investigating: 'hc-c-inv', 'Accepted risk': 'hc-c-acc', 'False positive': 'hc-c-fp', 'Remediated - awaiting rescan': 'hc-c-rem' };
    card.querySelector('.hc-body').innerHTML = `
      <div class="hc-stats">
        <div class="hc-stat in"><b>${num(t.incoming)}</b><span>${esc(L.incoming)}</span></div>
        <div class="hc-stat rs"><b>${num(t.resolvedScan)}</b><span>${esc(L.resolvedScan)}</span></div>
        <div class="hc-stat rr"><b>${num(t.resolvedReview)}</b><span>${esc(L.resolvedReview)}</span></div>
        <div class="hc-stat kev"><b>${num(t.newlyExploited)}</b><span>${esc(L.newlyExploited)}</span></div>
        <div class="hc-stat"><b>${num(t.scansOk)}</b><span>${esc(L.scansOk)}${t.scansFailed ? ` \u00b7 <em>${num(t.scansFailed)} ${esc(L.failedScan)}</em>` : ''}</span></div>
      </div>
      <div class="hc-main">
        <div class="hc-chart">
          ${chart || `<div class="hc-empty"><b>No changes in the last ${d.days} days.</b><span>New and resolved findings appear here after the next scans.${t.baseline ? ` (${num(t.baseline)} findings were recorded by first scans.)` : ''}</span></div>`}
          <div class="hc-legend"><span><i class="hc-in"></i>${esc(L.incoming)}</span><span><i class="hc-rs"></i>${esc(L.resolvedScan)}</span><span><i class="hc-rr"></i>${esc(L.resolvedReview)}</span><span><i class="hc-kev round"></i>${esc(L.newlyExploited)}</span><span><i class="hc-fail"></i>${esc(L.failedScan)}</span></div>
          <div class="hc-detail" id="hc-detail" aria-live="polite"></div>
        </div>
        <div class="hc-side">
          <h3>Findings now, by status</h3>
          ${totalNow ? bars(d.statusNow.map((x) => [x.status, x.n, SC[x.status] || 'hc-c-open']), totalNow) : '<p class="small muted">No findings in the latest scans.</p>'}
          <h3>How findings were resolved <span class="small muted">(${d.days} days)</span></h3>
          ${mTotal ? bars(methodRows.map(([label, n, k]) => [label, n, k.startsWith('No longer') ? 'hc-rs' : SC[k] || 'hc-rr']), mTotal) : '<p class="small muted">Nothing resolved in this period.</p>'}
        </div>
      </div>
      <details class="hc-recent"${d.recent.length ? '' : ' hidden'}><summary>Recent changes with time stamps (${d.recent.length})</summary>
        <div class="tbl"><table><thead><tr><th>Time</th><th>Asset</th><th>Type</th><th>New</th><th>Resolved</th><th>Note</th></tr></thead><tbody>${d.recent.map((r) => `<tr>
          <td class="nowrap">${esc(fmt(r.at))}</td><td><a href="/assets/${esc(r.assetId)}?tab=history">${esc(r.asset)}</a></td><td>${esc(r.kind)}</td>
          <td>${r.added ? `<span class="tag warn">+${num(r.added)}</span>` : '0'}</td><td>${r.removed ? `<span class="tag ok">\u2212${num(r.removed)}</span>` : '0'}</td>
          <td class="small">${r.status !== 'ok' ? `<span class="tag fail">${esc(r.status)}</span> ${esc(r.error || '')}` : r.baseline !== undefined ? `baseline: ${num(r.baseline)} findings` : r.exploited ? `<span class="tag kev">${num(r.exploited)} ${esc(L.newlyExploited)}</span>` : ''}</td></tr>`).join('')}</tbody></table></div>
      </details>
      <p class="small muted hc-note">${esc(d.from)} to ${esc(d.to)} (server time). ${esc(L.incoming)} = findings new compared with each asset's previous scan; ${esc(L.resolvedScan)} = no longer detected; ${esc(L.resolvedReview)} = False positive, Accepted risk or Remediated - awaiting rescan (latest review of each finding). First scans are counted as a baseline. The console keeps the newest 30 scans per asset.</p>`;
    card.querySelectorAll('.hc-bar i[data-w]').forEach((x) => { x.style.width = `${x.dataset.w}%`; });
    card.querySelectorAll('[data-range]').forEach((b) => { const on = Number(b.dataset.range) === days; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
    detail(pinned);
  }

  // ---------------------------------------------------------------- administrators: rename the chart names
  function editor(card) {
    const box = card.querySelector('.hc-labels');
    if (!box) return;
    if (!box.hidden) { box.hidden = true; return; }
    const info = labelInfo || { labels: L, defaults: DEFAULT_LABELS, descriptions: {}, max: 40 };
    const keys = Object.keys(DEFAULT_LABELS);
    box.innerHTML = `<form class="hc-lab-form" novalidate>
        <div class="hc-lab-head"><b>Rename chart labels</b><span class="small muted">Shown to every user. Leave a box empty to use the default name.${info.updatedAt ? ` Last changed ${esc(fmt(info.updatedAt))}${info.updatedBy ? ` by ${esc(info.updatedBy)}` : ''}.` : ''}</span></div>
        <div class="hc-lab-grid">${keys.map((k) => `<label class="f"><span>${esc((info.defaults || DEFAULT_LABELS)[k])}<span class="small muted"> - ${esc((info.descriptions || {})[k] || '')}</span></span>
          <input name="${k}" maxlength="${info.max || 40}" value="${esc(L[k] === DEFAULT_LABELS[k] ? '' : L[k])}" placeholder="${esc(DEFAULT_LABELS[k])}" autocomplete="off"></label>`).join('')}</div>
        <p class="adm-msg hc-lab-msg" role="alert"></p>
        <div class="hc-lab-actions"><button type="button" data-lab-reset>Reset to defaults</button><span class="tt-spacer"></span><button type="button" data-lab-cancel>Cancel</button><button type="submit" class="primary">Save names</button></div>
      </form>`;
    box.hidden = false;
    const f = box.querySelector('form'), msg = box.querySelector('.hc-lab-msg');
    const save = async (labels) => {
      const btn = f.querySelector('button[type=submit]');
      btn.disabled = true; msg.textContent = '';
      try { labelInfo = await call('/api/admin/chart-labels', { method: 'PUT', body: { labels } }); L = { ...DEFAULT_LABELS, ...labelInfo.labels }; box.hidden = true; if (data) render(card); else card.querySelector('.hc-title').textContent = L.title; }
      catch (e) { msg.textContent = e.message; btn.disabled = false; }
    };
    f.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const labels = {};
      for (const k of keys) {
        const v = f[k].value.replace(/\s+/g, ' ').trim();
        if (/[<>]/.test(v)) { msg.textContent = `"${DEFAULT_LABELS[k]}": < and > are not allowed`; f[k].focus(); return; }
        if (v) labels[k] = v;
      }
      save(labels);
    });
    box.querySelector('[data-lab-reset]').addEventListener('click', () => { if (confirm('Use the default names again?')) save({}); });
    box.querySelector('[data-lab-cancel]').addEventListener('click', () => { box.hidden = true; });
    f[keys[0]].focus();
  }

  async function refresh(card) {
    if (busy) return;
    busy = true;
    card.classList.add('loading');
    try { data = await load(); if (pinned !== null && !data.series[pinned]) pinned = null; render(card); }
    catch (e) { card.querySelector('.hc-body').innerHTML = `<p class="small muted">Activity history is not available (${esc(e.message)}).</p>`; }
    finally { busy = false; card.classList.remove('loading'); }
  }

  async function mount() {
    const content = document.getElementById('content');
    const kpis = content && content.querySelector(':scope > .kpis');
    if (!kpis || document.getElementById('hc-card')) return;
    const card = document.createElement('section');
    card.className = 'card hc-card';
    card.id = 'hc-card';
    card.innerHTML = `<div class="row between"><h2 class="hc-title">${esc(L.title)}</h2><div class="row hc-tools">
        <div class="ag-seg" role="group" aria-label="Period">${RANGES.map((r) => `<button type="button" data-range="${r}">${r} days</button>`).join('')}</div>
        <button type="button" class="ag-ghost" data-hc-refresh title="Reload the history">Refresh</button>
        <button type="button" class="ag-ghost" data-hc-labels data-admin-only hidden title="Administrators: rename the names used in this chart">Rename labels</button></div></div>
      <div class="hc-labels" hidden></div>
      <div class="hc-body"><p class="muted">Loading&hellip;</p></div>`;
    kpis.after(card);
    card.addEventListener('click', (ev) => {
      const r = ev.target.closest('[data-range]');
      if (r) { days = Number(r.dataset.range); try { localStorage.setItem('vc-hc-days', String(days)); } catch { /* ignore */ } pinned = null; refresh(card); return; }
      if (ev.target.closest('[data-hc-refresh]')) { loadLabels().then(() => refresh(card)); return; }
      if (ev.target.closest('[data-hc-labels]')) { editor(card); return; }
      const g = ev.target.closest('.hc-day');
      if (g) { const i = Number(g.dataset.i); pinned = pinned === i ? null : i; card.querySelectorAll('.hc-day').forEach((x) => x.classList.toggle('on', Number(x.dataset.i) === pinned)); detail(pinned); }
    });
    card.addEventListener('keydown', (ev) => {
      const g = ev.target.closest && ev.target.closest('.hc-day');
      if (!g) return;
      if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); g.dispatchEvent(new MouseEvent('click', { bubbles: true })); }
      else if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft') {
        ev.preventDefault();
        const next = card.querySelector(`.hc-day[data-i="${Number(g.dataset.i) + (ev.key === 'ArrowRight' ? 1 : -1)}"]`);
        if (next) next.focus();
      }
    });
    card.addEventListener('mouseover', (ev) => { const g = ev.target.closest && ev.target.closest('.hc-day'); if (g && pinned === null) detail(Number(g.dataset.i)); });
    card.addEventListener('focusin', (ev) => { const g = ev.target.closest && ev.target.closest('.hc-day'); if (g && pinned === null) detail(Number(g.dataset.i)); });
    card.addEventListener('mouseleave', () => detail(pinned));
    await loadLabels();
    card.querySelector('.hc-title').textContent = L.title;
    if (await isAdmin()) card.querySelector('[data-hc-labels]').hidden = false;
    refresh(card);
  }

  const start = () => { mount(); const c = document.getElementById('content'); if (c) new MutationObserver(() => mount()).observe(c, { childList: true }); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();

// VC_DAY_CHANGES_V34: each day has data-date; a click opens the change list (day-changes.js)
