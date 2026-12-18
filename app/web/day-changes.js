/* VC VAPT update 34 - Dashboard > Activity history: click a day -> list of everything ADDED and NO LONGER
   DETECTED on all servers that day, plus "Compare" this day with any other day (VC_DAY_CHANGES_V34).
   Data: GET /api/analytics/day?date=YYYY-MM-DD and GET /api/analytics/compare?from=...&to=...
   No inline styles / scripts (page CSP). */
(() => {
  'use strict';
  if (window.__vcDayChanges) return;
  window.__vcDayChanges = true;
  if (((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '') || '/dashboard') !== '/dashboard') return;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const num = (n) => Number(n || 0).toLocaleString();
  const token = () => { try { return sessionStorage.getItem('vc-token') || ''; } catch { return ''; } };
  const fmt = (s) => { if (!s) return '-'; const d = new Date(s); return Number.isNaN(d.getTime()) ? String(s) : d.toLocaleString(); };
  const longDate = (d) => new Date(`${d}T00:00:00`).toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' });
  const p2 = (n) => String(n).padStart(2, '0');
  const today = () => { const d = new Date(); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`; };
  const PAGE = 200;
  const SEV = { Critical: 'crit', High: 'high', Medium: 'med', Low: 'low' };
  let state = null; // { data, tab, q, sev, server, shown, title }

  async function call(url) {
    const r = await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json', 'x-api-token': token() } });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j;
  }

  function panel() {
    let p = document.getElementById('dc-panel');
    if (p) return p;
    const card = document.getElementById('hc-card');
    if (!card) return null;
    p = document.createElement('section');
    p.id = 'dc-panel';
    p.className = 'card dc-panel';
    p.hidden = true;
    card.after(p);
    p.addEventListener('click', onClick);
    p.addEventListener('input', onInput);
    p.addEventListener('change', onInput);
    return p;
  }

  async function open(mode, a, b) {
    const p = panel();
    if (!p) return;
    p.hidden = false;
    p.innerHTML = `<div class="dc-head"><h2>${mode === 'day' ? `Changes on ${esc(longDate(a))}` : `Compare ${esc(longDate(a))} &rarr; ${esc(longDate(b))}`}</h2></div><p class="muted">Loading&hellip;</p>`;
    try {
      const data = mode === 'day' ? await call(`/api/analytics/day?date=${encodeURIComponent(a)}`) : await call(`/api/analytics/compare?from=${encodeURIComponent(a)}&to=${encodeURIComponent(b)}`);
      state = { data, tab: data.totals.added || !data.totals.removed ? 'added' : 'removed', q: '', sev: '', server: '', shown: PAGE, a: data.mode === 'compare' ? data.fromDate : a, b: data.mode === 'compare' ? data.toDate : b };
      render();
      p.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (e) { p.innerHTML += `<p class="tag fail">${esc(e.message)}</p>`; }
  }

  function rows() {
    const d = state.data, q = state.q.toLowerCase();
    return d[state.tab].filter((f) => (!state.sev || f.severity === state.sev) && (!state.server || f.assetId === state.server)
      && (!q || `${f.asset} ${f.cve} ${f.component} ${f.installed} ${f.fixed} ${f.title}`.toLowerCase().includes(q)));
  }

  function render() {
    const p = panel(), d = state.data, t = d.totals;
    const isDay = d.mode === 'day';
    const title = isDay ? `Changes on ${longDate(d.date)}` : `Compare ${longDate(d.fromDate)} \u2192 ${longDate(d.toDate)}`;
    const list = rows();
    const shown = list.slice(0, state.shown);
    const sevChips = (o) => ['Critical', 'High', 'Medium', 'Low'].filter((k) => o[k]).map((k) => `<span class="dc-sev ${SEV[k]}">${k} ${num(o[k])}</span>`).join('');
    const srvs = d.servers.filter((s) => s.addedCount || s.removedCount || s.note);
    p.innerHTML = `<div class="dc-head"><h2>${esc(title)}</h2><div class="row dc-tools">
        <label class="dc-cmp">Compare <b>${esc(isDay ? d.date : state.a)}</b> with <input type="date" data-dc-to value="${esc(isDay ? today() : state.b)}" max="${today()}"></label>
        <button type="button" data-dc-compare>Compare</button>
        ${isDay ? '' : `<button type="button" class="ag-ghost" data-dc-back="${esc(state.a)}">Back to ${esc(state.a)}</button>`}
        <button type="button" data-dc-csv>Export CSV</button><button type="button" class="ag-ghost" data-dc-close aria-label="Close">Close</button></div></div>
      <p class="small muted dc-sub">${isDay
        ? `${num(d.scans)} scan(s) ran on this day. Each server is compared with its scan before it - the same numbers as the chart.`
        : `Latest successful scan of each server up to the end of ${esc(d.fromDate)} compared with the latest up to the end of ${esc(d.toDate)}.${d.swapped ? ' (Dates were swapped so the older day comes first.)' : ''}`}</p>
      <div class="dc-stats">
        <button type="button" class="dc-stat in${state.tab === 'added' ? ' on' : ''}" data-dc-tab="added"><b>+${num(t.added)}</b><span>added${t.exploitedAdded ? ` \u00b7 ${num(t.exploitedAdded)} known-exploited` : ''}</span><span class="dc-sevs">${sevChips(t.addedBySeverity)}</span></button>
        <button type="button" class="dc-stat rs${state.tab === 'removed' ? ' on' : ''}" data-dc-tab="removed"><b>\u2212${num(t.removed)}</b><span>no longer detected</span><span class="dc-sevs">${sevChips(t.removedBySeverity)}</span></button>
      </div>
      ${srvs.length ? `<div class="dc-servers"><span class="small muted">Servers:</span> <button type="button" class="dc-srv${state.server ? '' : ' on'}" data-dc-srv="">All</button>${srvs.map((s) => `<button type="button" class="dc-srv${state.server === s.assetId ? ' on' : ''}${s.status !== 'ok' ? ' fail' : ''}" data-dc-srv="${esc(s.assetId)}" title="${esc(s.note || `${s.host || ''}`)}">${esc(s.name)} <span class="dc-p">+${num(s.addedCount)}</span> <span class="dc-m">\u2212${num(s.removedCount)}</span>${s.status !== 'ok' ? ' <span class="dc-x">failed</span>' : ''}</button>`).join('')}</div>` : ''}
      <div class="row dc-filter"><input type="search" data-dc-q placeholder="Filter by server, CVE, component ..." value="${esc(state.q)}" aria-label="Filter">
        <select data-dc-sev aria-label="Severity"><option value="">All severities</option>${['Critical', 'High', 'Medium', 'Low'].map((k) => `<option${state.sev === k ? ' selected' : ''}>${k}</option>`).join('')}</select>
        <span class="small muted" aria-live="polite">${num(list.length)} ${state.tab === 'added' ? 'added' : 'no longer detected'}${d.truncated ? ' (list capped at 20,000 - use Export CSV per server)' : ''}</span></div>
      <div class="tbl dc-tbl"><table><thead><tr><th>Server</th><th>Severity</th><th>CVE / advisory</th><th>Component</th><th>Installed</th><th>Fixed in</th><th>${isDay ? 'Scan time' : 'Scan'}</th></tr></thead><tbody>
      ${shown.length ? shown.map((f) => `<tr><td><a href="/assets/${esc(f.assetId)}">${esc(f.asset)}</a></td>
        <td><span class="dc-sev ${SEV[f.severity] || ''}">${esc(f.severity || '-')}</span>${f.cvss != null && f.cvss !== '' ? ` <span class="small muted">${esc(Number(f.cvss).toFixed ? Number(f.cvss).toFixed(1) : f.cvss)}</span>` : ''}</td>
        <td class="nowrap">${esc(f.cve)}${f.exploited ? ' <span class="tag kev">KEV</span>' : ''}</td><td>${esc(f.component)}</td>
        <td class="mono">${esc(f.installed)}</td><td class="mono">${esc(f.fixed)}</td><td class="nowrap small">${esc(fmt(f.at))}</td></tr>`).join('')
        : `<tr><td colspan="7" class="empty">${state.q || state.sev || state.server ? 'Nothing matches the filter.' : state.tab === 'added' ? 'Nothing was added.' : 'Nothing was removed.'}</td></tr>`}
      </tbody></table></div>
      ${list.length > shown.length ? `<div class="row dc-more"><button type="button" data-dc-more>Show ${num(Math.min(PAGE, list.length - shown.length))} more</button><span class="small muted">${num(shown.length)} of ${num(list.length)} shown</span></div>` : ''}
      ${srvs.some((s) => s.note) ? `<details class="dc-notes"><summary class="small">Notes per server (${srvs.filter((s) => s.note).length})</summary><ul class="small">${srvs.filter((s) => s.note).map((s) => `<li><b>${esc(s.name)}</b>: ${esc(s.note)}</li>`).join('')}</ul></details>` : ''}`;
  }

  function csvExport() {
    const d = state.data;
    const cell = (v) => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return `"${s.replace(/"/g, '""')}"`; };
    const head = ['Change', 'Server', 'Severity', 'CVSS', 'CVE / advisory', 'Known exploited', 'Component', 'Installed', 'Fixed in', 'Recommended action', 'Title', 'Scan time'];
    const out = [head];
    for (const [k, l] of [['ADDED', d.added], ['NO LONGER DETECTED', d.removed]]) for (const f of l) {
      if ((state.server && f.assetId !== state.server) || (state.sev && f.severity !== state.sev)) continue;
      out.push([k, f.asset, f.severity, f.cvss, f.cve, f.exploited ? 'YES' : '', f.component, f.installed, f.fixed, f.action, f.title, fmt(f.at)]);
    }
    const blob = new Blob([`\ufeff${out.map((r) => r.map(cell).join(',')).join('\r\n')}\r\n`], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = d.mode === 'day' ? `vapt-changes-${d.date}.csv` : `vapt-compare-${d.fromDate}-to-${d.toDate}.csv`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }

  function onClick(ev) {
    const t = ev.target.closest('button');
    if (!t || !state) return;
    if (t.dataset.dcTab) { state.tab = t.dataset.dcTab; state.shown = PAGE; render(); }
    else if (t.dataset.dcSrv !== undefined) { state.server = t.dataset.dcSrv; state.shown = PAGE; render(); }
    else if (t.hasAttribute('data-dc-more')) { state.shown += PAGE; render(); }
    else if (t.hasAttribute('data-dc-csv')) csvExport();
    else if (t.hasAttribute('data-dc-close')) { panel().hidden = true; state = null; }
    else if (t.dataset.dcBack) open('day', t.dataset.dcBack);
    else if (t.hasAttribute('data-dc-compare')) {
      const to = panel().querySelector('[data-dc-to]').value;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(to)) { alert('Pick a date to compare with.'); return; }
      const from = state.data.mode === 'day' ? state.data.date : state.a;
      if (to === from) { alert('Pick a different day to compare with.'); return; }
      open('compare', from, to);
    }
  }
  let qTimer = null;
  function onInput(ev) {
    if (!state) return;
    if (ev.target.matches('[data-dc-q]')) {
      clearTimeout(qTimer);
      qTimer = setTimeout(() => { const pos = ev.target.selectionStart; state.q = ev.target.value; state.shown = PAGE; render(); const q = panel().querySelector('[data-dc-q]'); q.focus(); try { q.setSelectionRange(pos, pos); } catch { /* ignore */ } }, 250);
    } else if (ev.target.matches('[data-dc-sev]')) { state.sev = ev.target.value; state.shown = PAGE; render(); }
  }

  // a click on a chart day (the chart pins it first, then this runs)
  document.addEventListener('click', (ev) => {
    const g = ev.target.closest && ev.target.closest('#hc-card .hc-day');
    if (!g || !g.dataset.date) return;
    if (g.classList.contains('on')) open('day', g.dataset.date);
    else { const p = document.getElementById('dc-panel'); if (p && state && state.data.mode === 'day' && state.data.date === g.dataset.date) { p.hidden = true; state = null; } }
  });
})();
