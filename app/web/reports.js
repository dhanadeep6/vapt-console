/*
 * VC v13 Reports: v12 + professional PDF / CSV / server-wise ZIP exports (built by GET /api/reports/export).
 *  - Asset page: a "Reports" tab (summary + downloads for that asset).
 *  - Reports page (/reports): an "Export data (all assets)" card.
 * Downloads (CSV, open in Excel): findings, remediation plan, installed programs and coverage, undecided advisories,
 * end of support. Data comes from the scanner's own /api/findings and /api/assets; nothing is sent elsewhere.
 */
(function () {
  'use strict';
  const MAX = 50000;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const assetId = () => ((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").match(/^\/assets\/([A-Za-z0-9_-]+)\/?$/) || [])[1];
  const tab = () => new URLSearchParams(location.search).get('tab');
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
  const listOf = (j) => (Array.isArray(j) ? j : Array.isArray(j?.items) ? j.items : Array.isArray(j?.findings) ? j.findings : Array.isArray(j?.rows) ? j.rows : null);
  async function findings(asset) {
    const seen = new Map();
    let total = null;
    for (let page = 1; page <= 2000 && seen.size < MAX; page++) {
      const q = new URLSearchParams({ page: String(page), offset: String(seen.size), limit: '500', pageSize: '500' });
      if (asset) q.set('asset', asset);
      const j = await getJson(`/api/findings?${q}`);
      const list = listOf(j);
      if (!list) throw new Error('unexpected findings response');
      if (total === null && Number.isFinite(Number(j?.total))) total = Number(j.total);
      let added = 0;
      for (const f of list) { const k = `${f.id ?? ''}|${f.assetId ?? f.asset ?? ''}|${f.cve}|${f.component}|${f.installedVersion ?? ''}`; if (!seen.has(k)) { seen.set(k, f); added++; } }
      if (!list.length || !added || (total !== null && seen.size >= total)) break;
    }
    return [...seen.values()];
  }
  async function assets() { const j = await getJson('/api/assets'); return Array.isArray(j) ? j : j.items || j.assets || []; }
  async function asset(id) {
    const j = await getJson(`/api/assets/${encodeURIComponent(id)}`);
    const a = j.asset || j;
    const s = j.latestOk || j.latest || j.scan || {};
    return { id, name: a.name || a.host || id, scan: s, sw: s?.coverage?.software || {} };
  }

  // ---------- CSV ----------
  function csv(heads, rows) {
    const cell = (v) => { let s = String(v ?? '').replace(/\s+/g, ' ').trim(); if (/^[=+\-@]/.test(s)) s = `'${s}`; return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    return [heads, ...rows].map((r) => r.map(cell).join(',')).join('\r\n');
  }
  function download(name, heads, rows) {
    const blob = new Blob(['\ufeff' + csv(heads, rows)], { type: 'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${name.replace(/[^\w.-]+/g, '-')}-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    return rows.length;
  }
  const ref = (f) => (f.references || []).find((u) => /^https:\/\//.test(u)) || (/^CVE-/i.test(f.cve) ? `https://nvd.nist.gov/vuln/detail/${f.cve}` : '');
  const assetOf = (f, names) => f.assetName || names.get(f.assetId ?? f.asset) || f.asset || f.assetId || '';
  const SEV = { Critical: 0, High: 1, Medium: 2, Low: 3 };
  const sortF = (a, b) => String(a.priority || '').localeCompare(String(b.priority || '')) || (SEV[a.severity] ?? 9) - (SEV[b.severity] ?? 9) || (Number(b.cvss) || 0) - (Number(a.cvss) || 0);
  const R = {
    findings: (list, names) => [['Asset', 'Priority', 'Severity', 'CVSS', 'CVE / advisory', 'Known exploited', 'Component', 'Installed', 'Fixed', 'Fix action', 'Confidence', 'Detected by', 'Review', 'Link'],
      [...list].sort(sortF).map((f) => [assetOf(f, names), f.priority, f.severity, f.cvss ?? '', f.cve, f.exploited || f.kev ? 'yes' : '', f.component, f.installedVersion, f.fixedVersion, f.fixAction, f.confidence, f.detectedBy || (f.sources || []).join(' + '), f.review?.status || f.reviewStatus || f.state || 'Open', ref(f)])],
    remediation: (list, names) => {
      const g = new Map();
      for (const f of list) {
        const k = f.fixAction || '(no fix action)';
        const x = g.get(k) || { assets: new Set(), n: 0, c: 0, h: 0, kev: 0, cves: new Set() };
        x.assets.add(assetOf(f, names)); x.n++; if (f.severity === 'Critical') x.c++; if (f.severity === 'High') x.h++; if (f.exploited || f.kev) x.kev++; x.cves.add(f.cve);
        g.set(k, x);
      }
      return [['Fix action', 'Assets', 'Findings', 'Known exploited', 'Critical', 'High', 'Affected assets', 'CVEs'],
        [...g].sort((a, b) => b[1].kev - a[1].kev || b[1].c - a[1].c || b[1].n - a[1].n).map(([k, x]) => [k, x.assets.size, x.n, x.kev, x.c, x.h, [...x.assets].join('; '), [...x.cves].join(' ')])];
    },
    coverage: (list) => [['Asset', 'Program', 'Installed', 'Publisher', 'Identified as', 'Assessment', 'Decided', 'Undecided', 'End of support', 'Reason'],
      list.flatMap(({ name, sw }) => (sw.items || []).map((x) => [name, x.name, x.installedVersion, x.publisher, x.identity?.label || '', x.category || x.status, x.comparedAdvisories ?? '', x.skippedRanges ?? '', x.eol?.ended ? `${x.eol.label}${x.eol.date ? ` (${x.eol.date})` : ''}` : '', x.reason]))],
    undecided: (list) => [['Asset', 'Program', 'CVE', 'Sources', 'Gap', 'Record', 'Reason'],
      list.flatMap(({ name, sw }) => (sw.skippedRanges || []).map((x) => [name, x.program, x.cve, x.source, x.gap, x.criteria, x.reason]))],
    eol: (list) => [['Asset', 'Program', 'Installed', 'Release', 'Support ended', 'Latest release of that line'],
      list.flatMap(({ name, sw }) => (sw.eolRows || []).map((x) => [name, x.program, x.installedVersion, x.release, x.date || 'yes', x.latest || '']))],
  };
  const LABEL = {
    findings: ['Findings', 'Every finding with severity, fix, confidence and link.'],
    remediation: ['Remediation plan', 'One row per fix action: how many findings and assets it resolves.'],
    coverage: ['Installed programs and coverage', 'Every installed program, how it was identified and assessed.'],
    undecided: ['Undecided advisories', 'Records that could not be decided, with the reason.'],
    eol: ['End of support', 'Installed software that no longer receives security updates.'],
  };

  function buttons(scope) {
    return `<div class="rp-grid">${Object.entries(LABEL).map(([k, [t, d]]) => `<div class="rp-item"><b>${esc(t)}</b><span class="small muted">${esc(d)}</span><button type="button" class="btn" data-rp="${k}" data-scope="${esc(scope)}">Download CSV</button></div>`).join('')}</div><p class="small muted rp-status" aria-live="polite"></p>`;
  }
  async function run(btn) {
    const kind = btn.dataset.rp, scope = btn.dataset.scope;
    const status = btn.closest('.card').querySelector('.rp-status');
    btn.disabled = true;
    status.textContent = `Preparing ${LABEL[kind][0].toLowerCase()}...`;
    try {
      const all = scope === '*' ? await assets() : [{ id: scope }];
      const names = new Map(all.map((a) => [a.id, a.name || a.host || a.id]));
      let heads, rows, label;
      if (kind === 'findings' || kind === 'remediation') {
        const list = await findings(scope === '*' ? null : scope);
        if (scope !== '*') { const a = await asset(scope); names.set(scope, a.name); for (const f of list) f.assetName = f.assetName || a.name; }
        [heads, rows] = R[kind](list, names);
        label = scope === '*' ? 'all-assets' : names.get(scope);
      } else {
        const loaded = [];
        for (let i = 0; i < all.length; i++) { status.textContent = `Reading asset ${i + 1} of ${all.length}...`; try { loaded.push(await asset(all[i].id)); } catch { /* skip */ } }
        [heads, rows] = R[kind](loaded);
        label = scope === '*' ? 'all-assets' : loaded[0]?.name || scope;
      }
      const n = download(`${label}-${kind}`, heads, rows);
      status.textContent = `${LABEL[kind][0]}: ${n} rows downloaded.`;
    } catch (e) { status.textContent = `Could not prepare the report: ${e.message}`; }
    finally { btn.disabled = false; }
  }
  document.addEventListener('click', (e) => { const b = e.target.closest('[data-rp]'); if (b) run(b); });

  // ---------- asset Reports tab ----------
  function addTabLink() {
    const id = assetId();
    const tabs = id && document.querySelector('#content .tabs');
    if (!tabs || tabs.querySelector('[data-rp-tab]')) return;
    const a = document.createElement('a');
    a.href = `/assets/${encodeURIComponent(id)}?tab=reports`;
    a.textContent = 'Reports';
    a.dataset.rpTab = '1';
    a.dataset.feature = 'reports'; // VC_ADMIN_V30
    const before = [...tabs.querySelectorAll('a')].find((x) => /tab=history/.test(x.getAttribute('href') || ''));
    tabs.insertBefore(a, before || null);
    if (tab() === 'reports') { tabs.querySelectorAll('a').forEach((x) => x.classList.remove('active')); a.classList.add('active'); a.setAttribute('aria-current', 'page'); }
  }
  let busy = false;
  async function showAssetReports() {
    const id = assetId();
    const content = document.getElementById('content');
    const tabs = content && content.querySelector('.tabs');
    if (!id || tab() !== 'reports' || !tabs || content.querySelector('[data-rp-view]') || busy) return;
    busy = true;
    try {
      let n = tabs.nextSibling;
      while (n) { const next = n.nextSibling; n.remove(); n = next; }
      const view = document.createElement('div');
      view.dataset.rpView = '1';
      view.innerHTML = `<section class="card"><div class="row between"><h2>Summary</h2></div><div class="rp-summary"><p class="muted">Loading...</p></div></section>`
        + `<section class="card"><div class="row between"><h2>Download reports</h2></div><p class="section-note">CSV files open in Excel. They contain this asset's latest results.</p>${buttons(id)}</section>`;
      tabs.after(view);
      const printable = [...document.querySelectorAll('a, button')].find((x) => /^\s*Printable report\s*$/i.test(x.textContent));
      if (printable && printable.getAttribute('href')) {
        const p = document.createElement('p');
        p.innerHTML = `<a class="btn" href="${esc(printable.getAttribute('href'))}" target="_blank" rel="noopener">Open the printable report</a>`;
        view.querySelector('.rp-status').before(p);
      }
      const [a, list] = await Promise.all([asset(id), findings(id)]);
      const c = { Critical: 0, High: 0, Medium: 0, Low: 0 };
      let kev = 0;
      for (const f of list) { if (f.severity in c) c[f.severity]++; if (f.exploited || f.kev) kev++; }
      const sw = a.sw;
      const items = sw.items || [];
      const stat = (v, l, cls = '') => `<div class="kpi ${cls}"><b>${esc(v)}</b><span>${esc(l)}</span></div>`;
      view.querySelector('.rp-summary').innerHTML = `<div class="kpis">${stat(list.length, 'findings')}${stat(kev, 'known exploited', kev ? 'crit' : '')}${stat(c.Critical, 'critical', c.Critical ? 'crit' : '')}${stat(c.High, 'high', c.High ? 'high' : '')}${stat(c.Medium, 'medium')}${stat(c.Low, 'low')}</div>`
        + `<div class="kpis">${stat(items.length, 'installed programs')}${stat(`${sw.assessedPercent ?? '-'}%`, 'programs assessed')}${stat((sw.eolRows || []).length, 'past end of support', (sw.eolRows || []).length ? 'warn' : '')}${stat((sw.skippedRanges || []).length, 'undecided advisories')}</div>`
        + `<p class="small muted">Asset: ${esc(a.name)}${a.scan?.finishedAt || a.scan?.at ? ` - last scan ${esc(new Date(a.scan.finishedAt || a.scan.at).toLocaleString())}` : ''}</p>`;
    } catch (e) {
      const s = document.querySelector('[data-rp-view] .rp-summary');
      if (s) s.innerHTML = `<p class="muted">Summary not available (${esc(e.message)}). Downloads may still work.</p>`;
    } finally { busy = false; }
  }
  // ---------- Reports page ----------
  function showGlobal() {
    if (!/^\/reports\/?$/.test((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/"))) return;
    const content = document.getElementById('content');
    if (!content || content.querySelector('[data-rp-global]') || !content.firstElementChild) return;
    const sec = document.createElement('section');
    sec.className = 'card';
    sec.dataset.rpGlobal = '1';
    sec.innerHTML = `<div class="row between"><h2>Export data (all assets)</h2></div><p class="section-note">CSV files open in Excel. Each file covers every asset's latest results.</p>${buttons('*')}`;
    content.prepend(sec);
  }
  // ---------- v13: professional reports (PDF / CSV / server-wise ZIP), built by the server ----------
  const FMT = {
    pdf: ['Detailed PDF', 'Professional PDF with every detail: server details, executive summary, remediation plan, every finding with full details, configuration checks, coverage, inventory, history and notes.'],
    csv: ['CSV datasets', 'Every dataset as a separate CSV file (open in Excel): findings, remediation, checks, coverage, undecided, conflicts, end of support, inventory, history, changes, notes.'],
    both: ['PDF + CSV', 'Both the detailed PDF and all CSV datasets.'],
  };
  async function fetchFile(url) {
    const h = headers(); h.Accept = '*/*';
    const r = await fetch(url, { headers: h, credentials: 'same-origin' });
    if (!r.ok) {
      let m = `HTTP ${r.status}`;
      try { const j = await r.json(); if (j && j.error) m = j.error; } catch { /* not JSON */ }
      if (r.status === 401) m = 'API token required - open Settings and enter it';
      throw new Error(m);
    }
    const blob = await r.blob();
    const name = ((r.headers.get('content-disposition') || '').match(/filename="([^"]+)"/) || [])[1] || 'vulnerability-report';
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 15000);
    return { name, size: blob.size };
  }
  const sizeText = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
  async function generate(btn, status, assetsParam, format) {
    if (btn.disabled) return;
    const group = btn.closest('[data-rpx-actions]') || btn.parentElement;
    const all = [...group.querySelectorAll('button')];
    all.forEach((b) => { b.disabled = true; });
    const t0 = Date.now();
    const tick = () => { status.textContent = `Generating the report on the server... ${Math.round((Date.now() - t0) / 1000)} s (large reports can take a minute; keep this page open)`; };
    tick();
    const timer = setInterval(tick, 1000);
    status.classList.remove('rpx-err', 'rpx-ok');
    try {
      const f = await fetchFile(`/api/reports/export?assets=${encodeURIComponent(assetsParam)}&format=${encodeURIComponent(format)}`);
      status.textContent = `Downloaded ${f.name} (${sizeText(f.size)}) in ${Math.round((Date.now() - t0) / 1000)} s.`;
      status.classList.add('rpx-ok');
    } catch (e) {
      status.textContent = `Could not generate the report: ${e.message}`;
      status.classList.add('rpx-err');
    } finally {
      clearInterval(timer);
      all.forEach((b) => { b.disabled = false; });
      const sec = btn.closest('[data-rp-pro]');
      if (sec) proRefresh(sec);
    }
  }

  function proCard() {
    const sec = document.createElement('section');
    sec.className = 'card';
    sec.dataset.rpPro = '1';
    sec.innerHTML = `<div class="row between"><h2>Professional reports (PDF / CSV)</h2></div>
      <p class="section-note">Complete, presentation-ready reports from each server's latest successful scan. Generated on this computer - nothing is sent anywhere. Credentials, usernames, key paths and API tokens are never included. Reports contain internal details - share according to policy.</p>
      <div class="rpx-grid" data-no-enhance>
        <fieldset class="rpx-box"><legend>1. Servers</legend>
          <label class="rpx-opt"><input type="radio" name="rpx-scope" value="all" checked> <span><b>All servers</b> <span class="muted small" data-rpx-count></span></span></label>
          <label class="rpx-opt"><input type="radio" name="rpx-scope" value="sel"> <span><b>Selected servers</b> <span class="muted small" data-rpx-selcount></span></span></label>
          <div class="rpx-picker" data-rpx-picker hidden>
            <div class="rpx-tools"><input type="search" data-rpx-filter placeholder="Filter servers..." aria-label="Filter servers"><button type="button" class="tt-btn" data-rpx-selall>Select all</button><button type="button" class="tt-btn" data-rpx-selnone>Clear</button></div>
            <div class="rpx-list" data-rpx-list><p class="muted small">Loading servers...</p></div>
          </div>
        </fieldset>
        <fieldset class="rpx-box"><legend>2. Format</legend>
          ${Object.entries(FMT).map(([k, [t, d]], i) => `<label class="rpx-opt"><input type="radio" name="rpx-format" value="${k}"${i === 0 ? ' checked' : ''}> <span><b>${esc(t)}</b><span class="small muted rpx-desc">${esc(d)}</span></span></label>`).join('')}
        </fieldset>
        <div class="rpx-box rpx-out"><div class="rpx-legend">3. You will get</div>
          <ul class="rpx-what small" data-rpx-what></ul>
          <div class="row" data-rpx-actions><button type="button" class="primary" data-rpx-go>Generate report</button></div>
          <p class="small rpx-status" aria-live="polite"></p>
        </div>
      </div>`;
    return sec;
  }
  function proState(sec) {
    const scope = sec.querySelector('input[name="rpx-scope"]:checked').value;
    const format = sec.querySelector('input[name="rpx-format"]:checked').value;
    const ids = scope === 'all' ? null : [...sec.querySelectorAll('[data-rpx-list] input[type=checkbox]:checked')].map((c) => c.value);
    const total = Number(sec.dataset.total || 0);
    return { scope, format, ids, n: scope === 'all' ? total : ids.length };
  }
  function proRefresh(sec) {
    const st = proState(sec);
    sec.querySelector('[data-rpx-picker]').hidden = st.scope !== 'sel';
    sec.querySelector('[data-rpx-selcount]').textContent = st.scope === 'sel' ? `(${st.ids.length} selected)` : '';
    const w = [];
    if (!st.n) w.push(st.scope === 'all' && !sec.dataset.total ? 'Loading servers...' : 'Select at least one server.');
    else if (st.n === 1 && st.format === 'pdf') w.push('One detailed PDF file for the server.');
    else if (st.n === 1) w.push(`A ZIP file with ${st.format === 'both' ? 'the detailed PDF and ' : ''}all CSV datasets for the server.`, 'Export_Summary.txt (what is included, scan status).');
    else {
      w.push(`A ZIP file covering ${st.n} servers:`);
      if (st.format !== 'csv') w.push('All_Servers_Complete_Report.pdf - every server\'s complete details in ONE PDF (contents page, portfolio summary, bookmarks).');
      if (st.format !== 'pdf') w.push('All_Servers_CSV - every dataset for all servers together (first column = Server).');
      w.push(`Servers\\<server>\\ - one folder per server with ${st.format === 'csv' ? 'its CSV datasets' : st.format === 'pdf' ? 'its detailed PDF' : 'its detailed PDF and CSV datasets'}.`);
      w.push('Export_Summary.txt - what is included and each server\'s scan status.');
    }
    sec.querySelector('[data-rpx-what]').innerHTML = w.map((x) => `<li>${esc(x)}</li>`).join('');
    const go = sec.querySelector('[data-rpx-go]');
    if (!/^Generating/.test(sec.querySelector('.rpx-status').textContent)) go.disabled = !st.n;
  }
  let proBusy = false;
  async function showPro() {
    if (!/^\/reports\/?$/.test((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/")) || proBusy) return;
    const content = document.getElementById('content');
    if (!content || content.querySelector('[data-rp-pro]') || !content.firstElementChild) return;
    proBusy = true;
    const sec = proCard();
    content.prepend(sec);
    sec.addEventListener('change', () => proRefresh(sec));
    sec.querySelector('[data-rpx-filter]').addEventListener('input', (e) => {
      const q = e.target.value.trim().toLowerCase();
      sec.querySelectorAll('[data-rpx-list] label').forEach((l) => { l.hidden = !!q && !l.textContent.toLowerCase().includes(q); });
    });
    sec.querySelector('[data-rpx-selall]').addEventListener('click', () => { sec.querySelectorAll('[data-rpx-list] label:not([hidden]) input').forEach((c) => { c.checked = true; }); proRefresh(sec); });
    sec.querySelector('[data-rpx-selnone]').addEventListener('click', () => { sec.querySelectorAll('[data-rpx-list] input').forEach((c) => { c.checked = false; }); proRefresh(sec); });
    sec.querySelector('[data-rpx-go]').addEventListener('click', (e) => {
      const st = proState(sec);
      if (!st.n) return;
      generate(e.currentTarget, sec.querySelector('.rpx-status'), st.scope === 'all' ? 'all' : st.ids.join(','), st.format);
    });
    proRefresh(sec);
    try {
      const list = await assets();
      sec.dataset.total = String(list.length);
      sec.querySelector('[data-rpx-count]').textContent = `(${list.length})`;
      const statusOf = (a) => (a.last?.status === 'ok' ? `last scan OK${a.last.summary ? ` - ${a.last.summary.total ?? 0} findings` : ''}` : a.last?.status ? `last attempt: ${a.last.status}` : 'never scanned');
      sec.querySelector('[data-rpx-list]').innerHTML = list.length
        ? list.map((a) => `<label class="rpx-item"><input type="checkbox" value="${esc(a.id)}"> <span><b>${esc(a.name)}</b> <span class="muted">${esc(a.host)} - ${esc(a.os)}</span><span class="small muted rpx-desc">${esc(statusOf(a))}</span></span></label>`).join('')
        : '<p class="muted small">No servers yet - add them on the Assets page.</p>';
    } catch (e) {
      sec.dataset.total = sec.dataset.total || '0';
      sec.querySelector('[data-rpx-list]').innerHTML = `<p class="muted small">Could not load the server list (${esc(e.message)}).</p>`;
    } finally { proRefresh(sec); proBusy = false; }
  }
  function assetProCard(id) {
    const sec = document.createElement('section');
    sec.className = 'card';
    sec.dataset.rpxAsset = '1';
    sec.innerHTML = `<div class="row between"><h2>Full report</h2></div>
      <p class="section-note">Professional report with every detail of this server's latest successful scan. Generated on this computer; credentials are never included.</p>
      <div class="row" data-rpx-actions>
        <button type="button" class="primary" data-rpx-one="pdf">Download PDF report</button>
        <button type="button" data-rpx-one="csv">CSV datasets (ZIP)</button>
        <button type="button" data-rpx-one="both">PDF + CSV (ZIP)</button>
      </div>
      <p class="small rpx-status" aria-live="polite"></p>`;
    sec.querySelectorAll('[data-rpx-one]').forEach((b) => b.addEventListener('click', () => generate(b, sec.querySelector('.rpx-status'), id, b.dataset.rpxOne)));
    return sec;
  }
  function showAssetPro() {
    const id = assetId();
    const view = id && tab() === 'reports' && document.querySelector('#content [data-rp-view]');
    if (!view || view.querySelector('[data-rpx-asset]')) return;
    const first = view.querySelector('section.card');
    if (first) first.after(assetProCard(id)); else view.prepend(assetProCard(id));
  }

  function runAll() { addTabLink(); showAssetReports(); showGlobal(); showPro(); showAssetPro(); }
  let pending = false;
  const schedule = () => { if (pending) return; pending = true; setTimeout(() => { pending = false; runAll(); }, 30); };
  const start = () => { runAll(); new MutationObserver(schedule).observe(document.getElementById('content') || document.body, { childList: true, subtree: true }); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
