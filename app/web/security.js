/* VC VAPT update 54 - Security audit card on the Admin page (VC_V54_AUDIT).
   - Run the read-only data exposure audit of this console server, see findings with fixes, history, downloads.
   - "Check this browser": cache / storage / cookie check of the administrator's own browser, run in the page.
   - Side menu: "Security audit" link under System for administrators.
   No inline styles or scripts (page CSP); styles in security.css. */
(() => {
  'use strict';
  if (window.__vcV54) return;
  window.__vcV54 = true;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const token = () => { try { return sessionStorage.getItem('vc-token') || ''; } catch { return ''; } };
  const fmt = (s) => { if (!s) return '-'; const d = new Date(s); return Number.isNaN(d.getTime()) ? String(s) : d.toLocaleString(); };
  const pathNow = () => (location.pathname.replace(/^\/vapt(?=\/|$)/, '') || '/').replace(/\/+$/, '') || '/';
  const LV = { FAIL: 'Fail', WARN: 'Warn', PASS: 'OK', INFO: 'Info' };
  async function api(url, opts = {}) {
    const r = await fetch(url, { method: opts.method || 'GET', credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'x-api-token': token() }, body: opts.body ? JSON.stringify(opts.body) : undefined });
    if (opts.raw) { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.blob(); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j;
  }
  const toast = (m) => { const t = document.getElementById('toast'); if (!t) return; const d = document.createElement('div'); d.textContent = m; t.appendChild(d); setTimeout(() => d.remove(), 6000); };

  if (!document.querySelector('link[data-v54]')) {
    const l = document.createElement('link'); l.rel = 'stylesheet'; l.href = '/static/security.css?v=54'; l.dataset.v54 = '1'; document.head.appendChild(l);
  }

  // ------------------------------------------------------------------ side menu link
  async function navLink() {
    let me = null;
    try { me = await window.__vcMe; } catch { me = null; }
    if (!me || me.role !== 'admin' || $('nav a[data-v54-nav]')) return;
    const adm = $('nav a[data-nav="admin"]');
    if (!adm) return;
    const a = document.createElement('a');
    a.href = '/admin#v54-audit'; a.dataset.v54Nav = '1'; a.textContent = 'Security audit';
    adm.after(a);
    if (pathNow() === '/admin' && location.hash === '#v54-audit') { adm.classList.remove('active'); a.classList.add('active'); }
    a.addEventListener('click', (ev) => { if (pathNow() === '/admin') { ev.preventDefault(); history.replaceState(null, '', '#v54-audit'); $('#v54-audit')?.scrollIntoView({ behavior: 'smooth', block: 'start' }); } });
  }

  // ------------------------------------------------------------------ browser check (runs in this page)
  async function browserCheck() {
    const rows = [];
    const add = (level, check, result, fix = '') => rows.push({ level, check, result, fix });
    for (const [name, st] of [['localStorage', localStorage], ['sessionStorage', sessionStorage]]) {
      const keys = Object.keys(st);
      if (!keys.length) add('PASS', name, 'empty');
      for (const k of keys) {
        const v = st.getItem(k) || '';
        const secret = /token|session|auth|pass|secret|key|jwt/i.test(k) || /^[A-Za-z0-9_\-.]{24,}$/.test(v);
        const data = /"(cve|host|asset|findings|items)"/i.test(v);
        add(secret ? (name === 'localStorage' ? 'FAIL' : 'WARN') : data ? 'WARN' : 'INFO', `${name}: ${k}`, `${v.length} characters${secret ? ' - looks like a token / credential' : data ? ' - contains scan data' : ''}`,
          secret ? (name === 'localStorage' ? 'localStorage survives closing the browser - keep tokens in an HttpOnly cookie, or sessionStorage cleared on sign-out.' : 'Cleared when the tab closes. Make sure Sign out also removes it.') : data ? 'Do not keep scan data in browser storage.' : '');
      }
    }
    const ck = document.cookie ? document.cookie.split(';').map((c) => c.trim().split('=')[0]) : [];
    if (!ck.length) add('PASS', 'Cookies readable by scripts', 'none - the session cookie is HttpOnly');
    for (const n of ck) { const s = /sess|auth|token|sid/i.test(n); add(s ? 'FAIL' : 'INFO', `Cookie readable by scripts: ${n}`, s ? 'session cookie is NOT HttpOnly' : 'not a session cookie', s ? 'Set HttpOnly on the session cookie.' : ''); }
    try { const c = await caches.keys(); add(c.length ? 'WARN' : 'PASS', 'Cache Storage (offline copies)', c.length ? c.join(', ') : 'empty'); } catch { add('INFO', 'Cache Storage', 'not available on this page'); }
    try { const sw = await navigator.serviceWorker.getRegistrations(); add(sw.length ? 'WARN' : 'PASS', 'Service workers', sw.length ? sw.map((r) => r.scope).join(', ') : 'none'); } catch { add('INFO', 'Service workers', 'not available'); }
    for (const p of ['/api/me', '/api/assets', '/api/findings?limit=1']) {
      try {
        const r = await fetch(p, { credentials: 'same-origin', cache: 'no-store', headers: token() ? { 'x-api-token': token() } : {} });
        const cc = r.headers.get('cache-control') || '';
        if (r.status === 401 || r.status === 403) { add('INFO', `Disk cache of ${p.replace('/vapt', '')}`, `HTTP ${r.status} - not signed in, no data returned`); continue; }
        add(/no-store/i.test(cc) ? 'PASS' : 'WARN', `Disk cache of ${p.replace('/vapt', '')}`, `HTTP ${r.status}, Cache-Control: "${cc || 'none'}"`, /no-store/i.test(cc) ? '' : 'The browser may keep this JSON (host names, findings) in its disk cache after sign-out. Send Cache-Control: no-store on /api answers (console and IIS).');
      } catch (e) { add('INFO', p, e.message); }
    }
    const urls = [location.href, ...performance.getEntriesByType('resource').map((e) => e.name)];
    const leak = urls.filter((u) => /[?&](token|key|password|pwd|session|sid|auth)=/i.test(u));
    add(leak.length ? 'FAIL' : 'PASS', 'Tokens in addresses', leak.length ? `${leak.length} address(es) carry a token in the query string` : 'none', leak.length ? 'Send tokens in headers, never in the URL (it ends up in history and logs).' : '');
    add(location.protocol === 'https:' ? 'PASS' : 'FAIL', 'Page protocol', location.protocol, location.protocol === 'https:' ? '' : 'Open the console only over https.');
    return rows;
  }

  // ------------------------------------------------------------------ card
  let state = null, current = null, timer = null, filter = { lv: '', area: '', q: '' };
  const kpis = (s) => ['FAIL', 'WARN', 'PASS', 'INFO'].map((k) => `<div class="v54-kpi v54-${k}"><b>${s ? s[k] : 0}</b>${LV[k]}</div>`).join('');
  const tag = (lv) => `<span class="v54-tag v54-${esc(lv)}">${esc(LV[lv] || lv)}</span>`;

  function drawFindings(sec) {
    const f = (current && current.findings) || [];
    const q = filter.q.toLowerCase();
    const rows = f.filter((x) => (!filter.lv || x.level === filter.lv) && (!filter.area || x.area === filter.area) && (!q || `${x.area} ${x.what} ${x.evidence} ${x.fix}`.toLowerCase().includes(q)));
    $('.v54-findings', sec).innerHTML = rows.length
      ? `<div class="tbl" data-no-enhance><table><thead><tr><th>Level</th><th>Area</th><th>Finding and how to fix</th></tr></thead><tbody>${rows.map((x) => `<tr><td>${tag(x.level)}</td><td class="small">${esc(x.area)}</td><td><b>${esc(x.what)}</b>${x.evidence ? `<div class="v54-ev">${esc(x.evidence)}</div>` : ''}${x.fix ? `<div class="v54-fix"><b>Fix:</b> ${esc(x.fix)}</div>` : ''}</td></tr>`).join('')}</tbody></table></div>`
      : `<p class="muted small">${f.length ? 'No findings match the filter.' : current && current.status === 'running' ? 'The audit is running - findings appear when it finishes (usually 1-5 minutes).' : 'No findings.'}</p>`;
  }
  function drawRun(sec) {
    const r = current, box = $('.v54-run', sec);
    if (!r) { box.hidden = true; return; }
    box.hidden = false;
    $('.v54-run-title', sec).textContent = `Report of ${fmt(r.startedAt)}${r.status === 'running' ? ' (running)' : ''}${r.by ? ` - started by ${r.by}` : ''}`;
    $('.v54-kpis', sec).innerHTML = r.summary ? kpis(r.summary) : r.status === 'error' ? `<div class="banner warn">${esc(r.error || 'The audit failed - see the log.')}</div>` : '<p class="muted small">Running&hellip;</p>';
    $('.v54-dl', sec).innerHTML = r.report ? ['txt', 'csv', 'json'].map((x) => `<button type="button" class="link" data-v54-dl="${x}">${x.toUpperCase()}</button>`).join(' ') : '';
    const has = !!(r.findings && r.findings.length);
    $('.v54-filter', sec).hidden = !has;
    const areas = [...new Set((r.findings || []).map((x) => x.area))].sort();
    $('.v54-area', sec).innerHTML = `<option value="">All areas</option>${areas.map((a) => `<option${a === filter.area ? ' selected' : ''}>${esc(a)}</option>`).join('')}`;
    $('.v54-log', sec).textContent = (r.log || []).join('\n') || '-';
    drawFindings(sec);
  }
  function drawHistory(sec) {
    const runs = (state && state.runs) || [];
    $('.v54-history', sec).innerHTML = runs.length
      ? `<div class="tbl" data-no-enhance><table><thead><tr><th>Started</th><th>By</th><th>Status</th><th>Fail</th><th>Warn</th><th>OK</th><th></th></tr></thead><tbody>${runs.map((x) => `<tr${current && current.id === x.id ? ' class="v54-cur"' : ''}><td>${esc(fmt(x.startedAt))}</td><td>${esc(x.by || '')}</td>
          <td>${x.status === 'done' ? tag('PASS').replace('OK', 'done') : x.status === 'running' ? '<span class="v54-tag v54-INFO">running</span>' : `<span class="v54-tag v54-FAIL">${esc(x.status)}</span>`}</td>
          <td>${x.summary ? `<span class="v54-tag v54-${x.summary.FAIL ? 'FAIL' : 'PASS'}">${x.summary.FAIL}</span>` : ''}</td><td>${x.summary ? `<span class="v54-tag v54-${x.summary.WARN ? 'WARN' : 'PASS'}">${x.summary.WARN}</span>` : ''}</td><td>${x.summary ? x.summary.PASS : ''}</td>
          <td><button type="button" class="link" data-v54-open="${esc(x.id)}">Open</button></td></tr>`).join('')}</tbody></table></div>`
      : '<p class="muted small">No audits yet. Click <b>Run audit</b>.</p>';
  }
  function drawSettings(sec) {
    const s = state.settings;
    const f = $('.v54-settings', sec);
    f.frontendUrl.value = s.frontendUrl || ''; f.frontendPath.value = s.frontendPath || ''; f.migration.value = s.migration || ''; f.ports.value = (s.ports || []).join(', ');
  }
  async function load(sec, openLatest) {
    try {
      state = await api('/api/admin/security-audit');
      drawSettings(sec); drawHistory(sec);
      const runBtn = $('[data-v54-run]', sec);
      runBtn.disabled = !!state.running; runBtn.textContent = state.running ? 'Audit running...' : 'Run audit';
      const id = state.running || (openLatest && state.runs[0] && state.runs[0].id);
      if (id && (!current || current.id !== id || current.status === 'running')) await openRun(sec, id);
    } catch (e) { $('.v54-history', sec).innerHTML = `<div class="banner warn">${esc(e.message)}</div>`; }
  }
  async function openRun(sec, id) {
    clearTimeout(timer);
    try {
      current = await api(`/api/admin/security-audit/runs/${encodeURIComponent(id)}`);
      drawRun(sec); drawHistory(sec);
      if (current.status === 'running') timer = setTimeout(() => openRun(sec, id), 3000);
      else if (state && state.running === id) load(sec, false);
    } catch (e) { toast(e.message); }
  }
  async function onClick(ev, sec) {
    const b = ev.target.closest('button');
    if (!b) return;
    if (b.hasAttribute('data-v54-run')) {
      b.disabled = true;
      try { const r = await api('/api/admin/security-audit/run', { method: 'POST', body: {} }); toast('Security audit started'); filter = { lv: '', area: '', q: '' }; $('.v54-q', sec).value = ''; await load(sec, false); await openRun(sec, r.id); }
      catch (e) { toast(e.message); b.disabled = false; }
    } else if (b.dataset.v54Open) { filter = { lv: '', area: '', q: '' }; $('.v54-q', sec).value = ''; $$('[data-v54-lv]', sec).forEach((x) => x.classList.toggle('on', !x.dataset.v54Lv)); await openRun(sec, b.dataset.v54Open); $('.v54-run', sec).scrollIntoView({ behavior: 'smooth', block: 'start' }); }
    else if (b.dataset.v54Lv !== undefined) { filter.lv = b.dataset.v54Lv; $$('[data-v54-lv]', sec).forEach((x) => x.classList.toggle('on', x === b)); drawFindings(sec); }
    else if (b.dataset.v54Dl && current) {
      try {
        const blob = await api(`/api/admin/security-audit/runs/${encodeURIComponent(current.id)}/file?fmt=${b.dataset.v54Dl}`, { raw: true });
        const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `vapt-security-audit-${current.id}.${b.dataset.v54Dl}`;
        document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
      } catch (e) { toast(e.message); }
    } else if (b.hasAttribute('data-v54-browser')) {
      b.disabled = true;
      const rows = await browserCheck();
      const n = (l) => rows.filter((r) => r.level === l).length;
      $('.v54-browser', sec).innerHTML = `<div class="v54-kpis">${kpis({ FAIL: n('FAIL'), WARN: n('WARN'), PASS: n('PASS'), INFO: n('INFO') })}</div>
        <div class="tbl" data-no-enhance><table><thead><tr><th>Level</th><th>Check</th><th>Result and how to fix</th></tr></thead><tbody>${rows.map((r) => `<tr><td>${tag(r.level)}</td><td>${esc(r.check)}</td><td>${esc(r.result)}${r.fix ? `<div class="v54-fix"><b>Fix:</b> ${esc(r.fix)}</div>` : ''}</td></tr>`).join('')}</tbody></table></div>
        <p class="muted small">Checked this browser only. After <b>Sign out</b>, press Back: the pages must not show data again; if they do, the API answers are cached.</p>`;
      b.disabled = false;
    } else if (b.hasAttribute('data-v54-refresh')) load(sec, false);
  }
  async function card() {
    if (pathNow() !== '/admin') return;
    let me = null;
    try { me = await window.__vcMe; } catch { me = null; }
    if (!me || me.role !== 'admin') return;
    const mount = () => {
      const anchor = document.getElementById('v53-card') || document.getElementById('adm-feat');
      if (!anchor || document.getElementById('v54-audit')) return;
      const sec = document.createElement('section');
      sec.className = 'card v54-card'; sec.id = 'v54-audit';
      sec.innerHTML = `<div class="row between"><h2>Security audit - data exposure</h2><div class="row"><button type="button" data-v54-refresh>Refresh</button><button type="button" class="primary" data-v54-run>Run audit</button></div></div>
        <p class="small muted">Read-only check of this console server: which ports are open to the network, what can be read <b>without signing in</b> (API data, .env, database, logs, path tricks like ..%2f), who can read or change secret files and old .env / database copies, passwords written in logs and scripts, network shares, sign-in / SQL / e-mail encryption and the security headers the browser gets. Every problem comes with the fix. Nothing is changed and no secret value is stored in the report.</p>
        <details class="v54-set"><summary>Options (IIS frontend, backup folder, extra ports)</summary>
          <form class="v54-settings" novalidate>
            <label class="f">IIS frontend address (optional)<input name="frontendUrl" placeholder="https://console.example.org" maxlength="200" autocomplete="off"></label>
            <label class="f">IIS frontend folder (optional)<input name="frontendPath" placeholder="\\\\SERVER01\\D$\\sites\\vapt" maxlength="250" autocomplete="off"></label>
            <label class="f">Backup / migration folder<input name="migration" placeholder="D:\\VAPT-migration" maxlength="250" autocomplete="off"></label>
            <label class="f">Extra ports to test (optional)<input name="ports" placeholder="8790, 8795" maxlength="120" autocomplete="off"></label>
            <div class="v54-end"><button type="submit" class="primary">Save options</button></div>
          </form></details>
        <div class="v54-run" hidden>
          <div class="row between"><h3 class="v54-run-title">Report</h3><span class="v54-dl"></span></div>
          <div class="v54-kpis"></div>
          <div class="row wrap v54-filter" hidden>
            <div class="ag-seg" role="group" aria-label="Level"><button type="button" data-v54-lv="" class="on">All</button><button type="button" data-v54-lv="FAIL">Fail</button><button type="button" data-v54-lv="WARN">Warn</button><button type="button" data-v54-lv="PASS">OK</button><button type="button" data-v54-lv="INFO">Info</button></div>
            <label class="f">Area<select class="v54-area"></select></label>
            <label class="f v54-grow">Search<input type="search" class="v54-q" placeholder="port, file, header, fix..." maxlength="80"></label>
          </div>
          <div class="v54-findings"></div>
          <details><summary class="small">Run log</summary><div class="log v54-log"></div></details>
        </div>
        <h3>History</h3><div class="v54-history"><p class="muted small">Loading&hellip;</p></div>
        <h3>This browser - cache, storage and cookies</h3>
        <p class="small muted">Checks what this browser keeps from the console: tokens in local / session storage, cookies readable by scripts, offline caches, whether API answers (host names, findings) may be written to the disk cache, tokens in addresses.</p>
        <button type="button" data-v54-browser>Check this browser</button><div class="v54-browser"></div>`;
      anchor.after(sec);
      sec.addEventListener('click', (ev) => onClick(ev, sec));
      $('.v54-area', sec).addEventListener('change', (e) => { filter.area = e.target.value; drawFindings(sec); });
      $('.v54-q', sec).addEventListener('input', (e) => { filter.q = e.target.value.trim(); drawFindings(sec); });
      $('.v54-settings', sec).addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const f = ev.target;
        try { await api('/api/admin/security-audit/settings', { method: 'PUT', body: { frontendUrl: f.frontendUrl.value, frontendPath: f.frontendPath.value, migration: f.migration.value, ports: f.ports.value } }); toast('Options saved - used by the next audit'); }
        catch (e) { toast(e.message); }
      });
      load(sec, true);
      if (location.hash === '#v54-audit') setTimeout(() => sec.scrollIntoView({ behavior: 'smooth', block: 'start' }), 400);
    };
    mount();
    const c = document.getElementById('content');
    if (c) new MutationObserver(mount).observe(c, { childList: true, subtree: true });
  }

  const start = () => { navLink(); card(); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
