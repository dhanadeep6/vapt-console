/* VC VAPT update 33 - "Regional advisories" section inside Settings > Vulnerability feeds (VC_REGIONAL_FEEDS_V33).
   Self-contained: finds the "Vulnerability feeds" card on /settings and adds its own section with its own Save
   button, so it does not depend on how the Settings page is built. Data: GET/PUT /api/feeds/regional-config. */
(() => {
  'use strict';
  if (window.__vcRegionalSettings) return;
  window.__vcRegionalSettings = true;
  if (((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '') || '/') !== '/settings') return;
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const token = () => { try { return sessionStorage.getItem('vc-token') || ''; } catch { return ''; } };
  async function call(url, opts = {}) {
    const r = await fetch(url, { method: opts.method || 'GET', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'x-api-token': token() }, body: opts.body ? JSON.stringify(opts.body) : undefined });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j;
  }
  const toast = (m) => { const t = document.getElementById('toast'); if (!t) return alert(m); const d = document.createElement('div'); d.textContent = m; t.appendChild(d); setTimeout(() => d.remove(), 6000); };
  const SRC = [['CERT-In', 'India'], ['JVN', 'Japan'], ['JPCERT/CC', 'Japan']];

  function feedsCard() {
    for (const h of document.querySelectorAll('#content .card h2')) if (/vulnerability feeds/i.test(h.textContent || '')) return h.closest('.card');
    return null;
  }
  function html(c) {
    const y = c.historyUnit !== 'months';
    return `<div class="rgs-head"><b>Regional advisories</b><span class="small muted">CERT-In (India), JVN and JPCERT/CC (Japan) - downloaded every day right after the feed update above, and listed in Feeds &gt; Sources in this snapshot.</span></div>
      <div class="rgs-grid">
        <fieldset class="rgs-box"><legend class="small muted">Sources</legend>
          ${SRC.map(([s, c2]) => `<label class="row"><input type="checkbox" data-rgs-src="${esc(s)}"${c.enabled[s] ? ' checked' : ''}> ${esc(s)} <span class="small muted">(${c2})</span></label>`).join('')}
        </fieldset>
        <div class="rgs-box">
          <label class="f">History to download
            <span class="row rgs-hist"><input type="number" data-rgs-val min="1" max="${y ? c.maxYears : c.maxMonths}" value="${esc(c.historyValue)}" required>
            <select data-rgs-unit><option value="years"${y ? ' selected' : ''}>years</option><option value="months"${y ? '' : ' selected'}>months</option></select></span></label>
          <p class="small muted" data-rgs-info></p>
        </div>
      </div>
      <div class="row rgs-actions"><span class="small" data-rgs-msg role="status"></span><span class="tt-spacer"></span><button type="button" class="primary" data-rgs-save>Save regional settings</button></div>`;
  }
  function info(box, c) {
    const unit = box.querySelector('[data-rgs-unit]').value, n = Math.round(Number(box.querySelector('[data-rgs-val]').value));
    const el = box.querySelector('[data-rgs-info]'), now = new Date();
    if (!Number.isFinite(n) || n < 1) { el.textContent = 'Enter 1 or more.'; return; }
    let from;
    if (unit === 'years') from = now.getFullYear() - (Math.min(n, c.maxYears) - 1);
    else from = new Date(now.getFullYear(), now.getMonth() - (Math.min(n, c.maxMonths) - 1), 1).getFullYear();
    el.textContent = `Downloads ${from} to today (whole calendar years - the sources publish per year). 1 year = this year only. Years already downloaded are kept.`;
    box.querySelector('[data-rgs-val]').max = unit === 'years' ? c.maxYears : c.maxMonths;
  }
  async function mount() {
    const card = feedsCard();
    if (!card || card.querySelector('.rgs, .vc-regional')) return;
    const box = document.createElement('div');
    box.className = 'rgs';
    box.innerHTML = '<p class="small muted">Loading regional advisories settings&hellip;</p>';
    card.appendChild(box);
    let c;
    try { c = await call('/api/regional-settings'); }
    catch (e) { box.innerHTML = `<div class="banner warn">Regional advisories settings could not be loaded: ${esc(e.message)}. Restart the app (Settings &gt; Restart app) then press Ctrl+F5.</div>`; return; }
    box.innerHTML = html(c);
    info(box, c);
    box.addEventListener('input', () => info(box, c));
    box.addEventListener('change', () => info(box, c));
    box.querySelector('[data-rgs-save]').addEventListener('click', async (ev) => {
      const b = ev.currentTarget, msg = box.querySelector('[data-rgs-msg]');
      const unit = box.querySelector('[data-rgs-unit]').value;
      const value = Math.round(Number(box.querySelector('[data-rgs-val]').value));
      const max = unit === 'years' ? c.maxYears : c.maxMonths;
      if (!Number.isFinite(value) || value < 1 || value > max) { msg.textContent = `Enter 1 to ${max} ${unit}.`; return; }
      const enabled = Object.fromEntries(SRC.map(([s]) => [s, !!box.querySelector(`[data-rgs-src="${s}"]`).checked]));
      b.disabled = true; msg.textContent = 'Saving...';
      try {
        c = await call('/api/regional-settings', { method: 'PUT', body: { historyValue: value, historyUnit: unit, enabled } });
        msg.textContent = `Saved - from ${c.fromYear}.`;
        toast(c.restartRequired ? 'Regional settings saved - restart the app (Settings > Restart app) to apply them.' : 'Regional settings saved - used from the next update.');
      } catch (e) { msg.textContent = e.message; }
      finally { b.disabled = false; }
    });
  }
  const start = () => { mount(); const c = document.getElementById('content'); if (c) new MutationObserver(() => mount()).observe(c, { childList: true, subtree: true }); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
