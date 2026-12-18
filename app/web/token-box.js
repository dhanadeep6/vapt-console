/* VC VAPT update 37 (VC_SETTINGS_ADMIN_V37): /settings is now redirected by the server to /admin for everyone
   who is not a signed-in administrator. Normal users still need a place to enter the API token, so this adds an
   "API token for this browser" box to the Admin sign-in page. No inline styles or scripts (CSP). */
(() => {
  'use strict';
  if (window.__vcTokenBox) return;
  window.__vcTokenBox = true;
  if (((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '') || '/') !== '/admin') return;
  const need = new URLSearchParams(location.search).get('needToken') === '1';
  const add = () => {
    const c = document.getElementById('content');
    if (!c || document.documentElement.dataset.role === 'admin' || document.getElementById('tb-card') || !document.getElementById('adm-login')) return;
    const s = document.createElement('section');
    s.id = 'tb-card';
    s.className = 'card tb-card';
    s.innerHTML = `<details${need ? ' open' : ''}><summary><b>API token for this browser</b> <span class="small muted">(normal users - only needed when the console asks for it)</span></summary>
      ${need ? '<div class="banner warn">This console requires an API token. Enter it below to continue.</div>' : ''}
      <form id="tb-form" class="row tb-row"><input type="password" id="tb-val" autocomplete="off" placeholder="API token" aria-label="API token" required><button type="submit" class="primary">Use token</button></form>
      <p class="small muted">Stored only for this browser tab session.</p></details>`;
    c.appendChild(s);
    s.querySelector('#tb-form').addEventListener('submit', (ev) => {
      ev.preventDefault();
      const v = s.querySelector('#tb-val').value.trim();
      if (!v) return;
      try { sessionStorage.setItem('vc-token', v); } catch { /* ignore */ }
      location.href = '/dashboard';
    });
  };
  const start = () => { add(); const c = document.getElementById('content'); if (c) new MutationObserver(add).observe(c, { childList: true }); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
