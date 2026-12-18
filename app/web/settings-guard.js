/* VC VAPT update 36 - Settings page for administrators only (VC_SETTINGS_ADMIN_V36).
   The server refuses every settings call (/api/settings, restart/stop, audit, regional settings) unless an
   administrator is signed in. For everyone else the Settings page shows only:
     - a note that Settings is for administrators, with an "Administrator sign-in" button
     - the "API token for this browser" box (normal users need it when an API token is set)
   Restart app / Stop app are hidden by settings-guard.css. No inline styles or scripts (CSP). */
(() => {
  'use strict';
  if (window.__vcSettingsGuard) return;
  window.__vcSettingsGuard = true;
  if (((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '') || '/') !== '/settings') return;
  const root = document.documentElement;
  root.dataset.settingsPage = '1';
  const note = () => {
    const c = document.getElementById('content');
    if (!c || root.dataset.role === 'admin' || document.getElementById('sg-note')) return;
    const d = document.createElement('section');
    d.id = 'sg-note';
    d.className = 'card sg-note';
    d.innerHTML = '<div class="sg-row"><span class="adm-lock" aria-hidden="true"></span><div><h2>Settings are for administrators only</h2>'
      + '<p class="small muted">Sign in as an administrator to view or change settings, restart or stop the app. '
      + 'The API token box below stays available so you can keep using the console.</p></div>'
      + '<a class="btn primary" href="/admin?next=/settings">Administrator sign-in</a></div>';
    c.prepend(d);
  };
  const start = () => {
    Promise.resolve(window.__vcMe).catch(() => null).then((me) => {
      if (me && me.role === 'admin') return;
      note();
      const c = document.getElementById('content');
      if (c) new MutationObserver(note).observe(c, { childList: true });
    });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
