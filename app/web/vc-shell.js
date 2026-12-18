/* VC VAPT update 42 (VC_SPLIT_V42): when the web files are served by IIS, administrator sign-in uses the
   two-sided /login page. /admin (and the "Administrator sign-in" buttons) send non-administrators there and come back
   after signing in. ?needToken=1 keeps the old /admin page (it has the API-token box). Loaded after admin.js. */
(() => {
  'use strict';
  if (window.__vcShell42) return;
  window.__vcShell42 = true;
  const cfg = (window.__VC_CONFIG && window.__VC_CONFIG.login) || {};
  const page = cfg.page || '';
  if (!page) return; // backend copy: nothing changes
  const safe = (n, d) => (n && /^\/[A-Za-z0-9/_?=&.%-]*$/.test(n) && !n.startsWith('//') && !/^\/login/i.test(n) ? n : d);
  const go = (next) => location.replace(`${page}?next=${encodeURIComponent(safe(next, '/admin'))}`);
  const path = (location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/").replace(/\/+$/, '') || '/';
  const q = new URLSearchParams(location.search);

  if (path === '/admin' && q.get('needToken') !== '1') {
    const root = document.documentElement;
    root.dataset.loginCheck = '1'; // hides the old sign-in card while we check (version-claims.css)
    const show = () => { delete root.dataset.loginCheck; };
    setTimeout(show, 4000); // never leave the page hidden
    Promise.resolve(window.__vcMe).catch(() => null).then((me) => {
      if (me && me.role === 'admin') { show(); return; }
      go(q.get('next') || '/admin');
    });
  }

  // "Administrator sign-in" links (side menu, Settings note): straight to the sign-in page
  document.addEventListener('click', (ev) => {
    const a = ev.target.closest && ev.target.closest('a[href^="/admin"]');
    if (!a || document.documentElement.dataset.role === 'admin' || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.button !== 0) return;
    const u = new URL(a.href, location.origin);
    if (u.pathname.replace(/\/+$/, '') !== '/admin' || u.searchParams.get('needToken') === '1') return;
    ev.preventDefault();
    go(u.searchParams.get('next') || ((location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/") === '/admin' ? '/admin' : (location.pathname.replace(/^\/vapt(?=\/|$)/, "") || "/") + location.search));
  });
})();

