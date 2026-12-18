/* VC_LOGIN_V51 - sign-in with the local account for everybody (Admin and User). No guest access.
   POST {username,password} -> /api/auth/login (or window.__VC_CONFIG.login.authEndpoint), then go to ?next=. */
(() => {
  'use strict';
  const cfg = (window.__VC_CONFIG && window.__VC_CONFIG.login) || {};
  const endpoint = cfg.authEndpoint && !/\/admin\/login$/.test(cfg.authEndpoint) ? cfg.authEndpoint : '/api/auth/login';
  const meUrl = cfg.meEndpoint || '/api/me';
  const $ = (id) => document.getElementById(id);
  const q = new URLSearchParams(location.search);
  const raw = q.get('next') || '';
const next = (() => {
    const fallback = '/dashboard';

    if (!raw || !raw.startsWith('/') ||
        raw.startsWith('//') ||
        raw.includes('\\')) return fallback;

    try {
        const u = new URL(raw, location.origin);

        if (u.origin !== location.origin) return fallback;

        let path = u.pathname.replace(/^\/vapt(?=\/|$)/, '');

        if (!path || path === '/') return fallback;

        const valid = /^\/(?:dashboard|assets(?:\/[A-Za-z0-9_-]+)?|scans(?:\/[A-Za-z0-9_-]+)?|findings|remediation|reports|feeds|schedules|settings|admin|help|security-alerts|applications|executables|requests)\/?$/;

        if (!valid.test(path)) return fallback;

        return path + u.search + u.hash;
    } catch {
        return fallback;
    }
})();
  const json = { Accept: 'application/json', 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' };
  const status = (cls, t) => { const s = $('lg-status'); s.className = `lg-status ${cls}`; s.lastElementChild.textContent = t; };
  const banner = (cls, t) => { const b = $('lg-banner'); b.className = `lg-banner ${cls}`; b.textContent = t; b.hidden = !t; };
  async function check() {
    try {
      const r = await fetch(meUrl, { credentials: 'same-origin', headers: json });
      if (!r.ok && r.status !== 401 && r.status !== 403) throw new Error(`HTTP ${r.status}`);
      const me = r.ok ? await r.json().catch(() => null) : null;
      if (me && me.user && me.signedIn !== false) { location.replace(next); return; }
      if (me?.hasAdmins === false) banner('info', 'First launch? Run npm run admin in the project directory to create an account.');
      status('ok', 'Console online');
    } catch (e) { status('bad', `Console not reachable (${e.message}). Contact IT.`); }
  }
  function failText(r, j) {
    if (j && j.error) return j.error;
    if (r.status === 401) return 'Wrong user id or password.';
    if (r.status === 403) return 'You do not have access to the VAPT console. Ask IT to grant access.';
    if (r.status === 429) return 'Too many attempts. Wait a few minutes and try again.';
    if (r.status === 503) return 'The sign-in service is not available right now. Try again shortly.';
    return `Sign-in failed (HTTP ${r.status}).`;
  }
  async function submit(ev) {
    ev.preventDefault();
    const msg = $('lg-msg'), go = $('lg-go'), user = $('lg-user'), pass = $('lg-pass');
    msg.textContent = '';
    const u = user.value.trim().replace(/^.*\\/, '');
    if (!u) { msg.textContent = 'Enter your username.'; user.focus(); return; }
    if (!/^[A-Za-z0-9._@-]{1,64}$/.test(u)) { msg.textContent = 'Enter your local username.'; user.focus(); return; }
    if (!pass.value) { msg.textContent = 'Enter your password.'; pass.focus(); return; }
    go.disabled = true; go.textContent = 'Signing in...';
    try {
      const r = await fetch(endpoint, { method: 'POST', credentials: 'same-origin', headers: json, body: JSON.stringify({ username: u, password: pass.value, otp: $('otp').value }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(failText(r, j));
      go.textContent = 'Signed in';
      location.replace(next);
    } catch (e) {
      msg.textContent = e.message === 'Failed to fetch' ? 'The console did not answer. Try again in a moment.' : e.message;
      pass.value = ''; pass.focus(); go.disabled = false; go.textContent = 'Sign in';
    }
  }
  function start() {
    $('lg-form').addEventListener('submit', submit);
    $('lg-show').addEventListener('click', () => {
      const p = $('lg-pass'), b = $('lg-show'), show = p.type === 'password';
      p.type = show ? 'text' : 'password'; b.textContent = show ? 'Hide' : 'Show';
      b.setAttribute('aria-pressed', String(show)); b.setAttribute('aria-label', show ? 'Hide password' : 'Show password'); p.focus();
    });
    const caps = (e) => { if (e.getModifierState) $('lg-caps').hidden = !e.getModifierState('CapsLock'); };
    $('lg-pass').addEventListener('keydown', caps); $('lg-pass').addEventListener('keyup', caps);
    const reason = q.get('reason');
    if (reason === 'expired') banner('info', 'Your session has ended. Sign in again.');
    else if (reason === 'signedout') banner('info', 'You have signed out.');
    check();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
