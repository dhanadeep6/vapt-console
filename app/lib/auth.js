'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const mode = () => 'local';
const records = require('./db');
const FILE = 'console database';
const COOKIE = 'vc_admin';
const SESSION_MS = 8 * 3600e3;
const IDLE_MS = 60 * 60e3;
const USER_RE = /^[A-Za-z0-9.\_@-]{3,64}$/;
const MIN_PW = 10, MAX_PW = 200;
const LOCK_FAILS = 8, LOCK_WINDOW_MS = 15 * 60e3, LOCK_MS = 15 * 60e3;
/** API paths that work without a session or the API token. */
const OPEN_PATHS = new Set(['/api/health', '/api/me', '/api/admin/login', '/api/admin/logout', '/api/auth/login', '/api/auth/logout']);
const err = (code, msg) => Object.assign(new Error(msg), { code });


// ---------------------------------------------------------------- local accounts (VAPT_AUTH_MODE=local)
function read() {
  const accounts = records.readDocument('accounts') || {users:{}};
  Object.setPrototypeOf(accounts.users,null);
  return accounts;
}
function write(d) { records.writeDocument('accounts', d); }
const copy = read; // readDocument parses a fresh object on each call.
const keyOf = (u) => String(u || '').trim().toLowerCase();
const hashPw = (pw, salt) => crypto.scryptSync(String(pw), Buffer.from(salt, 'hex'), 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }).toString('hex');
function checkUser(u) {
  const name = String(u || '').trim();
  if (!USER_RE.test(name) || Object.hasOwn(Object.prototype,keyOf(name))) throw err(400, 'User name: 3-64 letters, digits or . _ @ -');
  return name;
}
function checkPw(pw) {
  const p = String(pw ?? '');
  if (p.length < MIN_PW) throw err(400, `Password: at least ${MIN_PW} characters`);
  if (p.length > MAX_PW) throw err(400, `Password: at most ${MAX_PW} characters`);
  if (!/[A-Za-z]/.test(p) || !/[0-9]/.test(p)) throw err(400, 'Password: use letters and digits');
  return p;
}
function hasUsers() { return Object.keys(read().users).length > 0; }
function listUsers() {
  return Object.values(read().users).map((x) => ({ user: x.name, role: x.role || 'admin', mfa: !!x.mfa, createdAt: x.createdAt || null, updatedAt: x.updatedAt || null, lastLoginAt: x.lastLoginAt || null }))
    .sort((a, b) => a.user.localeCompare(b.user));
}
function addUser(u, pw, role='admin') {
  if (!['admin','viewer','analyst','auditor'].includes(role)) throw err(400,'Unknown role');
  const name = checkUser(u), p = checkPw(pw);
  const d = copy();
  if (d.users[keyOf(name)]) throw err(400, `Administrator "${name}" already exists`);
  const salt = crypto.randomBytes(16).toString('hex');
  d.users[keyOf(name)] = { name, role, salt, hash: hashPw(p, salt), createdAt: new Date().toISOString() };
  write(d);
  return { ok: true, user: name };
}
function setPassword(u, pw) {
  const p = checkPw(pw);
  const d = copy();
  const x = d.users[keyOf(u)];
  if (!Object.hasOwn(d.users,keyOf(u))) throw err(404, 'No such account');
  x.salt = crypto.randomBytes(16).toString('hex');
  x.hash = hashPw(p, x.salt);
  x.updatedAt = new Date().toISOString();
  write(d);
  for (const [t, s] of sessions) if (keyOf(s.user) === keyOf(u)) sessions.delete(t);
  return { ok: true, user: x.name };
}
function removeUser(u) {
  const d = copy();
  const x = d.users[keyOf(u)];
  if (!Object.hasOwn(d.users,keyOf(u))) throw err(404, 'No such account');
  if ((x.role || 'admin') === 'admin' && Object.values(d.users).filter(y=>(y.role || 'admin') === 'admin').length <= 1) throw err(400, 'The last administrator cannot be removed');
  delete d.users[keyOf(u)];
  write(d);
  for (const [t, s] of sessions) if (keyOf(s.user) === keyOf(u)) sessions.delete(t);
  return { ok: true, user: x.name };
}
/** Constant-time password check (also hashes for unknown names, so timing does not reveal them). */
function verify(u, pw) {
  const users = read().users;
  const x = Object.hasOwn(users,keyOf(u)) && users[keyOf(u)];
  const salt = x ? x.salt : '00112233445566778899aabbccddeeff';
  const got = Buffer.from(hashPw(String(pw ?? '').slice(0, MAX_PW), salt), 'hex');
  const want = Buffer.from(x ? x.hash : '0'.repeat(128), 'hex');
  return !!x && String(pw).length <= MAX_PW && got.length === want.length && crypto.timingSafeEqual(got, want) ? x.name : null;
}

// ---------------------------------------------------------------- sessions
const sessions = new Map(); // token -> { user, name, role, empid, exp, seen, mode }
const fails = new Map();    // ip -> { n, first, until }
function sweep() {
  const now = Date.now();
  for (const [t, s] of sessions) if (s.exp <= now || now - s.seen > IDLE_MS) sessions.delete(t);
  for (const [ip, f] of fails) if ((f.until || f.first + LOCK_WINDOW_MS) <= now) fails.delete(ip);
}
const ipOf = (req) => String(req?.vcClientIp || req?.socket?.remoteAddress || 'unknown');
function tokenOf(req) {
  const raw = String(req?.headers?.cookie || '');
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === COOKIE) {
      const v = part.slice(i + 1).trim();
      return /^[a-f0-9]{64}$/.test(v) ? v : null;
    }
  }
  return null;
}
function session(req) {
  const t = tokenOf(req);
  if (!t) return null;
  const s = sessions.get(t);
  if (!s) return null;
  const now = Date.now();
  if (s.exp <= now || now - s.seen > IDLE_MS || s.mode !== mode() || (s.mode === 'local' && !read().users[keyOf(s.user)])) { sessions.delete(t); return null; }
  s.seen = now;
  return { user: s.user, name: s.name, role: s.role, empid: s.empid || null, expiresAt: new Date(s.exp).toISOString() };
}
const isAdmin = (req) => session(req)?.role === 'admin';
const signedIn = (req) => !!session(req);

function failed(ip, f) {
  const x = f && Date.now() - f.first < LOCK_WINDOW_MS ? f : { n: 0, first: Date.now() };
  x.n++;
  if (x.n >= LOCK_FAILS) x.until = Date.now() + LOCK_MS;
  fails.set(ip, x);
}
function newSession(user, name, role, empid) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  sessions.set(token, { user, name, role, empid, exp: now + SESSION_MS, seen: now, mode: mode() });
  return token;
}

async function login(req, u, pw, otp) {
  sweep();
  const ip = ipOf(req);
  const f = fails.get(ip);
  if (f && f.until && f.until > Date.now()) throw err(429, `Too many failed sign-ins. Try again in ${Math.ceil((f.until - Date.now()) / 60000)} minute(s).`);
  const userIn = String(u || '').trim();
  if (!userIn || !String(pw || '')) throw err(400, 'Enter the user id and password');
  if (!hasUsers()) throw err(401, 'No administrator account exists yet. Run npm run admin in the console folder on the server to create one.');
  const name = verify(userIn, pw);
  if (!name) { failed(ip, f); throw err(401, 'Wrong user name or password'); }
  const data = copy();
  const account = data.users[keyOf(name)];
  if (!require('./totp').verify(account,otp)) {
    failed(ip,f);
    throw err(401,'Enter a valid authenticator code');
  }
  account.lastLoginAt = new Date().toISOString();
  write(data);
  fails.delete(ip);
  const role = account.role || 'admin';
  return {token:newSession(name,name,role,null),user:name,name,role};
}
function logout(req) {
  const t = tokenOf(req);
  const s = t && sessions.get(t);
  if (t) sessions.delete(t);
  return s ? s.user : null;
}
const secure = (req) => (req?.socket?.encrypted || req?.vcProto === 'https' ? '; Secure' : '');
const cookie = (token, req) => `${COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}${secure(req)}`;
const clearCookie = (req) => `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure(req)}`;

function whoami(req) {
  const s = session(req);
  const m = mode();
  if (s) return { role: s.role, user: s.user, name: s.name, expiresAt: s.expiresAt, signedIn: true, authMode: m, hasAdmins: true };
  return { role: 'user', user: null, name: null, signedIn: false, authMode: m, hasAdmins: hasUsers() };
}

function apiAllowed(req, { tokenSet, tokenOk }) {
  return signedIn(req) || (!!tokenSet && tokenOk());
}

function pageGate(req, res, pathname, url, webDir) {
  if (req.method !== 'GET') return false;
  if (pathname === '/login' || pathname === '/login.html') {
    let html;
    try { html = fs.readFileSync(path.join(webDir, 'login.html')); } catch { return false; }
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(html);
    return true;
  }
  if (pathname.startsWith('/api/') || pathname.startsWith('/static/') || pathname === '/metrics' || pathname === '/favicon.ico') return false;
  if (signedIn(req)) return false;
  const next = `${pathname}${url.search || ''}`;
  res.statusCode = 302;
  res.setHeader('Location', `/login?next=${encodeURIComponent(/^\/[A-Za-z0-9/_?=&.%-]*$/.test(next) ? next : '/dashboard')}`);
  res.end();
  return true;
}

const timer = setInterval(sweep, 10 * 60e3);
timer.unref?.();

module.exports = { OPEN_PATHS, COOKIE, FILE, mode, isAdmin, signedIn, session, whoami, login, logout, cookie, clearCookie, apiAllowed, pageGate,
  listUsers, addUser, setPassword, removeUser, hasUsers, _test: { verify, tokenOf, sessions, fails, hashPw, IDLE_MS } };

// ---------------------------------------------------------------- command line (npm run admin, local accounts)
if (require.main === module) {
  const readline = require('node:readline');
  const ask = (q, hidden) => new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    if (hidden) rl._writeToOutput = (s) => { if (s.includes(q)) rl.output.write(q); else if (/\r|\n/.test(s)) rl.output.write('\r\n'); else rl.output.write('*'); };
    rl.question(q, (a) => { rl.close(); resolve(a); });
  });
  const askPw = async () => {
    for (;;) {
      const a = await ask(`Password (at least ${MIN_PW} characters, letters and digits): `, true);
      const b = await ask('Repeat the password: ', true);
      if (a !== b) { console.log('The passwords do not match - try again.'); continue; }
      try { return checkPw(a); } catch (e) { console.log(e.message); }
    }
  };
  (async () => {
    const [cmd, arg] = process.argv.slice(2);
    if (cmd === '--setup') {
      if (hasUsers()) throw Error('Setup already completed. Use npm run admin.');
      console.log('Record storage: '+records.backend()+'. Feeds stay in SQLite.');
      const name=checkUser(await ask('First administrator username: '));
      const answer=(await ask('Import feed bundles manually and keep feeds offline? [Y/n] ')).trim().toLowerCase();
      if (!['','y','yes','n','no'].includes(answer)) throw Error('Answer yes or no');
      const manual=!['n','no'].includes(answer);
      const password=await askPw();
      require('./settings').save({privacyMode:manual?'airgapped':'online-feeds',feeds:{autoUpdate:!manual}});
      addUser(name,password);
      console.log('Setup complete. Start the console and open /login.');
      return;
    }
    if (cmd === '--mfa' || cmd === '--remove-mfa') {
      const data = copy();
      const account = data.users[keyOf(arg)];
      if (!account || !Object.hasOwn(data.users,keyOf(arg))) throw Error('Unknown account');
      if (cmd === '--mfa') {
        const totp = require('./totp');
        const seed = crypto.randomBytes(20);
        console.log('Add this private setup key to your authenticator (SHA1, 6 digits, 30 seconds):',totp.base32(seed));
        account.mfa = totp.enroll(seed,account.name);
        delete account.lastStep;
        if (!totp.verify(account,await ask('Confirmation code: ',true))) throw Error('Invalid code. No changes saved.');
      } else {
        delete account.mfa;
        delete account.lastStep;
      }
      write(data);
      records.audit('account.mfa',cmd+' '+account.name);
      return;
    }
    if (cmd === '--list') {
      const l = listUsers();
      console.log(l.length ? l.map((x) => `  ${x.user}  (created ${x.createdAt || '-'}, last sign-in ${x.lastLoginAt || 'never'})`).join('\n') : 'No local administrators.');
      return;
    }
    if (cmd === '--remove') { console.log(`Removed ${removeUser(arg).user}.`); return; }
    if (cmd === '--reset') {
      if (!read().users[keyOf(arg)]) throw new Error(`No administrator named "${arg}"`);
      setPassword(arg, await askPw());
      console.log(`Password changed for ${arg}.`);
      return;
    }
    let name = cmd === '--add' ? arg : '';
    if (!name) name = (await ask('Administrator user name: ')).trim();
    checkUser(name);
    if (read().users[keyOf(name)]) throw new Error(`Administrator "${name}" already exists (use --reset ${name})`);
    addUser(name, await askPw());
    console.log(`\nLocal administrator "${name}" created in ${FILE}.`);
  })().then(() => process.exit(0), (e) => { console.error(`ERROR: ${e.message}`); process.exit(1); });
}
