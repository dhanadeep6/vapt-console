'use strict';
/*
 * VC VAPT - feature access for normal users and administrator-only actions (VC_ADMIN_V30, extended VC_V51).
 *
 * Every feature is ON by default. Administrators always have every feature.
 * Stored in <data>\features.json  { disabled: [keys], updatedAt, updatedBy }.
 * check(method, path, isAdmin) is called by server.js for every API request (also for /api/v50/* before it is passed
 * to the deep-scan engine); it returns null (allowed) or the 403 answer.
 */
const fs = require('node:fs');
const path = require('node:path');

let DATA;
try { DATA = require('./paths').data; } catch { DATA = null; }
if (!DATA) DATA = path.join(__dirname, '..', '..', 'data');
const FILE = path.join(DATA, 'features.json');
const ANY = '*';

/** key, label, description, page (left-menu page it hides), routes (API calls it blocks). */
const LIST = [
  { key: 'scan', label: 'Start scans and re-verify', desc: 'Scan now, Scan all, Scan selected, Re-verify (offline) and cancelling a running job.',
    routes: [['POST', /^\/api\/scans$/], ['POST', /^\/api\/reverify$/], ['POST', /^\/api\/jobs\/[^/]+\/cancel$/]] },
  { key: 'scanJobs', label: 'Scan jobs page', desc: 'The Scan jobs list, job progress and job logs.', page: 'scans',
    routes: [['GET', /^\/api\/jobs(\/|$)/]] },
  { key: 'email', label: 'Scan job report e-mail', desc: 'Send report e-mail, "E-mail the report when this job finishes" and the E-mail links.',
    routes: [['POST', /^\/api\/jobs\/[^/]+\/(mail|mail-on-finish)$/]] },
  { key: 'findings', label: 'Findings page', desc: 'The Findings page in the left menu (asset pages still show their own findings).', page: 'findings' },
  { key: 'remediation', label: 'Remediation plan page', desc: 'The Remediation plan page.', page: 'remediation',
    routes: [['GET', /^\/api\/remediation$/]] },
  { key: 'reports', label: 'Reports and exports', desc: 'Reports page, PDF / CSV / ZIP exports, printable report, Export CSV on Findings.', page: 'reports',
    routes: [['GET', /^\/api\/reports\//]] },
  { key: 'feeds', label: 'Vulnerability feeds page', desc: 'Feeds page: update now, cancel, bundle export and import.', page: 'feeds',
    routes: [[ANY, /^\/api\/feeds(\/|$)/]] },
  { key: 'schedules', label: 'Schedules', desc: 'View, add, edit and delete scan schedules.', page: 'schedules',
    routes: [[ANY, /^\/api\/schedules(\/|$)/]] },
  { key: 'reviews', label: 'Finding reviews', desc: 'Saving a review status or note on a finding (False positive, Accepted risk ...).',
    routes: [['POST', /^\/api\/reviews$/]] },
  { key: 'assetEdit', label: 'Edit assets', desc: 'The Edit tab of an asset (name, host, OS, tags, notes ...). Adding assets is always allowed.',
    routes: [['PUT', /^\/api\/assets\/[^/]+$/]] },
  { key: 'connection', label: 'Connection test and credentials', desc: 'Test connection, trust host key, save or remove a stored credential.',
    routes: [['POST', /^\/api\/assets\/[^/]+\/(test|credential)$/], ['DELETE', /^\/api\/assets\/[^/]+\/credential$/]] },
  { key: 'naming', label: 'Product names (Coverage tab)', desc: '"Use this name" and the Name Finder on an asset\'s Coverage tab.',
    routes: [['POST', /^\/api\/naming\/accept$/]] },
  // VC_SETTINGS_ADMIN_V36: "settings" feature switch removed - Settings is always administrator-only
  { key: 'fastView', label: 'Fast view button', desc: 'The "Fast view" button in the page header (opens the read-only Go viewer).' },
  // VC_V51: deep scans, security testing and requests
  { key: 'deepScan', label: 'Request full-length scans', desc: 'The "Full-length scan" choice when starting a scan (every folder, EXE/DLL/OCX, URLs, safe web checks). Needs an administrator\'s approval.',
    routes: [['POST', /^\/api\/v50\/scan-requests$/]] },
  { key: 'securityAlerts', label: 'Security alerts page', desc: 'Security alerts found by deep scans (signatures, user-writable programs, exposed files, weak TLS, possible phishing pages).', page: 'security-alerts',
    routes: [['GET', /^\/api\/v50\/alerts$/]] },
  { key: 'applications', label: 'Applications & URLs page', desc: 'Listening ports, programs, IIS sites and the URLs found on each server.', page: 'applications',
    routes: [['GET', /^\/api\/v50\/endpoints$/]] },
  { key: 'executables', label: 'Files & executables page', desc: 'Every EXE / DLL / OCX / script found by full-length scans, with version and signature.', page: 'executables',
    routes: [['GET', /^\/api\/v50\/files$/]] },
  { key: 'resolutions', label: 'Resolution requests', desc: 'Asking the administrators to mark a security alert as fixed, false positive, accepted risk or under investigation.',
    routes: [['POST', /^\/api\/v50\/resolutions$/]] },
];
const KEYS = new Set(LIST.map((f) => f.key));

/** Only administrators. */
const ADMIN_ONLY = [
  ['DELETE', /^\/api\/assets\/[^/]+$/],
  ['POST', /^\/api\/report-groups(\/(delete|assign))?$/],
  ['POST', /^\/api\/asset-owners(\/(clear|rename))?$/],
  [ANY, /^\/api\/admin\//],
  [ANY, /^\/api\/settings$/],
  ['POST', /^\/api\/system\//],
  ['GET', /^\/api\/audit$/],
  [ANY, /^\/api\/regional-settings$/],
  [ANY, /^\/api\/feeds\/regional-config$/],
  // VC_V51
  ['POST', /^\/api\/v50\/(scan-requests|resolutions)\/decide$/],
  ['GET', /^\/api\/v50\/audit(\/|$)/],
  [ANY, /^\/api\/v50\/admin\//],
];
const ADMIN_OPEN = new Set(['/api/admin/login', '/api/admin/logout']);

let cache = null;
function read() {
  let st = 0;
  try { st = fs.statSync(FILE).mtimeMs; } catch { return { disabled: [] }; }
  if (cache && cache.st === st) return cache.data;
  let d = null;
  try { d = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { d = null; }
  if (!d || !Array.isArray(d.disabled)) d = { disabled: [] };
  d.disabled = d.disabled.filter((k) => KEYS.has(k));
  cache = { st, data: d };
  return d;
}
function write(d) {
  fs.mkdirSync(DATA, { recursive: true });
  const tmp = `${FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(d, null, 2)}\n`);
  fs.renameSync(tmp, FILE);
  cache = null;
}
const enabled = (key) => !read().disabled.includes(key);
function effective(isAdmin) { const off = new Set(read().disabled); return Object.fromEntries(LIST.map((f) => [f.key, isAdmin ? true : !off.has(f.key)])); }
function state() {
  const d = read();
  return { disabled: d.disabled, updatedAt: d.updatedAt || null, updatedBy: d.updatedBy || null,
    list: LIST.map(({ key, label, desc, page }) => ({ key, label, desc, page: page || null, enabled: !d.disabled.includes(key) })) };
}
function save(disabled, by) {
  if (!Array.isArray(disabled)) throw new Error('disabled must be a list of feature keys');
  const bad = disabled.filter((k) => !KEYS.has(k));
  if (bad.length) throw new Error(`Unknown feature(s): ${bad.join(', ')}`);
  write({ disabled: [...new Set(disabled)], updatedAt: new Date().toISOString(), updatedBy: String(by || '') });
  return state();
}
const hit = (list, method, p) => list.some(([m, re]) => (m === ANY || m === method) && re.test(p));
/** null = allowed; otherwise the 403 JSON body. */
function check(method, pathname, isAdmin) {
  if (isAdmin) return null;
  if (!ADMIN_OPEN.has(pathname) && hit(ADMIN_ONLY, method, pathname)) {
    return { error: 'Only an administrator can do this.', adminOnly: true };
  }
  const off = read().disabled;
  if (!off.length) return null;
  for (const f of LIST) {
    if (!off.includes(f.key) || !f.routes) continue;
    if (hit(f.routes, method, pathname)) return { error: `"${f.label}" has been turned off by the administrator.`, feature: f.key };
  }
  return null;
}
module.exports = { LIST, FILE, check, enabled, effective, state, save, _test: { ADMIN_ONLY } };
