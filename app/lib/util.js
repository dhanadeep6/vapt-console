'use strict';
const crypto = require('node:crypto');

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const SAFE_HOST = /^[A-Za-z0-9._-]{1,253}$/;
const SAFE_NAME = /^[A-Za-z0-9 ._()-]{1,100}$/;
const SAFE_PATH = /^[A-Za-z0-9 _.:\\/()-]{1,260}$/;
const newId = (n = 8) => crypto.randomBytes(n).toString('hex');
const nowIso = () => new Date().toISOString();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function writeJsonAtomic(fs, file, value) {
  fs.writeFileSync(file + '.tmp', JSON.stringify(value, null, 2));
  fs.renameSync(file + '.tmp', file);
}

/** Severity from CVSS score, falling back to a vendor label. */
function severityOf(score, label) {
  if (score !== null && score !== undefined && score !== '' && Number.isFinite(Number(score))) {
    const n = Number(score);
    return n >= 9 ? 'Critical' : n >= 7 ? 'High' : n >= 4 ? 'Medium' : n > 0 ? 'Low' : 'None';
  }
  const s = String(label || '');
  if (/critical/i.test(s)) return 'Critical';
  if (/high|important/i.test(s)) return 'High';
  if (/medium|moderate/i.test(s)) return 'Medium';
  if (/low|negligible/i.test(s)) return 'Low';
  return 'Unknown';
}
const SEV_RANK = { Critical: 5, High: 4, Medium: 3, Low: 2, None: 1, Unknown: 0 };

module.exports = { CVE_RE, SAFE_HOST, SAFE_NAME, SAFE_PATH, newId, nowIso, sleep, writeJsonAtomic, severityOf, SEV_RANK };
