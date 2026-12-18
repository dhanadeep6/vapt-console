'use strict';
const fs = require('node:fs');
const paths = require('./paths');
const { writeJsonAtomic } = require('./util');

const DEFAULTS = {
  host: '127.0.0.1',
  port: 8090,
  apiToken: '',
  // Shared secret used to sign/verify offline feed bundles (HMAC-SHA256). Set the same value on both computers.
  bundleKey: '',
  // 'online-feeds' : this computer downloads public feeds (no inventory is ever sent).
  // 'airgapped'    : no outbound connections at all; feeds are imported from a verified bundle.
  privacyMode: 'online-feeds',
  feeds: {
    startYear: 2002,
    msrcMonths: 24,
    osvEcosystems: ['npm', 'Ubuntu', 'Debian'],
    staleDays: 3,
    autoUpdate: true,
    updateTime: '02:00',
    proxy: '',
    maxDropPercent: 20,
    // After every successful feed update/import, re-check all assets against the new data
    // using their last collected inventory (no connection to the servers is made).
    reverifyAfterUpdate: true,
  },
  scan: { concurrency: 2, timeoutMinutes: 20 },
};

const OSV_ALLOWED = ['npm', 'Ubuntu', 'Debian', 'PyPI', 'Go', 'NuGet', 'crates.io']; // VC_APPSCAN_V1

function merge(base, over) {
  const out = { ...base };
  for (const [k, v] of Object.entries(over || {})) {
    out[k] = v && typeof v === 'object' && !Array.isArray(v) && base[k] && typeof base[k] === 'object' ? merge(base[k], v) : v;
  }
  return out;
}

function validate(s) {
  const errors = [];
  if (!/^[A-Za-z0-9.:-]{1,64}$/.test(String(s.host))) errors.push('Invalid bind address');
  if (!Number.isInteger(s.port) || s.port < 1024 || s.port > 65535) errors.push('Port must be 1024-65535');
  if (!['online-feeds', 'airgapped'].includes(s.privacyMode)) errors.push('Invalid privacy mode');
  const f = s.feeds;
  if (!Number.isInteger(f.startYear) || f.startYear < 2002 || f.startYear > new Date().getFullYear()) errors.push('NVD start year must be 2002 or later');
  if (!Number.isInteger(f.msrcMonths) || f.msrcMonths < 1 || f.msrcMonths > 240) errors.push('Microsoft months must be 1-240');
  if (!Array.isArray(f.osvEcosystems) || f.osvEcosystems.some((e) => !OSV_ALLOWED.includes(e))) errors.push(`OSV ecosystems must be from: ${OSV_ALLOWED.join(', ')}`);
  if (!Number.isInteger(f.staleDays) || f.staleDays < 1 || f.staleDays > 60) errors.push('Stale days must be 1-60');
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(f.updateTime)) errors.push('Update time must be HH:MM');
  if (f.proxy && !/^https?:\/\/[A-Za-z0-9.-]+(:\d+)?\/?$/.test(f.proxy)) errors.push('Proxy must look like http://host:port (no credentials)');
  if (!Number.isInteger(f.maxDropPercent) || f.maxDropPercent < 1 || f.maxDropPercent > 90) errors.push('Max record drop must be 1-90%');
  if (!Number.isInteger(s.scan.concurrency) || s.scan.concurrency < 1 || s.scan.concurrency > 8) errors.push('Scan concurrency must be 1-8');
  if (!Number.isInteger(s.scan.timeoutMinutes) || s.scan.timeoutMinutes < 2 || s.scan.timeoutMinutes > 240) errors.push('Scan timeout must be 2-240 minutes');
  if (s.bundleKey && String(s.bundleKey).length < 16) errors.push('Bundle signing key must be at least 16 characters');
  const local = ['127.0.0.1', 'localhost', '::1'].includes(s.host);
  if (!local && String(s.apiToken).length < 16) errors.push('An API token of at least 16 characters is required when listening beyond localhost');
  return errors;
}

let cache = null;
function load() {
  if (cache) return cache;
  let saved = {};
  try { saved = JSON.parse(fs.readFileSync(paths.settings, 'utf8')); } catch { /* first run */ }
  cache = merge(DEFAULTS, saved);
  return cache;
}

function save(next) {
  const merged = merge(load(), next);
  const errors = validate(merged);
  if (errors.length) throw new Error(errors.join('; '));
  writeJsonAtomic(fs, paths.settings, merged);
  cache = merged;
  return merged;
}

/** Settings safe to show in the browser (token masked). */
function publicView() {
  const s = load();
  return { ...s, apiToken: s.apiToken ? '********' : '', bundleKey: s.bundleKey ? '********' : '' };
}

module.exports = { load, save, validate, publicView, DEFAULTS, OSV_ALLOWED };
