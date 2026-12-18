'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const paths = require('../paths');
const { allMeta } = require('./schema');
const { writeJsonAtomic } = require('../util');

const MANIFEST = () => path.join(paths.feeds, 'current.json');
const FILE_RE = /^snapshot-[A-Za-z0-9-]+\.sqlite$/;

function manifest() {
  let m;
  try { m = JSON.parse(fs.readFileSync(MANIFEST(), 'utf8')); } catch { return null; }
  if (!m || !FILE_RE.test(m.file || '')) return null;
  return m;
}

function filePath(m) { return path.join(paths.feeds, m.file); }

/** Opens the published snapshot read-only. Throws if none has been published. */
function openActive() {
  const m = manifest();
  if (!m) throw new Error('No vulnerability feed snapshot yet. Open "Feeds" and run an update (or import a verified bundle) first.');
  const f = filePath(m);
  if (!fs.existsSync(f)) throw new Error('Published feed snapshot file is missing. Re-run the feed update.');
  return { db: new DatabaseSync(f, { readOnly: true }), manifest: m, file: f };
}

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('error', reject).on('data', (d) => h.update(d)).on('end', () => resolve(h.digest('hex')));
  });
}

function publish(file, extra) {
  const m = { file: path.basename(file), publishedAt: new Date().toISOString(), ...extra };
  if (!FILE_RE.test(m.file)) throw new Error('Invalid snapshot file name');
  writeJsonAtomic(fs, MANIFEST(), m);
  return m;
}

/** Keeps the published snapshot plus the newest previous one; ignores files still in use. */
function cleanup() {
  const m = manifest();
  const files = fs.readdirSync(paths.feeds).filter((f) => FILE_RE.test(f)).sort().reverse();
  const keep = new Set([m?.file, files.find((f) => f !== m?.file)]);
  for (const f of files) {
    if (keep.has(f)) continue;
    try { fs.unlinkSync(path.join(paths.feeds, f)); } catch { /* in use - try next time */ }
  }
  for (const f of fs.readdirSync(paths.feeds)) {
    if (/^candidate-.*\.sqlite(-journal)?$/.test(f)) { try { fs.unlinkSync(path.join(paths.feeds, f)); } catch { } }
  }
}

function status(staleDays) {
  const m = manifest();
  if (!m) return { ready: false, message: 'No feed snapshot published yet.' };
  try {
    const h = openActive();
    try {
      const ageDays = (Date.now() - Date.parse(m.publishedAt)) / 86400000;
      const meta = allMeta(h.db);
      return {
        ready: true, manifest: m, ageDays, stale: !Number.isFinite(ageDays) || ageDays < 0 || ageDays > staleDays,
        sources: meta.filter((x) => !/^NVD:\d{4}$/.test(x.source)),
        nvdYears: meta.filter((x) => /^NVD:\d{4}$/.test(x.source)).map((x) => ({ year: x.source.slice(4), count: x.count, sha256: x.sha256 })),
      };
    } finally { h.db.close(); }
  } catch (e) { return { ready: false, message: e.message }; }
}

module.exports = { manifest, openActive, publish, cleanup, status, sha256File, filePath, FILE_RE };
