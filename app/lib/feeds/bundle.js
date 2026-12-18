'use strict';
// Offline ("air-gapped") feed transfer: export the verified snapshot from an internet-connected
// copy of this app, carry it over, and import it here. Integrity: SHA-256 of the database file.
// Authenticity: optional HMAC-SHA256 signature with a shared bundle key.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const paths = require('../paths');
const snap = require('./snapshot');
const schema = require('./schema');
const { writeJsonAtomic } = require('../util');

const FORMAT = 'vc-feed-bundle/1';

function canonical(m) {
  const { hmac, ...rest } = m;
  return JSON.stringify(rest, Object.keys(rest).sort());
}
const sign = (m, key) => crypto.createHmac('sha256', key).update(canonical(m)).digest('hex');

function checkFolder(folder) {
  const f = path.resolve(String(folder || ''));
  if (!path.isAbsolute(String(folder || '')) || !fs.existsSync(f) || !fs.statSync(f).isDirectory()) throw new Error('Enter an existing absolute folder path, e.g. E:\\FeedTransfer');
  return f;
}

async function exportBundle(folder, key) {
  const dir = checkFolder(folder);
  const m = snap.manifest();
  if (!m) throw new Error('Nothing to export - no snapshot has been published yet');
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const dbName = `vc-feeds-${stamp}.sqlite`;
  const target = path.join(dir, dbName);
  await fs.promises.copyFile(snap.filePath(m), target);
  const sha256 = await snap.sha256File(target);
  if (m.sha256 && m.sha256 !== sha256) { fs.rmSync(target, { force: true }); throw new Error('Copied file does not match the published SHA-256 - export aborted'); }
  const bundle = { format: FORMAT, file: dbName, sha256, createdAt: new Date().toISOString(), snapshotPublishedAt: m.publishedAt, sources: m.sources || null, verification: m.verification || null };
  if (key) bundle.hmac = sign(bundle, key);
  const manifestPath = path.join(dir, `vc-feeds-${stamp}.manifest.json`);
  writeJsonAtomic(fs, manifestPath, bundle);
  return { manifestPath, databasePath: target, signed: !!key, sha256 };
}

async function importBundle(manifestPath, key) {
  const mp = path.resolve(String(manifestPath || ''));
  if (!/\.manifest\.json$/i.test(mp) || !fs.existsSync(mp)) throw new Error('Select the *.manifest.json file of an exported bundle');
  const b = JSON.parse(fs.readFileSync(mp, 'utf8'));
  if (b.format !== FORMAT || !/^vc-feeds-[A-Za-z0-9-]+\.sqlite$/.test(b.file || '') || !/^[a-f0-9]{64}$/.test(b.sha256 || '')) throw new Error('Not a valid VC feed bundle manifest');
  let signed = false;
  if (key) {
    if (!b.hmac) throw new Error('Bundle is unsigned but a bundle signing key is configured - rejected');
    const a = Buffer.from(b.hmac, 'hex'), e = Buffer.from(sign(b, key), 'hex');
    if (a.length !== e.length || !crypto.timingSafeEqual(a, e)) throw new Error('Bundle signature is INVALID - it was modified or signed with a different key. Rejected.');
    signed = true;
  }
  const src = path.join(path.dirname(mp), b.file);
  if (!fs.existsSync(src)) throw new Error(`Bundle database ${b.file} not found next to the manifest`);
  const candidate = path.join(paths.feeds, `candidate-import-${Date.now()}.sqlite`);
  await fs.promises.copyFile(src, candidate);
  try {
    const sha = await snap.sha256File(candidate);
    if (sha !== b.sha256) throw new Error('SHA-256 mismatch - the bundle file is corrupt or was altered. Rejected.');
    const db = new DatabaseSync(candidate, { readOnly: true });
    try {
      const ok = Object.values(db.prepare('PRAGMA quick_check').get())[0];
      if (ok !== 'ok') throw new Error(`Database check failed: ${ok}`);
      for (const t of ['cves', 'cpe_ranges', 'msrc', 'osv', 'kev', 'epss', 'meta']) {
        if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(t)) throw new Error(`Bundle is missing table ${t}`);
      }
      if (!schema.getMeta(db, 'NVD') || !schema.getMeta(db, 'KEV')) throw new Error('Bundle is missing required source metadata');
    } finally { db.close(); }
    const finalPath = path.join(paths.feeds, `snapshot-${new Date().toISOString().replace(/[:.]/g, '-')}.sqlite`);
    fs.renameSync(candidate, finalPath);
    const m = snap.publish(finalPath, { sha256: sha, origin: 'bundle-import', signed, bundleCreatedAt: b.createdAt, sources: b.sources, verification: b.verification });
    snap.cleanup();
    return { manifest: m, signed };
  } catch (e) {
    fs.rmSync(candidate, { force: true });
    throw e;
  }
}

module.exports = { exportBundle, importBundle, sign, FORMAT };
