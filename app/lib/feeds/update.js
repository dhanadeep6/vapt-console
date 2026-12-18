'use strict';
// Feed updater - runs in its OWN child process.
// It never loads assets, credentials, inventory or scan results. It only downloads public datasets
// from an allow-listed set of publishers, verifies them, and publishes a new local snapshot.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const { DatabaseSync } = require('node:sqlite');
const paths = require('../paths');
const schema = require('./schema');
const imp = require('./importers');
const snap = require('./snapshot');
const eolImport = require('./eol-import');
const { sleep } = require('../util');

const ALLOWED_HOSTS = new Set([
  'endoflife.date', // VC_EOL_V10
  'nvd.nist.gov', 'www.cisa.gov', 'epss.empiricalsecurity.com', 'api.msrc.microsoft.com', 'storage.googleapis.com',
  // CVE List (CVEProject/cvelistV5 GitHub releases): release index + asset download redirects
  'api.github.com', 'github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com',
]);
const CVE_LIST_RELEASES = 'https://api.github.com/repos/CVEProject/cvelistV5/releases/latest';
const send = (m) => { if (process.send) process.send(m); else if (m.type === 'log') console.log(m.message); };
const log = (message) => send({ type: 'log', message });

async function request(url, { accept = 'application/json' } = {}) {
  for (let hop = 0; hop < 6; hop++) {
    const u = new URL(url);
    if (u.protocol !== 'https:' || !ALLOWED_HOSTS.has(u.hostname)) throw new Error(`Blocked: ${u.hostname} is not an approved feed publisher`);
    const res = await fetch(url, { redirect: 'manual', headers: { Accept: accept, 'User-Agent': 'VC-FeedUpdater/4' }, signal: AbortSignal.timeout(60 * 60 * 1000) });
    send({ type: 'outbound', method: 'GET', host: u.hostname, path: u.pathname, status: res.status, bytes: Number(res.headers.get('content-length')) || null });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      await res.body?.cancel();
      url = new URL(res.headers.get('location'), url).href;
      continue;
    }
    if (!res.ok) { await res.body?.cancel(); throw new Error(`HTTP ${res.status} from ${u.hostname}${u.pathname}`); }
    return res;
  }
  throw new Error('Too many redirects');
}

async function withRetry(label, fn) {
  for (let i = 1; ; i++) {
    try { return await fn(); } catch (e) {
      if (i >= 3 || /Blocked|SHA-256|MD5 mismatch|Invalid|malformed/i.test(e.message)) throw e;
      log(`${label}: attempt ${i} failed (${e.message}) - retrying`);
      await sleep(5000 * i);
    }
  }
}

/** Downloads to dest. Verifies the publisher MD5 header (GCS) and/or an expected SHA-256 when available. */
async function download(url, dest, { sha256 } = {}) {
  return withRetry(path.basename(dest), async () => {
    const res = await request(url, { accept: '*/*' });
    const md5Header = (res.headers.get('x-goog-hash') || '').match(/md5=([A-Za-z0-9+/=]+)/);
    const md5 = crypto.createHash('md5'), sha = crypto.createHash('sha256');
    const tmp = dest + '.part';
    await pipeline(Readable.fromWeb(res.body), async function* (src) { for await (const c of src) { md5.update(c); sha.update(c); yield c; } }, fs.createWriteStream(tmp));
    const size = fs.statSync(tmp).size;
    if (!size) throw new Error('Empty download');
    const integrity = [];
    if (md5Header) {
      if (md5.digest('base64') !== md5Header[1]) { fs.rmSync(tmp, { force: true }); throw new Error(`MD5 mismatch for ${path.basename(dest)} - publisher checksum did not match`); }
      integrity.push('Publisher MD5 verified (Google Cloud Storage)');
    }
    const actual = sha.digest('hex');
    if (sha256) {
      if (actual !== sha256.toLowerCase()) { fs.rmSync(tmp, { force: true }); throw new Error(`SHA-256 mismatch for ${path.basename(dest)} - publisher digest did not match`); }
      integrity.push('Publisher SHA-256 verified');
    }
    fs.renameSync(tmp, dest);
    return { size, sha256: actual, integrity: integrity.join('; ') || 'TLS only' };
  });
}

const getJson = (url) => withRetry(url, async () => (await request(url, { accept: url.includes('api.github.com') ? 'application/vnd.github+json' : 'application/json' })).json());
function count(db, sql) { return db.prepare(sql).get().n; }

/** CVE List: downloads the latest full release only when the published release changed. */
async function updateCveList(db, cfg) {
  if (cfg.feeds.cveListEnabled === false) {
    imp.tx(db, () => db.exec('DELETE FROM cve5_records; DELETE FROM cve5_affected; DELETE FROM cve5_products;'));
    schema.putMeta(db, 'CVE List', { enabled: false, count: 0, checkedAt: new Date().toISOString() });
    log('CVE List: disabled in Settings - data removed from the snapshot');
    return null;
  }
  const rel = await getJson(CVE_LIST_RELEASES);
  const assets = (rel.assets || []).filter((a) => /all_CVEs.*\.zip$/i.test(a.name || '') && a.browser_download_url);
  const asset = assets.sort((a, b) => (b.size || 0) - (a.size || 0))[0];
  if (!asset) throw new Error(`CVE List release ${rel.tag_name || '?'} has no all_CVEs archive`);
  const old = schema.getMeta(db, 'CVE List');
  const have = count(db, 'SELECT count(*) n FROM cve5_records');
  if (old && old.release === rel.tag_name && old.asset === asset.name && have > 0) {
    schema.putMeta(db, 'CVE List', { ...old, checkedAt: new Date().toISOString() });
    log(`CVE List: release ${rel.tag_name} unchanged - existing data kept`);
    return old.count;
  }
  const digest = (String(asset.digest || '').match(/^sha256:([a-f0-9]{64})$/i) || [])[1];
  log(`CVE List: downloading ${asset.name} (${Math.round((asset.size || 0) / 1048576)} MB) from release ${rel.tag_name}`);
  const file = path.join(paths.downloads, 'cvelist-release.zip');
  const d = await download(asset.browser_download_url, file, { sha256: digest });
  try {
    const st = await imp.importCveList(db, file, paths.downloads, log);
    schema.putMeta(db, 'CVE List', {
      enabled: true, count: st.published, rejectedSkipped: st.rejected, invalidSkipped: st.invalid, affectedRows: st.affectedRows, products: st.products,
      release: rel.tag_name, asset: asset.name, publishedAt: rel.published_at || null, checkedAt: new Date().toISOString(),
      integrity: `${d.integrity}; ZIP CRC-32 verified`,
    });
    log(`CVE List: ${st.published} published records, ${st.affectedRows} affected-product entries, ${st.products} product names (${st.rejected} rejected skipped)`);
    return st.published;
  } finally { fs.rmSync(file, { force: true }); }
}

async function run(settings, force = false) {
  const cfg = settings.feeds;
  const lock = path.join(paths.feeds, 'update.lock');
  let fd;
  try { fd = fs.openSync(lock, 'wx'); } catch {
    const age = Date.now() - fs.statSync(lock).mtimeMs;
    if (age < 12 * 3600e3) throw new Error('Another feed update is already running');
    fs.unlinkSync(lock); fd = fs.openSync(lock, 'wx');
  }
  const name = `candidate-${Date.now()}-${crypto.randomBytes(3).toString('hex')}.sqlite`;
  const candidate = path.join(paths.feeds, name);
  let db = null;
  const report = { checks: [], sources: {} };
  const check = (n, ok, detail, level = ok ? 'pass' : 'fail') => { report.checks.push({ name: n, level, detail }); log(`[verify] ${level.toUpperCase()} ${n}: ${detail}`); };
  try {
    const prev = snap.manifest();
    const prevMeta = {};
    if (prev && fs.existsSync(snap.filePath(prev))) {
      log(`Copying current snapshot ${prev.file} as the starting point (unchanged sources are reused).`);
      fs.copyFileSync(snap.filePath(prev), candidate);
      const p = new DatabaseSync(candidate, { readOnly: true });
      for (const m of schema.allMeta(p)) prevMeta[m.source] = m;
      p.close();
    }
    db = new DatabaseSync(candidate);
    schema.create(db);

    // ---- 1. NVD annual feeds (SHA-256 verified) ----
    const thisYear = new Date().getFullYear();
    let nvdChanged = 0;
    for (let y = cfg.startYear; y <= thisYear; y++) {
      const base = `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-${y}`;
      const metaText = await withRetry(`NVD ${y} meta`, async () => (await request(base + '.meta', { accept: 'text/plain' })).text());
      const sha = (metaText.match(/^sha256:\s*([A-Fa-f0-9]{64})\s*$/m) || [])[1];
      if (!sha) throw new Error(`NVD ${y}: metadata has no SHA-256`);
      const old = schema.getMeta(db, `NVD:${y}`);
      if (old && old.sha256 && old.sha256.toLowerCase() === sha.toLowerCase() && old.schema >= 2 /* VC_NVD_SCHEMA_V7 */) { log(`NVD ${y}: unchanged`); continue; }
      log(`NVD ${y}: downloading`);
      const gz = path.join(paths.downloads, `nvdcve-2.0-${y}.json.gz`);
      await download(base + '.json.gz', gz);
      const r = await imp.importNvdFile(db, gz, sha);
      schema.putMeta(db, `NVD:${y}`, { sha256: sha.toLowerCase(), schema: 2, count: r.count, checkedAt: new Date().toISOString(), integrity: 'Publisher SHA-256 verified' });
      log(`NVD ${y}: ${r.count} records imported, SHA-256 verified`);
      nvdChanged++;
      fs.rmSync(gz, { force: true });
    }
    for (const m of schema.allMeta(db)) if (/^NVD:\d{4}$/.test(m.source) && Number(m.source.slice(4)) < cfg.startYear) db.prepare('DELETE FROM meta WHERE source = ?').run(m.source);
    const nvdCount = count(db, 'SELECT count(*) n FROM cves');
    schema.putMeta(db, 'NVD', { count: nvdCount, startYear: cfg.startYear, endYear: thisYear, changedYears: nvdChanged, checkedAt: new Date().toISOString(), integrity: 'Publisher SHA-256 per year' });
    report.sources.NVD = nvdCount;

    // ---- 2. CISA KEV ----
    log('CISA KEV: downloading catalog');
    const kev = imp.importKev(db, await getJson('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'));
    schema.putMeta(db, 'KEV', { ...kev, checkedAt: new Date().toISOString(), integrity: 'TLS + schema validation' });
    report.sources.KEV = kev.count;

    // ---- 3. FIRST EPSS ----
    log('FIRST EPSS: downloading daily scores');
    const epssFile = path.join(paths.downloads, 'epss_scores-current.csv.gz');
    await download('https://epss.empiricalsecurity.com/epss_scores-current.csv.gz', epssFile);
    const epss = await imp.importEpss(db, epssFile);
    schema.putMeta(db, 'EPSS', { ...epss, checkedAt: new Date().toISOString(), integrity: 'TLS + row validation' });
    report.sources.EPSS = epss.count;
    fs.rmSync(epssFile, { force: true });

    // ---- 4. Microsoft security bulletins (CVRF) ----
    log('Microsoft: downloading bulletin index');
    const idx = await getJson('https://api.msrc.microsoft.com/cvrf/v3.0/updates');
    const months = (idx.value || []).filter((u) => /^\d{4}-[A-Za-z]{3}$/.test(u.ID))
      .sort((a, b) => new Date(b.InitialReleaseDate) - new Date(a.InitialReleaseDate)).slice(0, cfg.msrcMonths);
    if (!months.length) throw new Error('Microsoft bulletin index is empty');
    imp.tx(db, () => db.exec('DELETE FROM msrc'));
    let msrcRows = 0;
    const msrcSkipped = [];
    for (const m of months) {
      log(`Microsoft ${m.ID}: downloading`);
      const doc = await getJson(`https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${m.ID}`);
      // VC_MSRC_SKIP_V101: an unreadable month is skipped, not fatal.
      try { msrcRows += imp.tx(db, () => imp.importMsrcDoc(db, doc, m.ID)); }
      catch (e) { msrcSkipped.push(m.ID); log(`Microsoft ${m.ID}: skipped - ${e.message}`); }
    }
    if (msrcSkipped.length) check('Microsoft bulletins', true, `${msrcSkipped.length} month(s) skipped (unreadable format): ${msrcSkipped.join(', ')}`, 'warn');
    schema.putMeta(db, 'MSRC', { count: msrcRows, skipped: msrcSkipped, months: months.map((m) => m.ID), checkedAt: new Date().toISOString(), integrity: 'TLS + structure validation' });
    report.sources.MSRC = msrcRows;

    // ---- 5. OSV ecosystem archives (complete downloads, never per-package queries) ----
    imp.tx(db, () => { db.exec('DELETE FROM osv'); db.exec("DELETE FROM meta WHERE source LIKE 'OSV:%'"); });
    for (const eco of cfg.osvEcosystems) {
      log(`OSV ${eco}: downloading complete archive`);
      const zipFile = path.join(paths.downloads, `osv-${eco}.zip`);
      const d = await download(`https://storage.googleapis.com/osv-vulnerabilities/${encodeURIComponent(eco)}/all.zip`, zipFile);
      const r = imp.importOsvZip(db, zipFile, eco);
      schema.putMeta(db, `OSV:${eco}`, { count: r.records, rows: r.rows, withdrawn: r.withdrawn, checkedAt: new Date().toISOString(), integrity: d.integrity });
      report.sources[`OSV:${eco}`] = r.records;
      log(`OSV ${eco}: ${r.records} advisories (${d.integrity})`);
      fs.rmSync(zipFile, { force: true });
    }

    // ---- 5b. End-of-life data: only the product slugs named in the naming configuration (public names, no inventory) ----
    try {
      eolImport.create(db);
      let ids = [];
      try { ids = JSON.parse(fs.readFileSync(path.join(paths.config, 'product-identities.json'), 'utf8')).identities || []; } catch { ids = []; }
      const slugs = eolImport.slugsFrom(ids);
      let eolRows = 0;
      for (const slug of slugs) {
        try { eolRows += eolImport.importProduct(db, slug, await getJson(`https://endoflife.date/api/${slug}.json`)); }
        catch (e) { log(`End-of-life ${slug}: ${e.message} - previous data kept`); }
      }
      schema.putMeta(db, 'EOL', { count: eolRows, products: slugs.length, checkedAt: new Date().toISOString(), integrity: 'TLS + structure validation' });
      log(`End-of-life data: ${eolRows} release cycles for ${slugs.length} products`);
    } catch (e) { check('End-of-life data', false, e.message, 'warn'); }

    // ---- 6. CVE List (publisher-supplied affected products/versions) ----
    // A failure here keeps the previous CVE List data instead of blocking the other sources.
    try {
      const n = await updateCveList(db, settings);
      if (n !== null) report.sources['CVE List'] = n;
    } catch (e) {
      const old = schema.getMeta(db, 'CVE List');
      check('CVE List update', false, `${e.message}. ${old?.release ? `Previous CVE List data (release ${old.release}) is kept.` : 'No CVE List data is available.'}`, 'warn');
    }

    // ---- 7. Verification ----
    for (const [src, n] of Object.entries(report.sources)) {
      check(`${src} not empty`, n > 0, `${n} records`);
      const before = prevMeta[src]?.count;
      if (before) {
        const drop = ((before - n) / before) * 100;
        check(`${src} record count stable`, force || drop <= cfg.maxDropPercent,
          `${before} -> ${n} (${drop > 0 ? '-' : '+'}${Math.abs(drop).toFixed(1)}%)${force && drop > cfg.maxDropPercent ? ' - accepted by forced update' : ''}`,
          drop > cfg.maxDropPercent ? (force ? 'warn' : 'fail') : 'pass');
      }
    }
    const ratio = (sql) => { const r = db.prepare(sql).get(); return r.total ? r.hit / r.total : 1; };
    const yr = cfg.startYear;
    const kevRatio = ratio(`SELECT count(*) total, sum(EXISTS(SELECT 1 FROM cves c WHERE c.id = k.id)) hit FROM kev k WHERE CAST(substr(k.id, 5, 4) AS INTEGER) >= ${yr}`);
    check('KEV CVEs present in NVD (cross-source)', kevRatio >= 0.5, `${(kevRatio * 100).toFixed(1)}%`, kevRatio >= 0.95 ? 'pass' : kevRatio >= 0.5 ? 'warn' : 'fail');
    const msrcRatio = ratio(`SELECT count(*) total, sum(EXISTS(SELECT 1 FROM cves c WHERE c.id = m.cve)) hit FROM (SELECT DISTINCT cve FROM msrc) m WHERE CAST(substr(m.cve, 5, 4) AS INTEGER) >= ${yr}`);
    check('Microsoft CVEs present in NVD (cross-source)', msrcRatio >= 0.5, `${(msrcRatio * 100).toFixed(1)}%`, msrcRatio >= 0.9 ? 'pass' : msrcRatio >= 0.5 ? 'warn' : 'fail');
    if (count(db, 'SELECT count(*) n FROM cve5_records')) {
      const kevInList = ratio(`SELECT count(*) total, sum(EXISTS(SELECT 1 FROM cve5_records c WHERE c.id = k.id)) hit FROM kev k`);
      check('KEV CVEs present in CVE List (cross-source)', kevInList >= 0.5, `${(kevInList * 100).toFixed(1)}%`, kevInList >= 0.95 ? 'pass' : kevInList >= 0.5 ? 'warn' : 'fail');
    }
    const integ = Object.values(db.prepare('PRAGMA integrity_check').get())[0];
    check('SQLite integrity', integ === 'ok', integ);
    schema.putMeta(db, 'VERIFY', { checks: report.checks, at: new Date().toISOString() });
    if (report.checks.some((c) => c.level === 'fail')) throw new Error('Verification failed - the new data was NOT published; the previous snapshot stays active');

    db.exec('ANALYZE');
    db.close(); db = null;
    const finalName = `snapshot-${new Date().toISOString().replace(/[:.]/g, '-')}.sqlite`;
    const finalPath = path.join(paths.feeds, finalName);
    fs.renameSync(candidate, finalPath);
    const sha256 = await snap.sha256File(finalPath);
    const m = snap.publish(finalPath, { sha256, origin: 'online-update', sources: report.sources, verification: report.checks });
    snap.cleanup();
    log(`Published ${m.file} (SHA-256 ${sha256.slice(0, 16)}...)`);
    return m;
  } catch (e) {
    if (db) { try { db.close(); } catch { } }
    fs.rmSync(candidate, { force: true });
    throw e;
  } finally {
    fs.closeSync(fd);
    fs.rmSync(lock, { force: true });
  }
}

if (require.main === module) {
  process.once('message', async ({ settings, force }) => {
    try {
      const m = await run(settings, force);
      send({ type: 'done', ok: true, manifest: m });
    } catch (e) {
      log(`FAILED: ${e.message}`);
      send({ type: 'done', ok: false, error: e.message });
    }
    process.disconnect?.();
  });
}

module.exports = { run, updateCveList, download, ALLOWED_HOSTS };
