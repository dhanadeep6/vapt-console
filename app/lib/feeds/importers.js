'use strict';
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const readline = require('node:readline');
const { ArrayItemExtractor } = require('./json-stream');
const zip = require('./zip');
const { CVE_RE } = require('../util');
const names = require('../names');

function tx(db, fn) {
  db.exec('BEGIN');
  try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
}
async function txAsync(db, fn) {
  db.exec('BEGIN');
  try { const r = await fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
}

// ---------- NVD ----------
const splitCpe = (s) => String(s).split(/(?<!\\):/);

function cvssList(metrics = {}) {
  const out = [];
  for (const [key, ver] of [['cvssMetricV40', '4.0'], ['cvssMetricV31', '3.1'], ['cvssMetricV30', '3.0'], ['cvssMetricV2', '2.0']]) {
    for (const m of metrics[key] || []) {
      out.push({
        version: ver, score: m.cvssData?.baseScore ?? null,
        severity: m.cvssData?.baseSeverity || m.baseSeverity || null,
        vector: m.cvssData?.vectorString || null, source: m.source || null, type: m.type || null,
      });
    }
  }
  return out;
}

function prepareNvd(db) {
  return {
    del: db.prepare('DELETE FROM cpe_ranges WHERE cve = ?'),
    cve: db.prepare('INSERT OR REPLACE INTO cves (id, status, published, description, cvss, cwe, refs) VALUES (?, ?, ?, ?, ?, ?, ?)'),
    rng: db.prepare('INSERT INTO cpe_ranges (product, cve, crit, has_lower, has_upper, complex) VALUES (?, ?, ?, ?, ?, ?)'),
  };
}

function importNvdRecord(st, c) {
  if (!c || !CVE_RE.test(c.id)) throw new Error('Invalid NVD record');
  const cwe = [];
  for (const w of c.weaknesses || []) for (const d of w.description || []) if (/^CWE-\d+$/.test(d.value)) cwe.push(d.value);
  const refs = (c.references || []).slice(0, 15).map((r) => r.url).filter((u) => /^https?:\/\//.test(u));
  st.cve.run(c.id, c.vulnStatus || null, c.published || null,
    ((c.descriptions || []).find((d) => d.lang === 'en') || {}).value || '',
    JSON.stringify(cvssList(c.metrics)), JSON.stringify([...new Set(cwe)]), JSON.stringify(refs));
  st.del.run(c.id);
  for (const conf of c.configurations || []) {
    const complex = (conf.nodes || []).length > 1 || conf.operator === 'AND' ? 1 : 0;
    // VC_NVD_ENV_V7: the non-vulnerable CPEs of an AND configuration are the platforms it must run on.
    const env = complex ? [...new Set((conf.nodes || []).flatMap((n) => (n.negate ? [] : (n.cpeMatch || []).filter((m) => !m.vulnerable).map((m) => m.criteria))))].slice(0, 25) : undefined;
    for (const node of conf.nodes || []) {
      if (node.negate) continue;
      for (const m of node.cpeMatch || []) {
        if (!m.vulnerable) continue;
        const p = splitCpe(m.criteria);
        if (p.length < 6 || p[0] !== 'cpe' || p[1] !== '2.3') continue;
        const crit = { criteria: m.criteria, vsi: m.versionStartIncluding, vse: m.versionStartExcluding, vei: m.versionEndIncluding, vee: m.versionEndExcluding, env: env && env.length ? env : undefined };
        st.rng.run(`${p[2]}:${p[3]}:${p[4]}`, c.id, JSON.stringify(crit), crit.vsi || crit.vse ? 1 : 0, crit.vei || crit.vee ? 1 : 0, complex);
      }
    }
  }
}

/** Streams an NVD .json.gz into the DB, verifying SHA-256 of the uncompressed JSON. */
async function importNvdFile(db, file, expectedSha256) {
  const st = prepareNvd(db);
  const hash = crypto.createHash('sha256');
  return txAsync(db, () => new Promise((resolve, reject) => {
    const ex = new ArrayItemExtractor((item) => importNvdRecord(st, item.cve));
    const gunzip = zlib.createGunzip();
    const input = fs.createReadStream(file);
    const fail = (e) => { input.destroy(); gunzip.destroy(); reject(e); };
    input.on('error', fail);
    gunzip.on('error', fail);
    gunzip.on('data', (chunk) => {
      hash.update(chunk);
      try { ex.write(chunk); } catch (e) { fail(e); }
    });
    gunzip.on('end', () => {
      try {
        ex.end();
        const actual = hash.digest('hex');
        if (expectedSha256 && actual.toLowerCase() !== expectedSha256.toLowerCase()) throw new Error('NVD SHA-256 mismatch: data rejected');
        if (!ex.count) throw new Error('NVD archive contained no records');
        resolve({ count: ex.count, sha256: actual });
      } catch (e) { reject(e); }
    });
    input.pipe(gunzip);
  }));
}

// ---------- Microsoft MSRC CVRF ----------
function importMsrcDoc(db, doc, releaseId) {
  if (!doc || !Array.isArray(doc.Vulnerability) || !doc.ProductTree) throw new Error(`Invalid Microsoft bulletin ${releaseId}`);
  const productNames = new Map((doc.ProductTree.FullProductName || []).map((p) => [p.ProductID, p.Value]));
  const ins = db.prepare('INSERT INTO msrc (product, cve, title, severity, cvss, fixed_build, kb, url, exploited, release) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
  let n = 0;
  for (const v of doc.Vulnerability) {
    if (!CVE_RE.test(v.CVE || '')) continue;
    const sev = {}, score = {};
    let exploited = 0;
    for (const t of v.Threats || []) {
      const d = t.Description?.Value || '';
      if (Number(t.Type) === 3) for (const id of t.ProductID || []) sev[id] = d;
      if (Number(t.Type) === 1 && /Exploited:\s*Yes/i.test(d)) exploited = 1;
    }
    for (const s of v.CVSSScoreSets || []) for (const id of s.ProductID || []) score[id] = s.BaseScore;
    for (const r of v.Remediations || []) {
      if (Number(r.Type) !== 2) continue;
      for (const id of r.ProductID || []) {
        const product = productNames.get(id);
        if (!product) continue;
        const kb = r.Description?.Value || null;
        ins.run(product, v.CVE, v.Title?.Value || '', sev[id] || null, Number.isFinite(Number(score[id])) ? Number(score[id]) : null,
          r.FixedBuild || null, kb && /^\d+$/.test(kb) ? `KB${kb}` : kb, /^https:\/\//.test(r.URL || '') ? r.URL : null, exploited, releaseId);
        n++;
      }
    }
  }
  return n;
}

// ---------- OSV ----------
function importOsvZip(db, file, ecosystemBase) {
  const ins = db.prepare('INSERT INTO osv (ecosystem, name, id, body) VALUES (?, ?, ?, ?)');
  let records = 0, rows = 0, withdrawn = 0;
  tx(db, () => {
    for (const e of zip.entries(file)) {
      if (!e.name.endsWith('.json')) continue;
      const v = JSON.parse(e.read().toString('utf8'));
      if (!v.id) throw new Error(`OSV record without id in ${e.name}`);
      records++;
      if (v.withdrawn) { withdrawn++; continue; }
      for (const a of v.affected || []) {
        const eco = a.package?.ecosystem, name = a.package?.name;
        if (!eco || !name || eco.split(':')[0] !== ecosystemBase) continue;
        ins.run(eco, name, v.id, JSON.stringify({
          id: v.id, aliases: v.aliases || [], upstream: v.upstream || [], related: v.related || [],
          summary: (v.summary || v.details || '').slice(0, 600), severity: Array.isArray(v.severity) && v.severity.length ? v.severity : (v.database_specific?.severity || null), /* VC_V14_LINUX: keep Ubuntu/Debian priority */
          affected: { ranges: a.ranges || [], versions: (a.versions || []).slice(0, 5000), ecosystem_specific: a.ecosystem_specific || null },
          published: v.published || null,
        }));
        rows++;
      }
    }
  });
  if (!records) throw new Error(`OSV ${ecosystemBase} archive is empty`);
  return { records, rows, withdrawn };
}

// ---------- CISA KEV ----------
function importKev(db, json) {
  const list = json?.vulnerabilities;
  if (!Array.isArray(list) || !list.length) throw new Error('KEV catalog is empty or malformed');
  tx(db, () => {
    db.exec('DELETE FROM kev');
    const ins = db.prepare('INSERT OR REPLACE INTO kev (id, body) VALUES (?, ?)');
    for (const v of list) {
      if (!CVE_RE.test(v.cveID || '')) throw new Error('KEV entry with invalid CVE id');
      ins.run(v.cveID, JSON.stringify({ vendor: v.vendorProject, product: v.product, name: v.vulnerabilityName, dateAdded: v.dateAdded, dueDate: v.dueDate, requiredAction: v.requiredAction, ransomware: v.knownRansomwareCampaignUse }));
    }
  });
  return { count: list.length, catalogVersion: json.catalogVersion || null, released: json.dateReleased || null };
}

// ---------- FIRST EPSS ----------
async function importEpss(db, file) {
  let n = 0, model = null, scoreDate = null;
  await txAsync(db, async () => {
    db.exec('DELETE FROM epss');
    const ins = db.prepare('INSERT OR REPLACE INTO epss (id, score, percentile) VALUES (?, ?, ?)');
    const gunzip = zlib.createGunzip();
    fs.createReadStream(file).on('error', (e) => gunzip.destroy(e)).pipe(gunzip);
    for await (const raw of readline.createInterface({ input: gunzip, crlfDelay: Infinity })) {
      const line = raw.trim();
      if (!line) continue;
      if (line.startsWith('#')) {
        model = (line.match(/model_version:([^,]+)/) || [])[1] || model;
        scoreDate = (line.match(/score_date:([^,]+)/) || [])[1] || scoreDate;
        continue;
      }
      if (line.startsWith('cve,')) continue;
      const [id, s, p] = line.split(',');
      const score = Number(s), pct = Number(p);
      if (!CVE_RE.test(id) || !(score >= 0 && score <= 1) || !(pct >= 0 && pct <= 1)) throw new Error('Invalid EPSS row');
      ins.run(id, score, pct);
      n++;
    }
    if (!n) throw new Error('EPSS file is empty');
  });
  return { count: n, model, scoreDate };
}

// ---------- CVE List (CVE JSON 5) ----------
// Stores each record's affected[] entries exactly as published by the CNA (and ADP containers).
// Nothing is interpreted here except name normalisation used for lookup.
function pickMetric(metrics) {
  for (const key of ['cvssV4_0', 'cvssV3_1', 'cvssV3_0']) {
    const m = (metrics || []).find((x) => x && x[key]);
    if (m) return { score: Number(m[key].baseScore), severity: m[key].baseSeverity || null };
  }
  return { score: null, severity: null };
}

function prepareCve5(db) {
  return {
    rec: db.prepare('INSERT OR REPLACE INTO cve5_records (id, assigner, date_updated, title, description, severity, cvss, refs) VALUES (?,?,?,?,?,?,?,?)'),
    aff: db.prepare('INSERT INTO cve5_affected (cve, source, vendor, product, vendor_norm, product_norm, entry) VALUES (?,?,?,?,?,?,?)'),
  };
}

/** Returns 'published' | 'rejected' | 'invalid'. */
function importCve5Record(st, rec, catalog) {
  const id = rec?.cveMetadata?.cveId;
  if (!CVE_RE.test(id || '')) return 'invalid';
  if (String(rec.cveMetadata.state || '').toUpperCase() !== 'PUBLISHED') return 'rejected';
  const cna = rec.containers?.cna || {};
  const desc = ((cna.descriptions || []).find((d) => /^en/i.test(d.lang || '')) || (cna.descriptions || [])[0] || {}).value || '';
  let metric = pickMetric(cna.metrics);
  for (const adp of rec.containers?.adp || []) if (metric.score === null) metric = pickMetric(adp.metrics);
  const refs = (cna.references || []).map((r) => r.url).filter((u) => /^https?:\/\//.test(u || '')).slice(0, 10);
  const assigner = rec.cveMetadata.assignerShortName || cna.providerMetadata?.shortName || '';
  st.rec.run(id, assigner, rec.cveMetadata.dateUpdated || null, String(cna.title || '').slice(0, 300), desc.slice(0, 2000),
    metric.severity, Number.isFinite(metric.score) ? metric.score : null, JSON.stringify(refs));
  const containers = [['cna:' + assigner, cna], ...(rec.containers?.adp || []).map((a) => ['adp:' + (a.providerMetadata?.shortName || 'unknown'), a])];
  for (const [source, c] of containers) {
    for (const a of c.affected || []) {
      const product = a.product || a.packageName;
      if (!product) continue;
      const vendor = a.vendor || '';
      const vn = names.normVendor(vendor), pn = names.normProduct(product);
      st.aff.run(id, source, vendor, product, vn, pn, JSON.stringify({
        platforms: a.platforms || [], versions: a.versions || [], defaultStatus: a.defaultStatus || null,
        cpes: a.cpes || [], packageName: a.packageName || null, collectionURL: a.collectionURL || null,
        modules: a.modules || [], programFiles: a.programFiles || [],
      }));
      const k = `${vn}\u0000${pn}`;
      const cur = catalog.get(k);
      if (cur) cur.records++; else catalog.set(k, { vn, pn, vendor, product, records: 1 });
    }
  }
  return 'published';
}

/**
 * Imports a CVE List release archive. Handles both layouts: JSON files directly inside the archive,
 * or an inner ZIP (e.g. "*.zip.zip"), which is streamed to disk first.
 */
async function importCveList(db, file, workDir, log = () => {}) {
  let source = file, inner = null;
  const listing = zip.list(file);
  const hasJson = listing.some((e) => /CVE-\d{4}-\d+\.json$/i.test(e.name));
  if (!hasJson) {
    const z = listing.filter((e) => /\.zip$/i.test(e.name)).sort((a, b) => b.size - a.size)[0];
    if (!z) throw new Error('CVE List archive contains neither CVE JSON files nor an inner ZIP');
    inner = path.join(workDir, 'cvelist-inner.zip');
    log(`CVE List: extracting inner archive ${z.name} (${Math.round(z.size / 1048576)} MB)`);
    await zip.extractEntry(file, z.name, inner);
    source = inner;
  }
  const stats = { published: 0, rejected: 0, invalid: 0, affectedRows: 0 };
  const catalog = new Map();
  try {
    tx(db, () => {
      db.exec('DELETE FROM cve5_records; DELETE FROM cve5_affected; DELETE FROM cve5_products;');
      const st = prepareCve5(db);
      for (const e of zip.entries(source)) {
        if (!/CVE-\d{4}-\d+\.json$/i.test(e.name)) continue;
        let rec;
        try { rec = JSON.parse(e.read().toString('utf8')); } catch { stats.invalid++; continue; }
        stats[importCve5Record(st, rec, catalog)]++;
        if ((stats.published + stats.rejected) % 50000 === 0) log(`CVE List: ${stats.published + stats.rejected} records processed`);
      }
      const ins = db.prepare('INSERT OR REPLACE INTO cve5_products (vendor_norm, product_norm, vendor, product, records) VALUES (?,?,?,?,?)');
      for (const p of catalog.values()) ins.run(p.vn, p.pn, p.vendor, p.product, p.records);
      stats.affectedRows = db.prepare('SELECT count(*) n FROM cve5_affected').get().n;
      if (!stats.published) throw new Error('CVE List archive contained no published records');
    });
  } finally {
    if (inner) fs.rmSync(inner, { force: true });
  }
  stats.products = catalog.size;
  return stats;
}

module.exports = { importNvdFile, importNvdRecord, prepareNvd, importMsrcDoc, importOsvZip, importKev, importEpss, importCve5Record, importCveList, cvssList, tx };
