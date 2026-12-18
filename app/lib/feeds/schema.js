'use strict';
// Feed snapshot database schema (one immutable SQLite file per published snapshot).
function create(db) {
  db.exec(`
    PRAGMA journal_mode = OFF;
    PRAGMA synchronous = OFF;
    CREATE TABLE IF NOT EXISTS cves (id TEXT PRIMARY KEY, status TEXT, published TEXT, description TEXT, cvss TEXT, cwe TEXT, refs TEXT);
    CREATE TABLE IF NOT EXISTS cpe_ranges (product TEXT, cve TEXT, crit TEXT, has_lower INTEGER, has_upper INTEGER, complex INTEGER);
    CREATE INDEX IF NOT EXISTS cpe_product ON cpe_ranges(product);
    CREATE INDEX IF NOT EXISTS cpe_cve ON cpe_ranges(cve);
    CREATE TABLE IF NOT EXISTS msrc (product TEXT, cve TEXT, title TEXT, severity TEXT, cvss REAL, fixed_build TEXT, kb TEXT, url TEXT, exploited INTEGER, release TEXT);
    CREATE INDEX IF NOT EXISTS msrc_product ON msrc(product);
    CREATE TABLE IF NOT EXISTS osv (ecosystem TEXT, name TEXT, id TEXT, body TEXT);
    CREATE INDEX IF NOT EXISTS osv_pkg ON osv(ecosystem, name);
    CREATE TABLE IF NOT EXISTS kev (id TEXT PRIMARY KEY, body TEXT);
    CREATE TABLE IF NOT EXISTS epss (id TEXT PRIMARY KEY, score REAL, percentile REAL);
    CREATE TABLE IF NOT EXISTS meta (source TEXT PRIMARY KEY, body TEXT);
    -- CVE List (CVE JSON 5): publisher-supplied affected products/versions, kept as published.
    CREATE TABLE IF NOT EXISTS cve5_records (id TEXT PRIMARY KEY, assigner TEXT, date_updated TEXT, title TEXT, description TEXT, severity TEXT, cvss REAL, refs TEXT);
    CREATE TABLE IF NOT EXISTS cve5_affected (cve TEXT, source TEXT, vendor TEXT, product TEXT, vendor_norm TEXT, product_norm TEXT, entry TEXT);
    CREATE INDEX IF NOT EXISTS cve5_aff_vp ON cve5_affected(vendor_norm, product_norm);
    CREATE INDEX IF NOT EXISTS cve5_aff_cve ON cve5_affected(cve);
    CREATE TABLE IF NOT EXISTS cve5_products (vendor_norm TEXT, product_norm TEXT, vendor TEXT, product TEXT, records INTEGER, PRIMARY KEY (vendor_norm, product_norm));
  `);
}
function putMeta(db, source, value) {
  db.prepare('INSERT OR REPLACE INTO meta (source, body) VALUES (?, ?)').run(source, JSON.stringify(value));
}
function getMeta(db, source) {
  const r = db.prepare('SELECT body FROM meta WHERE source = ?').get(source);
  return r ? JSON.parse(r.body) : null;
}
function allMeta(db) {
  return db.prepare('SELECT source, body FROM meta ORDER BY source').all().map((r) => ({ source: r.source, ...JSON.parse(r.body) }));
}
module.exports = { create, putMeta, getMeta, allMeta };
