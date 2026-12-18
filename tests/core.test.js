'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
process.env.VC_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-core-'));
const fx = require('./fixtures');
const v = require('../app/lib/version');

test.after(() => fs.rmSync(process.env.VC_DATA_DIR, { recursive: true, force: true }));

test('numeric / installer versions', () => {
  assert.equal(v.numeric('10.0.20348.5761', '10.0.20348.5870'), -1);
  assert.equal(v.numeric('1.0', '1.0.0'), 0);
  assert.equal(v.numeric('1.0rc1', '1.0'), null);
  assert.equal(v.normalizeInstallerVersion('17.8-1'), '17.8');
  assert.equal(v.normalizeInstallerVersion('v20.11.1'), '20.11.1');
});
test('debian ordering', () => {
  for (const [a, b, r] of [['1:1.0-1', '2.0-1', 1], ['1.0~rc1', '1.0', -1], ['1.0-2', '1.0-10', -1], ['1.01', '1.1', 0], ['3.0.2-0ubuntu1.10', '3.0.2-0ubuntu1.12', -1], ['2.36-0ubuntu1', '2.36', 1]]) assert.equal(v.debian(a, b), r, `${a} vs ${b}`);
});
test('semver', () => {
  assert.equal(v.semver('1.2.3', '1.2.10'), -1);
  assert.equal(v.semver('1.0.0-alpha', '1.0.0'), -1);
  assert.equal(v.semver('1.0.0-alpha.2', '1.0.0-alpha.10'), -1);
  assert.equal(v.semver('1.0', '1.0.0'), null);
});
test('streaming NVD parser handles strings with braces and chunk splits', () => {
  const { ArrayItemExtractor } = require('../app/lib/feeds/json-stream');
  const doc = JSON.stringify(fx.nvdDoc());
  const got = [];
  const ex = new ArrayItemExtractor((x) => got.push(x.cve.id));
  const buf = Buffer.from(doc);
  for (let i = 0; i < buf.length; i += 7) ex.write(buf.subarray(i, i + 7));
  ex.end();
  assert.equal(got.length, 6);
  assert.throws(() => { const e = new ArrayItemExtractor(() => {}); e.write(Buffer.from(doc.slice(0, 200))); e.end(); }, /Truncated/);
});
test('zip reader reads, checks CRC, rejects corruption', () => {
  const zip = require('../app/lib/feeds/zip');
  const f = path.join(process.env.VC_DATA_DIR, 't.zip');
  fx.makeZip(f, [['a.json', '{"a":1}'], ['b.json', '{"b":2}']]);
  const got = []; for (const e of zip.entries(f)) got.push(JSON.parse(e.read()));
  assert.deepEqual(got, [{ a: 1 }, { b: 2 }]);
  const b = fs.readFileSync(f); b[40] ^= 0xff; fs.writeFileSync(f, b);
  assert.throws(() => { for (const e of zip.entries(f)) e.read(); });
});
test('NVD import rejects SHA-256 mismatch and rolls back', async () => {
  const { DatabaseSync } = require('node:sqlite');
  const zlib = require('node:zlib');
  const schema = require('../app/lib/feeds/schema');
  const imp = require('../app/lib/feeds/importers');
  const db = new DatabaseSync(':memory:'); schema.create(db);
  const f = path.join(process.env.VC_DATA_DIR, 'n.json.gz');
  fs.writeFileSync(f, zlib.gzipSync(JSON.stringify(fx.nvdDoc())));
  await assert.rejects(imp.importNvdFile(db, f, 'a'.repeat(64)), /SHA-256 mismatch/);
  assert.equal(db.prepare('SELECT count(*) n FROM cves').get().n, 0);
});

test('matching results on a synthetic snapshot', async () => {
  const m = await fx.buildSnapshot();
  const snap = require('../app/lib/feeds/snapshot');
  const { analyze } = require('../app/lib/match');
  const h = snap.openActive();
  try {
    const r = analyze(h.db, fx.winInventory);
    const by = Object.fromEntries(r.findings.map((f) => [f.cve, f]));
    // Windows: below fixed build -> found; patched and other-OS CVEs -> not found
    assert.ok(by['CVE-2099-0100']); assert.equal(by['CVE-2099-0100'].confidence, 'High');
    assert.equal(by['CVE-2099-0100'].exploited, true); assert.equal(by['CVE-2099-0100'].priority, 'P1 - Known exploited');
    assert.match(by['CVE-2099-0100'].evidence, /republishes Microsoft/);
    assert.ok(!by['CVE-2099-0101']); assert.ok(!by['CVE-2099-0102']);
    // PostgreSQL branch logic
    assert.equal(by['CVE-2099-0001'].confidence, 'High');
    assert.equal(by['CVE-2099-0001'].fixedVersion, '17.10');
    assert.equal(by['CVE-2099-0002'].confidence, 'Low');
    assert.equal(by['CVE-2099-0002'].priority, 'P5 - Verify applicability');
    assert.ok(!by['CVE-2099-0003'], 'already-fixed branch range must not match');
    assert.ok(!by['CVE-2099-0004'], 'rejected CVE must be dropped');
    // npm: vulnerable qs + malicious package, withdrawn advisory ignored
    assert.ok(by['CVE-2099-0400']); assert.equal(by['CVE-2099-0400'].exploited, true);
    assert.ok(by['MAL-2099-1']); assert.equal(by['MAL-2099-1'].priority, 'P1 - Malicious package');
    // coverage + remediation
    assert.equal(r.coverage.software.mappedSoftware, 2);
    assert.ok(r.coverage.software.unmappedSoftware.some((x) => x.includes('Some Unmapped Tool')));
    const cu = r.remediation.find((g) => g.key === 'windows-cu');
    assert.ok(cu && /10\.0\.20348\.5870/.test(cu.action));
    const lin = analyze(h.db, fx.linInventory);
    assert.deepEqual(lin.findings.map((f) => f.cve), ['CVE-2099-0300']);
    assert.equal(lin.findings[0].fixedVersion, '3.0.2-0ubuntu1.12');
  } finally { h.db.close(); }
  assert.ok(m.sha256);
});

test('worker network guard blocks outbound calls', () => {
  const { spawnSync } = require('node:child_process');
  const code = `require(${JSON.stringify(path.resolve(__dirname, '../app/lib/scan/netguard'))}).install();
    let blocked = 0;
    for (const fn of [() => fetch('https://example.com'), () => require('node:https').get('https://example.com'), () => require('node:net').connect(80, 'example.com'), () => require('node:dns').lookup('example.com', () => {})])
      { try { fn(); } catch { blocked++; } }
    process.exit(blocked === 4 ? 0 : 1);`;
  assert.equal(spawnSync(process.execPath, ['-e', code]).status, 0);
});

test('feed bundle export/import: SHA-256 + HMAC verification', async () => {
  const bundle = require('../app/lib/feeds/bundle');
  const out = fs.mkdtempSync(path.join(process.env.VC_DATA_DIR, 'usb-'));
  const key = 'k'.repeat(24);
  const e = await bundle.exportBundle(out, key);
  assert.equal(e.signed, true);
  await assert.rejects(bundle.importBundle(e.manifestPath, 'w'.repeat(24)), /signature is INVALID/);
  assert.equal((await bundle.importBundle(e.manifestPath, '')).signed, false, 'no key configured -> accepted as unsigned (SHA-256 still verified)');
  const r = await bundle.importBundle(e.manifestPath, key);
  assert.equal(r.signed, true);
  const db = fs.readFileSync(e.databasePath); db[db.length - 100] ^= 0xff; fs.writeFileSync(e.databasePath, db);
  await assert.rejects(bundle.importBundle(e.manifestPath, key), /SHA-256 mismatch/);
});

test('scheduler slots', () => {
  const { dueSlot } = require('../app/lib/scheduler');
  const now = new Date(2099, 0, 5, 2, 30); // a Monday? weekday computed below
  assert.ok(dueSlot(now, '02:00'));
  assert.equal(dueSlot(now, '03:00'), null);
  assert.equal(dueSlot(new Date(2099, 0, 5, 12, 0), '02:00'), null, 'missed by >6h -> skip');
  assert.equal(dueSlot(now, '02:00', (now.getDay() + 1) % 7), null);
});

