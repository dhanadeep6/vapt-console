'use strict';
// Synthetic test fixtures only (fake CVE ids in the CVE-2099 range). No real vulnerability data.
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');

function makeZip(file, entries) {
  const locals = [], centrals = [];
  let offset = 0;
  for (const [name, text] of entries) {
    const data = Buffer.from(text), comp = zlib.deflateRawSync(data), crc = zlib.crc32(data) >>> 0, nb = Buffer.from(name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(8, 8); lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(nb.length, 26);
    locals.push(lh, nb, comp);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(8, 10); ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(nb.length, 28); ch.writeUInt32LE(offset, 42);
    centrals.push(ch, nb);
    offset += 30 + nb.length + comp.length;
  }
  const cd = Buffer.concat(centrals);
  const eo = Buffer.alloc(22);
  eo.writeUInt32LE(0x06054b50, 0); eo.writeUInt16LE(entries.length, 8); eo.writeUInt16LE(entries.length, 10);
  eo.writeUInt32LE(cd.length, 12); eo.writeUInt32LE(offset, 16);
  fs.writeFileSync(file, Buffer.concat([...locals, cd, eo]));
}

const cpe = (vendor, product, extra = {}) => ({ vulnerable: true, criteria: `cpe:2.3:a:${vendor}:${product}:*:*:*:*:*:*:*:*`, ...extra });
const metric = (score, source = 'nvd@nist.gov') => ({ cvssMetricV31: [{ source, type: source === 'nvd@nist.gov' ? 'Primary' : 'Secondary', cvssData: { version: '3.1', baseScore: score, baseSeverity: score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : 'MEDIUM', vectorString: 'CVSS:3.1/AV:N' } }] });
const nvdItem = (id, score, configurations = [], extra = {}) => ({ cve: { id, vulnStatus: 'Analyzed', published: '2099-01-01T00:00:00', descriptions: [{ lang: 'en', value: `Synthetic test vulnerability ${id}` }], metrics: metric(score), configurations, references: [{ url: 'https://example.invalid/advisory' }], ...extra } });

function nvdDoc() {
  return { resultsPerPage: 6, startIndex: 0, totalResults: 6, format: 'NVD_CVE', version: '2.0', timestamp: '2099-01-01', vulnerabilities: [
    // PostgreSQL 17 branch range -> should match 17.8 (High confidence)
    nvdItem('CVE-2099-0001', 8.8, [{ nodes: [{ operator: 'OR', cpeMatch: [cpe('postgresql', 'postgresql', { versionStartIncluding: '17.0', versionEndExcluding: '17.10' }), cpe('postgresql', 'postgresql', { versionStartIncluding: '16.0', versionEndExcluding: '16.14' })] }] }]),
    // Open-ended range from branch 18 -> Low confidence for 17.8 (the earlier false positive)
    nvdItem('CVE-2099-0002', 8.1, [{ nodes: [{ operator: 'OR', cpeMatch: [cpe('postgresql', 'postgresql', { versionEndExcluding: '18.6' })] }] }]),
    // Already fixed in 17.8 -> must NOT match
    nvdItem('CVE-2099-0003', 9.8, [{ nodes: [{ operator: 'OR', cpeMatch: [cpe('postgresql', 'postgresql', { versionStartIncluding: '17.0', versionEndExcluding: '17.5' })] }] }]),
    // Rejected -> dropped
    nvdItem('CVE-2099-0004', 9.0, [{ nodes: [{ operator: 'OR', cpeMatch: [cpe('7-zip', '7-zip', { versionEndExcluding: '30.0' })] }] }], { vulnStatus: 'Rejected' }),
    // Windows CVE known in NVD (Microsoft-provided score only)
    { cve: { id: 'CVE-2099-0100', vulnStatus: 'Awaiting Analysis', descriptions: [{ lang: 'en', value: 'Synthetic Windows RCE' }], metrics: metric(9.8, 'secure@microsoft.com'), configurations: [] } },
    // String with braces/quotes to exercise the streaming parser
    nvdItem('CVE-2099-0200', 5.0, [], { descriptions: [{ lang: 'en', value: 'Tricky "quoted" {braces} [brackets] \\ backslash' }] }),
  ] };
}

function msrcDoc() {
  return {
    ProductTree: { FullProductName: [{ ProductID: '1', Value: 'Windows Server 2022' }, { ProductID: '2', Value: 'Windows Server 2019' }] },
    Vulnerability: [
      { CVE: 'CVE-2099-0100', Title: { Value: 'Synthetic Windows RCE' }, Threats: [{ Type: 3, Description: { Value: 'Critical' }, ProductID: ['1'] }, { Type: 1, Description: { Value: 'Publicly Disclosed:No;Exploited:Yes' }, ProductID: ['1'] }],
        CVSSScoreSets: [{ BaseScore: 9.8, ProductID: ['1'] }], Remediations: [{ Type: 2, Description: { Value: '9990001' }, FixedBuild: '10.0.20348.5870', URL: 'https://example.invalid/kb', ProductID: ['1'] }] },
      { CVE: 'CVE-2099-0101', Title: { Value: 'Synthetic old bug (already patched)' }, Threats: [], Remediations: [{ Type: 2, Description: { Value: '9990000' }, FixedBuild: '10.0.20348.5000', ProductID: ['1'] }] },
      { CVE: 'CVE-2099-0102', Title: { Value: 'Other OS only' }, Threats: [], Remediations: [{ Type: 2, Description: { Value: '9990002' }, FixedBuild: '10.0.17763.9999', ProductID: ['2'] }] },
    ],
  };
}

function osvEntries() {
  return [
    ['UBUNTU-CVE-2099-0300.json', JSON.stringify({ id: 'UBUNTU-CVE-2099-0300', upstream: ['CVE-2099-0300'], summary: 'Synthetic openssl issue', affected: [{ package: { ecosystem: 'Ubuntu:22.04:LTS', name: 'openssl' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.2-0ubuntu1.12' }] }] }] })],
    ['GHSA-test-0001.json', JSON.stringify({ id: 'GHSA-test-0001', aliases: ['CVE-2099-0400'], summary: 'Synthetic qs prototype pollution', affected: [{ package: { ecosystem: 'npm', name: 'qs' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '6.5.3' }] }] }] })],
    ['MAL-2099-1.json', JSON.stringify({ id: 'MAL-2099-1', summary: 'Malicious code in evil-pkg', affected: [{ package: { ecosystem: 'npm', name: 'evil-pkg' }, versions: ['1.0.0'] }] })],
    ['WITHDRAWN-1.json', JSON.stringify({ id: 'GHSA-withdrawn', withdrawn: '2099-01-01', affected: [{ package: { ecosystem: 'npm', name: 'qs' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] })],
  ];
}

/** Builds and publishes a snapshot via the real importers. Requires VC_DATA_DIR to be set first. */
async function buildSnapshot({ name = 'snapshot-test-0001.sqlite', extraKev = [] } = {}) {
  const { DatabaseSync } = require('node:sqlite');
  const paths = require('../app/lib/paths');
  const schema = require('../app/lib/feeds/schema');
  const imp = require('../app/lib/feeds/importers');
  const snap = require('../app/lib/feeds/snapshot');
  const tmp = fs.mkdtempSync(path.join(paths.data, 'fx-'));
  const nvdJson = JSON.stringify(nvdDoc(), null, 1);
  const gz = path.join(tmp, 'nvd.json.gz'); fs.writeFileSync(gz, zlib.gzipSync(nvdJson));
  const sha = crypto.createHash('sha256').update(nvdJson).digest('hex');
  const file = path.join(paths.feeds, name);
  const db = new DatabaseSync(file);
  schema.create(db);
  const r = await imp.importNvdFile(db, gz, sha);
  schema.putMeta(db, 'NVD', { count: r.count, checkedAt: 'test' });
  schema.putMeta(db, 'KEV', imp.importKev(db, { catalogVersion: 't', vulnerabilities: [{ cveID: 'CVE-2099-0400', vendorProject: 'x', product: 'qs', dateAdded: '2099-01-01' }, ...extraKev.map((id) => ({ cveID: id, vendorProject: 'x', product: 'y', dateAdded: '2099-02-01' }))] }));
  const ep = path.join(tmp, 'epss.csv.gz');
  fs.writeFileSync(ep, zlib.gzipSync('#model_version:vTest,score_date:2099-01-01\ncve,epss,percentile\nCVE-2099-0001,0.20,0.97\nCVE-2099-0100,0.5,0.99\n'));
  schema.putMeta(db, 'EPSS', await imp.importEpss(db, ep));
  imp.tx(db, () => imp.importMsrcDoc(db, msrcDoc(), '2099-Jan'));
  schema.putMeta(db, 'MSRC', { count: 3 });
  const z = path.join(tmp, 'osv.zip'); makeZip(z, osvEntries());
  for (const eco of ['Ubuntu', 'npm']) schema.putMeta(db, `OSV:${eco}`, imp.importOsvZip(db, z, eco));
  db.close();
  fs.rmSync(tmp, { recursive: true, force: true });
  return snap.publish(file, { sha256: await snap.sha256File(file), origin: 'test' });
}

const lock = JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app' }, 'node_modules/qs': { version: '6.5.2' }, 'node_modules/evil-pkg': { version: '1.0.0' }, 'node_modules/safe': { version: '1.0.0' } } });

const winInventory = {
  platform: 'windows', hostname: 'TESTWIN',
  os: { caption: 'Microsoft Windows Server 2022 Standard', version: '10.0.20348', ubr: 5761, installationType: 'Server', arch: '64-bit' },
  software: [{ name: 'PostgreSQL 17 ', version: '17.8-1' }, { name: '7-Zip 23.01 (x64)', version: '23.01' }, { name: 'Some Unmapped Tool', version: '1.0' }],
  hotfixes: [{ id: 'KB0000001', installedOn: '2099-01-01' }], ports: [{ port: 3389, process: 'svchost' }],
  checks: [{ id: 'rdp-nla', title: 'RDP NLA', state: 'fail', detail: 'UserAuthentication=0', severity: 'High', advice: 'Enable NLA' }, { id: 'proto-tls10', title: 'TLS 1.0 disabled', state: 'review', detail: 'Not explicitly configured', severity: 'Low', advice: '' }],
  lockfiles: [{ app: 'D:\\Apps\\api', content: lock }],
};
const linInventory = {
  platform: 'linux', hostname: 'testlin', os: { ID: 'ubuntu', VERSION_ID: '22.04', VERSION: '22.04.4 LTS (Jammy Jellyfish)', PRETTY_NAME: 'Ubuntu 22.04.4 LTS' },
  packages: [{ name: 'libssl3', version: '3.0.2-0ubuntu1.10', source: 'openssl', sourceVersion: '3.0.2-0ubuntu1.10' }], ports: [], checks: [], lockfiles: [],
};

module.exports = { makeZip, nvdDoc, msrcDoc, buildSnapshot, winInventory, linInventory };

