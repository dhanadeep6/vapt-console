'use strict';
// Generic name normalisation shared by the CVE List importer and the matcher. Contains no product knowledge.
const CORP = /[,\s]+(inc|incorporated|ltd|limited|llc|corp|corporation|co|company|gmbh|ag|sa|s\.a|plc|bv|b\.v|pty|oy|ab|srl|kk)\.?$/i;
function base(s) {
  return String(s ?? '').normalize('NFKC').toLowerCase().replace(/[\u2122\u00ae\u00a9]/g, '')
    .replace(/[_\s]+/g, ' ').replace(/[()[\]{}"']/g, ' ').replace(/\s+/g, ' ').trim();
}
function normVendor(s) {
  let v = base(s).replace(/,/g, ' ').replace(/\s+/g, ' ').trim();
  for (let i = 0; i < 3; i++) { const n = v.replace(CORP, '').trim(); if (n === v) break; v = n; }
  return v.replace(/\.$/, '');
}
function normProduct(s) { return base(s).replace(/,/g, ' ').replace(/\s+/g, ' ').trim(); }
const STOP = new Set(['for', 'the', 'and', 'of', 'x64', 'x86', 'arm64', 'amd64', 'bit', '64', '32', 'version', 'inc', 'ltd', 'llc', 'corp', 'corporation', 'co']);
function tokens(s) {
  return [...new Set(base(s).split(/[^a-z0-9+#]+/).filter((t) => t.length >= 2 && !/^v?\d/.test(t) && !STOP.has(t)))];
}
module.exports = { normVendor, normProduct, tokens };
