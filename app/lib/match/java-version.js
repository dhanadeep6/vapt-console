'use strict';
/**
 * Java version handling (generic, no CVE ids or fixed versions).
 *  normalizeBound: record versions written as "8u451", "1.8.0_451", "1.8.0 update 451" or with a product prefix
 *                  ("Oracle Java SE:8u451") become dotted versions ("8.0.451") so they can be compared.
 *  convert:        installed versions from Windows into the same form, chosen by the naming config "versionScheme":
 *                  "java-windows"  Oracle Java on Windows: 8.0.4610.11 -> 8.0.461 (Java 8 stores update x 10);
 *                                  11.0.28.0 -> 11.0.28
 *                  "java-corretto" Amazon Corretto: 1.8.0.462 -> 8.0.462; 21.0.8.9 -> 21.0.8
 *  sameLine:       for publishers that list "the latest affected version of each line" (Oracle's convention, enabled
 *                  per product with "listedMeansAndEarlier"), an older version of the SAME line is affected too.
 */
function normalizeBound(bound) {
  let t = String(bound ?? '').trim();
  t = t.replace(/^[A-Za-z][A-Za-z0-9 .()/-]*:\s*(?=v?\d)/, '');
  const m = t.match(/^(?:1\.)?(\d+)(?:\.0(?:\.0)?)?\s*(?:u|_|\s+update\s+)(\d+)(?:[-+.]?b\d+)?$/i);
  if (m) return `${Number(m[1])}.0.${Number(m[2])}`;
  return t || String(bound ?? '');
}
function convert(version, scheme) {
  const v = String(version ?? '').trim();
  if (!scheme) return v;
  const p = v.split('.');
  if (!p.every((x) => /^\d+$/.test(x))) return v;
  if (scheme === 'java-windows') {
    if (p[0] === '1' && p[1] === '8') return `8.0.${p[3] !== undefined ? Number(p[3]) : Number(p[2])}`;
    if (p[0] === '8' && p.length >= 3) return `8.0.${Math.floor(Number(p[2]) / 10)}`;
    return p.slice(0, 3).join('.');
  }
  if (scheme === 'java-corretto') {
    if (p[0] === '1' && p[1] === '8' && p.length >= 4) return `8.0.${Number(p[3])}`;
    if (p[0] === '8' && p.length >= 2) return `8.0.${Number(p[1])}`;
    return p.slice(0, 3).join('.');
  }
  return v;
}
function sameLine(installed, bound) {
  const a = String(installed ?? '').split('.')[0], b = normalizeBound(bound).split('.')[0];
  return /^\d+$/.test(a) && a === b;
}
module.exports = { normalizeBound, convert, sameLine };
