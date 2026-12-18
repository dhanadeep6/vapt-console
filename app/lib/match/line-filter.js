'use strict';
/**
 * VC v13.5 - release-line filters applied BEFORE a record is compared (generic, no product names / CVE ids).
 *
 *  dotnet band (inventory list "dotnet"): .NET runtimes are versioned major.minor.PATCH with PATCH < 100
 *    (10.0.3, 10.0.15); SDKs use feature bands major.minor.BNN with BNN >= 100 (10.0.100, 10.0.404).
 *    A record bound in the SDK numbering does not apply to a runtime and vice versa. Without this, an SDK range
 *    "10.0.100 <= v < 10.0.404" or "< 10.0.404" made every 10.0.x runtime "affected" with fix "10.0.404".
 *  majorIsProduct (naming config): the first version number identifies a separate product line
 *    (Visual C++ 2013 = 12.x, 2015-2022 = 14.x). A record whose bounds are all in another major line does not
 *    apply; without this, VC++ 2013 12.0.40664 was told to "update to 14.40.33816".
 */
const nums = (v) => {
  const m = String(v ?? '').trim().replace(/^[A-Za-z][A-Za-z0-9 .()/-]*:\s*(?=v?\d)/, '').match(/^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  return m ? [Number(m[1]), m[2] === undefined ? null : Number(m[2]), m[3] === undefined ? null : Number(m[3])] : null;
};
const trivial = (v) => v === undefined || v === null || /^(\*|-|0(\.0)*)?$/.test(String(v).trim());
const versionsIn = (text) => String(text ?? '').match(/\d+(?:\.\d+){2,}/g) || [];

function band(v) {
  const p = nums(v);
  if (!p || p[2] === null) return null;
  return p[2] >= 100 ? 'sdk' : 'runtime';
}
/** The bounds that decide which line a record is for: upper bound / exact version, else a non-trivial start. */
function decisive({ start, end, exact }) {
  const d = [end, exact].filter((x) => !trivial(x));
  if (d.length) return d;
  return trivial(start) ? [] : [start];
}
/** true = the record applies to the installed item; false = it is for another line. */
function applies(bounds, installed, opts = {}) {
  const list = decisive(bounds);
  if (!list.length) return true;
  if (opts.dotnetKind) {
    const bands = list.map(band).filter(Boolean);
    if (bands.length && bands.every((b) => b !== opts.dotnetKind)) return false;
  }
  if (opts.majorIsProduct) {
    const im = nums(installed)?.[0];
    const majors = [...list, ...(trivial(bounds.start) ? [] : [bounds.start])].map((x) => nums(x)?.[0]).filter((x) => x !== undefined && x !== null);
    if (im !== undefined && im !== null && majors.length && !majors.includes(im)) return false;
  }
  return true;
}
/** Free-text entry ("< 10.0.404", "10.0.100 - 10.0.403"): applies unless every version in it is another line. */
function textApplies(text, installed, opts = {}) {
  const vs = versionsIn(text);
  if (!vs.length) return true;
  return vs.some((v) => applies({ exact: v }, installed, opts));
}
const active = (opts) => !!(opts && (opts.dotnetKind || opts.majorIsProduct));
const describe = (opts) => [opts.dotnetKind ? `.NET ${opts.dotnetKind === 'sdk' ? 'SDK feature-band' : 'runtime'} numbering` : null, opts.majorIsProduct ? 'same major version line' : null].filter(Boolean).join(', ');

module.exports = { band, applies, textApplies, active, describe };
