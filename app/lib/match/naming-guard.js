'use strict';
/** Guards for automatic identification and name suggestions (generic). */
const names = require('../names');
const nums = (s) => (String(s ?? '').match(/\b\d+(?:\.\d+)*\b/g) || []).filter((n) => !/^(32|64|86)$/.test(n));
/** A downloaded product name that carries a release number ("ASP.NET MVC 5.2", "Office 2019") only matches a program
 *  whose NAME carries the same release ("MVC 5", "Office 2019"). Names without numbers always pass. */
function sameRelease(programName, productName) {
  const prod = nums(productName);
  if (!prod.length) return true;
  const prog = nums(programName);
  if (!prog.length) return true;
  return prod.some((a) => prog.some((b) => a.split('.')[0] === b.split('.')[0]));
}
const vkey = (v) => names.tokens(names.normVendor(v))[0] || '';
/** Suggestions only from the program's own publisher; placeholder vendors ("n/a") are never suggested. */
function vendorOk(publisher, vendor) {
  const rv = vkey(vendor);
  if (!rv || /^n\/?a$/i.test(String(vendor).trim())) return false;
  const pv = vkey(publisher);
  return !pv || pv === rv;
}
module.exports = { sameRelease, vendorOk };
