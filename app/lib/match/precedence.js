'use strict';
/**
 * Source precedence when NVD and the CVE List disagree about the SAME installed version (data-driven, generic):
 *  1. Microsoft security update data (MSRC fixed build) decides first - applied before this module is called.
 *  2. The CVE record's CNA container (the authority that assigned the CVE, usually the vendor) wins over the NVD
 *     analysis when it makes an EXPLICIT decision (an affected/unaffected entry or a defaultStatus).
 *     "Outside every listed range" without a default is not explicit and never wins.
 *  3. Anything else stays a visible source conflict.
 */
function decide(n, c) {
  if (!n || !c || !c.res) return null;
  const cs = c.res.status;
  if (!String(c.source || '').startsWith('cna')) return null;
  if (c.conflict) return null; // CNA and ADP containers disagree with each other
  const who = `the CVE record of the assigning authority (${c.source})`;
  if (n.status === 'affected' && cs === 'unaffected') return { winner: 'unaffected', reason: `${who} explicitly states this version is not affected; it takes precedence over the NVD range. ${c.res.reason}` };
  if (n.status === 'unaffected' && cs === 'affected') return { winner: 'affected', reason: `${who} explicitly lists this version as affected; it takes precedence over the NVD range` };
  return null;
}
module.exports = { decide };
