'use strict';
module.exports = function coverageWarnings(inventory, coverage) {
  const warnings = [];
  if (!['software','packages','executables'].some(key => inventory[key]?.length)) {
    warnings.push('No software, package or executable inventory was returned. Software vulnerability coverage is incomplete.');
  }
  if (coverage?.unsupportedRanges > 0) {
    warnings.push('Unresolved version ranges require manual review (' + coverage.unsupportedRanges + ').');
  }
  return warnings;
};
