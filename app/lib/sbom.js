'use strict';
const crypto = require('node:crypto');

function parse(document) {
  const cyclone = document?.bomFormat === 'CycloneDX' && /^1\.\d+$/.test(document.specVersion);
  const spdx = /^SPDX-2\.\d+$/.test(document?.spdxVersion);
  if (cyclone === spdx) throw Error('Expected CycloneDX 1.x or SPDX 2.x JSON');
  const format = cyclone ? 'CycloneDX' : 'SPDX';
  const root = cyclone ? document.components : document.packages;
  if (!Array.isArray(root) || !root.length) throw Error('No components found');
  const queue = root.slice();
  const unique = new Map();
  let skipped = 0;
  const text = (value,max=512) => {
    if (value == null) return '';
    if (typeof value !== 'string' || value.length>max || /[\x00-\x1f]/.test(value)) throw Error('Invalid component field');
    return value.trim();
  };
  for (const row of queue) {
    if (queue.length>5000) throw Error('Maximum 5000 components per import');
    if (cyclone && row?.components) {
      if (!Array.isArray(row.components) || row.components.length+queue.length>5000) throw Error('Invalid nested component list');
      queue.push(...row.components);
    }
    const name = text(row?.name);
    if (!name) { skipped++; continue; }
    const group = cyclone ? text(row.group) : '';
    const version = text(cyclone ? row.version : row.versionInfo);
    const ref = !cyclone && Array.isArray(row.externalRefs) && row.externalRefs.find(x=>x?.referenceType==='purl');
    const purl = text(cyclone ? row.purl : ref?.referenceLocator,1024);
    if (purl && !purl.startsWith('pkg:')) throw Error('Invalid package URL');
    const component = {name,group,version,purl};
    unique.set(JSON.stringify(component),component);
  }
  if (!unique.size) throw Error('No named components');
  const components = [...unique.values()];
  const digest = crypto.createHash('sha256').update(JSON.stringify(components)).digest('hex');
  return {format,components,digest,skipped,duplicates:queue.length-skipped-components.length,
    missingVersions:components.filter(c=>!c.version).length};
}
module.exports={parse};
