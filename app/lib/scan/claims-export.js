'use strict';
// Builds an .xlsx (sheets: Approved / Rejected / Pending / Waiting / More info / Deactivated) with no npm packages. Needs Node 22+ (zlib.crc32).
const zlib = require('node:zlib');

// [header, [possible field names - snake_case from SQL or camelCase from the claims API], width]
const COLUMNS = [
  ['Asset', ['asset_name', 'assetName', 'asset_id', 'assetId'], 18], ['Type', ['kind'], 16], ['CVE', ['cve'], 18],
  ['Component / module', ['component'], 50], ['Installed version', ['installed_version', 'installedVersion'], 20],
  ['Fixed version', ['fixed_version', 'fixedVersion'], 28], ['Actual version', ['actual_version', 'actualVersion'], 20],
  ['Reason', ['explanation', 'comment'], 60], ['Reported by', ['reporter', 'name'], 16],
  ['Reported on', ['created_at', 'createdAt'], 20], ['Status', ['status'], 12],
  ['Decided by', ['decided_by', 'decidedBy'], 16], ['Decided on', ['decided_at', 'decidedAt'], 20],
  ['Decision note', ['decision_note', 'decisionNote'], 40], ['Review status', ['review_status', 'reviewStatus'], 18],
  // VC_V53_CLAIMS
  ['Active', ['activeText'], 9], ['Deactivated on', ['deactivatedAt'], 20], ['Deactivation reason', ['deactivatedReason'], 50],
  ['Version found by scan', ['detectedVersion'], 20], ['Expected version', ['expectedVersion'], 18], ['Next review', ['nextReviewAt'], 14],
];
const pick = (row, keys) => { for (const k of keys) if (row[k] !== undefined && row[k] !== null && row[k] !== '') return row[k]; return ''; };
const SHEETS = [['Approved', 'approved'], ['Rejected', 'rejected'], ['Pending', 'pending'], ['Waiting for update', 'waiting'], ['More info requested', 'moreinfo'], ['Deactivated', 'deactivated']]; // VC_V53_CLAIMS



const xml = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]))
  .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '');
const colName = (i) => String.fromCharCode(65 + i); // up to 26 columns
const fmt = (v) => {
  if (v == null) return '';
  if (v instanceof Date) return v.toISOString().replace('T', ' ').slice(0, 19);
  const s = String(v);
  return /^\d{4}-\d{2}-\d{2}T/.test(s) ? s.replace('T', ' ').replace(/\.\d+Z?$/, '') : s;
};

function sheetXml(rows) {
  const cols = COLUMNS.map((c, i) => `<col min="${i + 1}" max="${i + 1}" width="${c[2]}" customWidth="1"/>`).join('');
  const cell = (r, c, v, s) => `<c r="${colName(c)}${r}" t="inlineStr"${s ? ` s="${s}"` : ''}><is><t xml:space="preserve">${xml(v)}</t></is></c>`;
  let out = `<row r="1">${COLUMNS.map((c, i) => cell(1, i, c[0], 1)).join('')}</row>`;
  rows.forEach((row, ri) => {
    out += `<row r="${ri + 2}">${COLUMNS.map(([, keys], i) => cell(ri + 2, i, fmt(pick(row, keys)), 2)).join('')}</row>`;
  });
  const last = `${colName(COLUMNS.length - 1)}${Math.max(1, rows.length + 1)}`;
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>${cols}</cols><sheetData>${out}</sheetData><autoFilter ref="A1:${last}"/></worksheet>`;
}

function zip(files) { // files: [{name, data(Buffer)}]
  const locals = [], centrals = []; let offset = 0;
  for (const f of files) {
    const name = Buffer.from(f.name), raw = f.data, def = zlib.deflateRawSync(raw), crc = zlib.crc32(raw);
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x0800, 6);
    lh.writeUInt16LE(8, 8); lh.writeUInt32LE(crc >>> 0, 14); lh.writeUInt32LE(def.length, 18); lh.writeUInt32LE(raw.length, 22); lh.writeUInt16LE(name.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(8, 10); ch.writeUInt32LE(crc >>> 0, 16); ch.writeUInt32LE(def.length, 20); ch.writeUInt32LE(raw.length, 24); ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(offset, 42);
    locals.push(lh, name, def); centrals.push(ch, name); offset += 30 + name.length + def.length;
  }
  const cd = Buffer.concat(centrals), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

function buildWorkbook(allRows) {
  const rows1 = allRows.map((r) => ({ ...r, activeText: String(r.status).toLowerCase() === 'approved' ? (r.isActive === false ? 'No' : 'Yes') : '' }));
  const sheetOf = (r) => { const st = String(r.status || '').toLowerCase(); return st === 'approved' && r.isActive === false ? 'deactivated' : st; };
  const groups = SHEETS.map(([, st]) => rows1.filter((r) => sheetOf(r) === st));
  const n = SHEETS.length, H = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  const files = [
    ['[Content_Types].xml', `${H}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>${SHEETS.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('')}</Types>`],
    ['_rels/.rels', `${H}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`],
    ['xl/workbook.xml', `${H}<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>${SHEETS.map(([name], i) => `<sheet name="${name} (${groups[i].length})" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('')}</sheets></workbook>`],
    ['xl/_rels/workbook.xml.rels', `${H}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${SHEETS.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('')}<Relationship Id="rId${n + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`],
    ['xl/styles.xml', `${H}<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1F3A5F"/></patternFill></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf/><xf fontId="1" fillId="2" applyFont="1" applyFill="1"><alignment vertical="center"/></xf><xf applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`],
    ...groups.map((g, i) => [`xl/worksheets/sheet${i + 1}.xml`, sheetXml(g)]),
  ].map(([name, s]) => ({ name, data: Buffer.from(s, 'utf8') }));
  return zip(files);
}

// Pagination: page is 1-based, pageSize defaults to 20 (max 100)
function pageClause(q) {
  const size = Math.min(100, Math.max(1, parseInt(q.pageSize, 10) || 20));
  const page = Math.max(1, parseInt(q.page, 10) || 1);
  return { size, page, offset: (page - 1) * size };
}

module.exports = { buildWorkbook, pageClause };
