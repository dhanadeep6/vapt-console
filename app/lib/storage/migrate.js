'use strict';
const fs = require('node:fs');
const path = require('node:path');
const baseline = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');

const steps = [
  db => {
    db.exec(baseline);
    // Older installs may have a subset of the original columns.
    for (const [table, definitions] of Object.entries({
      scans: ['mode TEXT', 'inventory_at TEXT', 'raw_inventory BLOB'],
      assets: ['python_paths TEXT', 'exe_paths TEXT', 'ip TEXT']
    })) {
      const existing = new Set(db.prepare('PRAGMA table_info('+table+')').all().map(c=>c.name));
      for (const column of definitions) {
        if (!existing.has(column.split(' ')[0])) db.exec('ALTER TABLE '+table+' ADD COLUMN '+column);
      }
    }
  },
  db => db.exec('CREATE INDEX IF NOT EXISTS audit_action_id ON audit(action,id); CREATE INDEX IF NOT EXISTS findings_asset_cve ON findings(asset_id,cve)'),
  db => db.exec(`
    ALTER TABLE reviews ADD COLUMN owner TEXT;
    ALTER TABLE reviews ADD COLUMN due_date TEXT;
    ALTER TABLE reviews ADD COLUMN expires_on TEXT;
    CREATE INDEX reviews_due ON reviews(due_date);
  `)
];

function migrate(db) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const version = db.prepare('PRAGMA user_version').get().user_version;
    if (version < 0 || version > steps.length) throw Error('Unsupported record schema '+version);
    for (let i=version; i<steps.length; i++) {
      steps[i](db);
      db.exec('PRAGMA user_version = '+(i+1));
    }
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}
module.exports = { migrate, version: steps.length };
