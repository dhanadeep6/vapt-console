'use strict';
const {open}=require('./db');

// Join the latest successful scan only. A historic review must not keep a
// resolved finding in the active workload.
function workload(ids, details=false) {
  const selection=ids == null ? null : Array.from(ids);
  const columns=details ? 'asset,cve,component,owner,status,due,expiry,overdue' :
    'count(*) total,coalesce(sum(overdue),0) overdue,count(nullif(owner,\'\')) assigned,count(case when status=\'Reopened\' then 1 end) reopened';
  const sql=`WITH ranked AS (
    SELECT id,asset_id,row_number() OVER (PARTITION BY asset_id ORDER BY started_at DESC,id DESC) n
    FROM scans WHERE status='ok'
  ), active AS (
    SELECT DISTINCT a.name asset,f.cve,f.component,r.owner,r.due_date due,r.expires_on expiry,
      CASE WHEN r.expires_on < date('now') THEN 'Reopened' ELSE coalesce(r.status,'Open') END status
    FROM ranked s JOIN findings f ON f.scan_id=s.id JOIN assets a ON a.id=s.asset_id
    LEFT JOIN reviews r ON r.asset_id=a.id AND r.cve=f.cve AND r.component=f.component
    WHERE s.n=1 AND (? IS NULL OR a.id IN (SELECT value FROM json_each(?)))
  ), items AS (
    SELECT *,CASE WHEN due < date('now') AND status NOT IN ('Accepted risk','False positive') THEN 1 ELSE 0 END overdue
    FROM active
  ) SELECT ${columns} FROM items ${details?'ORDER BY overdue DESC,due,asset,cve':''}`;
  const filter=selection && JSON.stringify(selection);
  const stmt=open().prepare(sql);
  return details ? stmt.all(filter,filter) : stmt.get(filter,filter);
}
module.exports={workload};
