'use strict';
function formatIST(value) {
  if (value === null || value === undefined || value === '') return 'Not available';
  // Only accept explicit-zone ISO timestamps. Never guess the server timezone.
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(value)) return 'Invalid timestamp';
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return 'Invalid timestamp';
  const parts = new Intl.DateTimeFormat('en-GB', {timeZone:'Asia/Kolkata',day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}).formatToParts(d);
  const p = Object.fromEntries(parts.map(x=>[x.type,x.value]));
  return `${p.day} ${p.month} ${p.year}, ${p.hour}:${p.minute}:${p.second} IST`;
}
module.exports={formatIST};
