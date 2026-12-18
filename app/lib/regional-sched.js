'use strict';
/*
 * VC VAPT update 33 - regional sources run as part of the feed update (VC_REGIONAL_FEEDS_V33).
 * Called by scheduler.tick() every 30 s instead of regional.maybeUpdate():
 *   - when a feed update finishes (daily scheduled update or "Update now"), CERT-In, JVN and JPCERT/CC are
 *     updated straight after it
 *   - regional.maybeUpdate() stays as a daily safety net (updateEveryHours = 24)
 * Online-feeds mode only.
 */
const settings = require('./settings');
let wasRunning = false, busy = false;

function run(reg, reason) {
  if (busy || (typeof reg.isRunning === 'function' && reg.isRunning())) return false;
  busy = true;
  console.log(`[regional] update started (${reason})`);
  Promise.resolve()
    .then(() => reg.update({ trigger: reason }))
    .catch((e) => {
      console.error(`[regional] update failed: ${e.message}`);
      try { reg.maybeUpdate(); } catch { /* ignore */ }
    })
    .finally(() => { busy = false; });
  return true;
}

function tick(feeds) {
  const reg = require('./regional/regional');
  if (settings.load().privacyMode !== 'online-feeds') { wasRunning = false; return; }
  const running = !!feeds.isRunning();
  if (wasRunning && !running) run(reg, 'after the feed update');
  wasRunning = running;
  if (!running && !busy) reg.maybeUpdate();
}

module.exports = { tick, run, _state: () => ({ wasRunning, busy }) };
