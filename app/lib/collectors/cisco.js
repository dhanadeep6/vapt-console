'use strict';
/*
 * VC v15 - Cisco switch collector (IOS / IOS-XE / NX-OS). READ-ONLY: only "show" commands are sent.
 *
 *   full mode   username + password (+ enable password) stored encrypted (DPAPI) -> SSH login, show commands,
 *               firmware version, configuration checks.
 *   probe mode  no credential stored -> network-side checks only (open ports, SSH protocol/algorithms, SNMP
 *               default community). Version from SNMP sysDescr if it answers, or from the asset Notes
 *               line "version: 15.2(7)E8".
 *
 * The SSH session runs in a separate process (cisco-ssh.js) because the scan worker blocks networking.
 * Secrets in the running configuration are removed before anything is stored.
 */
const { spawn } = require('node:child_process');
const path = require('node:path');
const cfgPaths = require('../paths');
const { SAFE_HOST } = require('../util');

const COMMANDS = ['show version', 'show running-config', 'show ip ssh', 'show inventory', 'show control-plane host open-ports'];
const knownHostsFile = () => path.join(path.dirname(cfgPaths.knownHosts), 'switch_known_hosts.json');

function runPs(script, env, timeoutMs = 30000) {
  return require('../secrets').runPs(script, env, timeoutMs);
}
/** Decrypts the DPAPI blob: { password, enable }. Older blobs (plain password) are accepted too. */
async function readCredential(blob) {
  if (!blob) return null;
  const b64 = await runPs('$s = ConvertTo-SecureString $env:VC_BLOB; $p = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)); [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($p))', { VC_BLOB: blob });
  const plain = Buffer.from(b64.trim(), 'base64').toString('utf8');
  try { const j = JSON.parse(plain); if (j && j.t === 'cisco') return { password: j.p || '', enable: j.e || '' }; } catch { /* plain password */ }
  return { password: plain, enable: '' };
}

function runSession(opt, timeoutMs) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', path.join(__dirname, 'cisco-ssh.js')], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = '';
    const t = setTimeout(() => { child.kill(); reject(new Error('Switch session timed out')); }, timeoutMs + 15000);
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    child.on('error', (e) => { clearTimeout(t); reject(e); });
    child.on('close', () => {
      clearTimeout(t);
      try { resolve(JSON.parse(out)); } catch { reject(new Error(err.trim().slice(0, 400) || 'Switch session returned no result')); }
    });
    child.stdin.end(JSON.stringify({ ...opt, timeoutMs, knownHostsFile: knownHostsFile() }));
  });
}

// ---------- secrets removal ----------
const SECRET_KW = /^(password|secret|key|key-string|md5|sha|sha-?256|sha1|authentication-key|auth-password|priv-password|pre-shared-key|des|3des|aes)$/i;
const SKIP_VAL = /^(chain|config-key|exchange|generate|zeroize|pubkey-chain|string|hash|unencrypted|encrypted|auth|priv|encryption|level|timeout|recovery|algorithm-type|scrypt|sha256|md5|sha|rsa|ec|import|export|storage|label|modulus|server|ascii|hex|privilege)$/i;
const DEFAULT_COMMUNITIES = new Set(['public', 'private', 'cisco', 'community', 'admin', 'secret', 'snmp', 'test']);
/** Removes every secret from the configuration; keeps the encryption type numbers and RO/RW so that checks stay readable. */
function sanitizeConfig(text) {
  const out = [];
  let inCert = false;
  for (const line of String(text || '').split('\n')) {
    if (/^\s*certificate\s/.test(line)) { inCert = true; out.push(line); continue; }
    if (inCert) { if (/^\s*quit\s*$/.test(line)) { inCert = false; out.push(line); } else if (!/^\s*[0-9A-F ]+$/i.test(line)) { inCert = false; out.push(line); } continue; }
    let l = line.replace(/\b(encrypted)(\s+)(\S+)/gi, (a, k, sp, v) => (/^<removed/.test(v) ? a : `${k}${sp}<removed>`)); // VC_CBS_V29: "password encrypted <hash>"
    let m = l.match(/^(\s*snmp-server community\s+)(\S+)(.*)$/i);
    if (m) { out.push(`${m[1]}<removed${DEFAULT_COMMUNITIES.has(m[2].toLowerCase()) ? ':DEFAULT' : ''}>${m[3]}`); continue; }
    m = l.match(/^(\s*snmp-server host\s+\S+(?:\s+(?:traps|informs|version\s+\S+(?:\s+(?:auth|noauth|priv))?))*\s+)(\S+)(.*)$/i);
    if (m) { out.push(`${m[1]}<removed>${m[3]}`); continue; }
    // "<keyword> [type] <secret>" - token by token, so "authentication-key 1 md5 <key>" and "md5 key-string 7 <key>" are both covered
    const toks = l.split(/(\s+)/);
    for (let i = 0; i < toks.length; i += 2) {
      if (!SECRET_KW.test(toks[i] || '')) continue;
      let j = i + 2;
      if (/^aes$/i.test(toks[i]) && /^(128|192|256)$/.test(toks[j] || '')) j += 2;
      if (j >= toks.length || SKIP_VAL.test(toks[j]) || SECRET_KW.test(toks[j])) continue;
      if (/^\d+$/.test(toks[j]) && (j + 2 >= toks.length || SECRET_KW.test(toks[j + 2]) || SKIP_VAL.test(toks[j + 2]))) continue; // key id, not a secret
      let type = null;
      if (/^\d{1,2}$/.test(toks[j]) && j + 2 < toks.length && !SECRET_KW.test(toks[j + 2]) && !SKIP_VAL.test(toks[j + 2])) { type = toks[j]; j += 2; }
      if (/^<removed/.test(toks[j])) continue;
      toks[j] = `<removed${type ? '' : ':plain-or-type0'}>`;
      i = j - 2;
    }
    l = toks.join('');
    out.push(l);
  }
  return out.join('\n');
}

// ---------- parsing ----------
function parseVersion(text) {
  const t = String(text || '');
  let family = null, version = null, line = null;
  // VC_CBS_V29: Cisco Business switches (CBS250/350, Catalyst 1200/1300): "Active-image ... Version: 3.2.0.84" / unit table
  if (!/Cisco IOS|IOS-XE|IOS XE|NX-OS|Nexus/i.test(t) && (/Active-image:|image_cbs|SW version\s+Boot version/i.test(t) || /\b(C1[0-9]00-\d|CBS ?\d{3}|Catalyst 1[0-9]00)/i.test(t))) {
    const cv = (t.match(/Active-image:[\s\S]*?Version:\s*([0-9]+(?:\.[0-9]+){2,3})/i) || t.match(/^\s*1\s+([0-9]+(?:\.[0-9]+){2,3})\s/m) || t.match(/\bVersion:\s*([0-9]+(?:\.[0-9]+){2,3})/i) || [])[1] || null;
    const cm = (t.match(/\b(C1[0-9]00-[0-9A-Z]+(?:-[0-9A-Z]+)*)/i) || t.match(/\b(CBS ?[0-9]{3}-[0-9A-Z]+(?:-[0-9A-Z]+)*)/i) || [])[1] || null;
    return { family: 'cbs', version: cv, model: cm ? cm.toUpperCase().replace(/\s+/g, '') : null, uptime: null, image: (t.match(/Active-image:\s*(\S+)/i) || [])[1] || null, line: (t.match(/^.*Version:.*$/m) || [''])[0].trim() || null };
  }
  let m = t.match(/Cisco IOS[ -]XE Software,?\s*Version\s+([0-9][^\s,]*)/i) || t.match(/IOS-XE Software.*?Version\s+([0-9][^\s,]*)/i);
  if (m) { family = 'ios-xe'; version = m[1]; }
  if (!family && /CAT9K_IOSXE|IOSXE|IOS-XE|IOS XE/i.test(t)) { m = t.match(/Version\s+([0-9][^\s,]*)/); if (m) { family = 'ios-xe'; version = m[1]; } }
  if (!family && /NX-OS|Nexus Operating System/i.test(t)) {
    m = t.match(/NXOS:\s*version\s+(\S+)/i) || t.match(/system:\s+version\s+(\S+)/i) || t.match(/NX-OS.*?Version\s+(\S+)/i);
    if (m) { family = 'nx-os'; version = m[1]; }
  }
  if (!family) { m = t.match(/Cisco IOS Software.*?Version\s+([0-9][^\s,]*)/i) || t.match(/IOS \(tm\).*?Version\s+([0-9][^\s,]*)/i); if (m) { family = 'ios'; version = m[1]; } }
  m = t.match(/^.*(?:Cisco IOS|IOS-XE|NX-OS|IOS \(tm\)).*$/m); if (m) line = m[0].trim();
  const model = (t.match(/Model [Nn]umber\s*:\s*(\S+)/) || t.match(/^cisco\s+(\S+)\s+\(.*\)\s+processor/m) || t.match(/^\s*cisco Nexus\S*\s+(\S+.*?)\s+[Cc]hassis/m) || [])[1] || null;
  const uptime = (t.match(/uptime is (.+)$/m) || [])[1] || null;
  const image = (t.match(/System image file is "([^"]+)"/) || [])[1] || null;
  return { family, version, model, uptime, image, line };
}
const FAMILY_LABEL = { ios: 'Cisco IOS', 'ios-xe': 'Cisco IOS XE', 'nx-os': 'Cisco NX-OS', cbs: 'Cisco Business switch firmware' }; // VC_CBS_V29

/** Splits the configuration into top-level blocks: [{ head, lines[] }]. */
function blocks(cfg) {
  const out = [];
  let cur = null;
  for (const raw of String(cfg || '').split('\n')) {
    if (!raw.trim() || raw.trim() === '!') continue;
    if (/^\S/.test(raw)) { cur = { head: raw.trim(), lines: [] }; out.push(cur); } else if (cur) cur.lines.push(raw.trim());
  }
  return out;
}

function checksFrom(r, cfgText) {
  const checks = [];
  const add = (id, title, state, detail, severity, advice) => checks.push({ id, title, state, detail: String(detail || '').slice(0, 900), severity, advice });
  const ports = new Set(r.openPorts || []);
  const ssh = r.sshServerId || '';
  // network side (always)
  add('net-telnet', 'Telnet (TCP 23) not reachable', ports.has(23) ? 'fail' : 'pass', ports.has(23) ? 'TCP 23 accepts connections from the scanner - passwords travel in clear text' : 'TCP 23 closed or filtered from the scanner', 'High', 'Use "transport input ssh" on all VTY lines.');
  add('net-http', 'HTTP management (TCP 80) not reachable', ports.has(80) ? 'fail' : 'pass', ports.has(80) ? 'TCP 80 is open (unencrypted web management)' : 'TCP 80 closed or filtered', 'High', 'Disable with "no ip http server" unless required; prefer HTTPS restricted by an ACL.');
  if (ports.has(443)) add('net-https', 'HTTPS management (TCP 443) restricted', 'review', 'TCP 443 is reachable from the scanner (web UI). The IOS XE web UI has had actively exploited vulnerabilities.', 'High', 'If not needed: "no ip http secure-server". Otherwise restrict with "ip http access-class" to admin networks.');
  const ipSsh = String(r.cli?.outputs?.['show ip ssh'] || '');
  const v1 = /^SSH-1\.99-|^SSH-1\./.test(ssh) || /version 1\.(99|5)\b/i.test(ipSsh);
  if (ssh) add('ssh-v1', 'SSH protocol version 1 disabled', v1 ? 'fail' : 'pass', `Device identifies as "${ssh}"${v1 ? ' - SSH version 1.99 = SSHv1 still accepted' : ''}`, 'High', 'Configure "ip ssh version 2".');
  if ((r.weakAlgorithms || []).length) add('ssh-weak-algos', 'No weak SSH algorithms offered', 'review', `Offered: ${r.weakAlgorithms.join(', ')}`, 'Medium', 'On IOS-XE/15.x use "ip ssh server algorithm" to allow only strong kex/ciphers/MACs; on old IOS upgrade the software.');
  const comm = Object.keys(r.snmp || {});
  add('snmp-default', 'SNMP does not answer default communities', comm.length ? 'fail' : 'pass', comm.length ? `SNMP answered with community: ${comm.join(', ')}` : 'No answer to "public"/"private" from the scanner', 'Critical', 'Remove default communities; use SNMPv3 (authPriv) restricted by an ACL.');
  if (!cfgText) {
    add('config-read', 'Running configuration readable', 'review', r.mode === 'probe' ? 'No credential stored - only network-side checks were possible.' : r.cli?.enable === 'failed' ? 'Enable password was rejected - "show running-config" needs privilege 15.' : 'The account could not read the running configuration (needs privilege 15 or the enable password).', 'Medium', 'Store username, password and enable password on Connection & credential.');
    return checks;
  }
  const cfg = String(cfgText);
  const has = (re) => re.test(cfg);
  const bl = blocks(cfg);
  const vty = bl.filter((b) => /^line vty/i.test(b.head));
  // VTY transport
  const telnetVty = vty.filter((b) => b.lines.some((l) => /^transport input .*\b(telnet|all)\b/i.test(l)));
  const noTransport = vty.filter((b) => !b.lines.some((l) => /^transport input/i.test(l)));
  add('vty-telnet', 'VTY lines accept SSH only', telnetVty.length ? 'fail' : noTransport.length ? 'review' : 'pass',
    telnetVty.length ? `Telnet allowed on: ${telnetVty.map((b) => b.head).join(', ')}` : noTransport.length ? `No "transport input" on: ${noTransport.map((b) => b.head).join(', ')} (older IOS defaults allow telnet)` : 'All VTY lines: transport input ssh', 'High', 'Under every "line vty": transport input ssh');
  const noAcl = vty.filter((b) => !b.lines.some((l) => /^access-class\s+\S+\s+in/i.test(l)));
  add('vty-acl', 'Management access restricted (VTY access-class)', vty.length && !noAcl.length ? 'pass' : 'review', noAcl.length ? `No access-class on: ${noAcl.map((b) => b.head).join(', ')}` : 'access-class present', 'Medium', 'Allow SSH only from admin networks: "access-class <ACL> in" on every VTY line.');
  const noTimeout = bl.filter((b) => /^line (vty|con)/i.test(b.head) && b.lines.some((l) => /^exec-timeout 0( 0)?$/i.test(l)));
  if (noTimeout.length) add('exec-timeout', 'Idle sessions time out', 'fail', `exec-timeout 0 0 on: ${noTimeout.map((b) => b.head).join(', ')}`, 'Low', 'Set "exec-timeout 10 0" (or less).');
  // SSH version in config
  if (has(/^ip ssh version 1\b/m)) add('ssh-v1-config', 'SSH version 2 enforced in configuration', 'fail', 'ip ssh version 1', 'High', 'ip ssh version 2');
  // HTTP server
  const httpOn = has(/^ip http server\b/m), httpsOn = has(/^ip http secure-server\b/m);
  add('http-server', 'HTTP server disabled', httpOn ? 'fail' : 'pass', httpOn ? 'ip http server is enabled' : 'not enabled', 'High', 'no ip http server');
  if (httpsOn) add('https-server', 'HTTPS web UI disabled or restricted', has(/^ip http access-class\b/m) ? 'pass' : 'review', has(/^ip http access-class\b/m) ? 'ip http secure-server with access-class' : 'ip http secure-server without "ip http access-class"', 'High', 'no ip http secure-server, or restrict it with ip http access-class.');
  // SNMP
  const comms = cfg.split('\n').filter((l) => /^snmp-server community\s/i.test(l));
  const defaults = comms.filter((l) => /<removed:DEFAULT>/.test(l));
  const rw = comms.filter((l) => /\sRW\b/i.test(l));
  const noAclComm = comms.filter((l) => !/\s(RO|RW)\s+\S+/i.test(l) && !/\sview\s/i.test(l));
  if (comms.length) {
    add('snmp-community-default', 'No default SNMP community names', defaults.length ? 'fail' : 'pass', defaults.length ? `${defaults.length} default community name(s) configured (public/private/...)` : `${comms.length} community string(s), none default`, 'Critical', 'Replace with SNMPv3 users; remove default communities.');
    add('snmp-rw', 'No read-write SNMP community', rw.length ? 'fail' : 'pass', rw.length ? `${rw.length} RW community string(s) - allow configuration changes over SNMP` : 'No RW communities', 'High', 'Remove RW communities.');
    add('snmp-acl', 'SNMP communities restricted by ACL', noAclComm.length ? 'review' : 'pass', noAclComm.length ? `${noAclComm.length} community string(s) without an ACL` : 'All communities have an ACL', 'Medium', 'Append an ACL number/name to each community.');
  }
  // passwords
  const enPw = cfg.match(/^enable password(?:\s+(\d))?\s/m), enSec = cfg.match(/^enable secret(?:\s+(\d))?\s/m);
  if (enPw && !enSec) add('enable-secret', 'Enable secret used (not enable password)', 'fail', `enable password type ${enPw[1] || '0 (plain text)'} - reversible`, 'High', 'enable algorithm-type scrypt secret <password>, then "no enable password".');
  else if (enSec) add('enable-secret', 'Strong enable secret', ['8', '9'].includes(enSec[1]) ? 'pass' : 'review', `enable secret type ${enSec[1] || '5'}${['8', '9'].includes(enSec[1]) ? '' : ' (MD5 - prefer type 8/9)'}`, 'Medium', 'enable algorithm-type scrypt secret <password>');
  const weakUsers = cfg.split('\n').filter((l) => /^username\s+\S+.*\spassword\s/i.test(l));
  add('user-passwords', 'Local users use "secret" (hashed)', weakUsers.length ? 'fail' : 'pass', weakUsers.length ? `${weakUsers.length} local user(s) with "password" (type 0/7 is reversible): ${weakUsers.map((l) => l.split(/\s+/)[1]).join(', ')}` : 'No reversible local user passwords', 'High', 'username <name> algorithm-type scrypt secret <password>');
  const plain = cfg.split('\n').filter((l) => /^(\s*password|enable password|username\s+\S+.*\spassword)\s+(0\s+<removed>|<removed:plain-or-type0>)/i.test(l)).length;
  add('service-password-encryption', 'No clear-text passwords in configuration', plain ? 'fail' : has(/^service password-encryption/m) ? 'pass' : 'review', plain ? `${plain} clear-text (type 0) secret(s) in the configuration` : has(/^service password-encryption/m) ? 'service password-encryption enabled' : 'service password-encryption not enabled', 'Medium', 'service password-encryption, and move to secret type 8/9.');
  // AAA, logging, NTP, banner, small services
  add('aaa', 'Centralised authentication (AAA)', has(/^aaa new-model/m) ? 'pass' : 'review', has(/^aaa new-model/m) ? 'aaa new-model' : 'no aaa new-model - local passwords only', 'Medium', 'aaa new-model with TACACS+/RADIUS and a local fallback user.');
  add('logging', 'Logs sent to a central server', has(/^logging (host\s+)?\d/m) || has(/^logging host\s/m) ? 'pass' : 'review', has(/^logging (host\s+)?\S/m) ? 'logging host configured' : 'No syslog server configured', 'Low', 'logging host <syslog server>');
  add('ntp', 'Time synchronised (NTP)', has(/^ntp server\s/m) ? 'pass' : 'review', has(/^ntp server\s/m) ? 'ntp server configured' : 'No NTP server - log timestamps unreliable', 'Low', 'ntp server <server>');
  add('banner', 'Login banner configured', has(/^banner (login|motd)\s/m) ? 'pass' : 'review', has(/^banner (login|motd)\s/m) ? 'banner present' : 'No login/motd banner', 'Low', 'banner login ^ Authorised access only ^');
  const small = ['service tcp-small-servers', 'service udp-small-servers', 'ip finger', 'service finger', 'ip bootp server', 'service config'].filter((s) => new RegExp(`^${s}\\b`, 'm').test(cfg));
  if (small.length) add('small-services', 'Legacy small services disabled', 'fail', small.join(', '), 'Medium', small.map((s) => `no ${s}`).join('; '));
  if (has(/^ip source-route\b/m)) add('source-route', 'IP source routing disabled', 'review', 'ip source-route', 'Low', 'no ip source-route');
  if (has(/^vstack\b/m) || has(/^vstack config/m)) add('smart-install', 'Smart Install (vstack) disabled', 'fail', 'vstack enabled - Smart Install has known-exploited vulnerabilities (CVE-2018-0171)', 'Critical', 'no vstack');
  return checks;
}

function inventoryFrom(asset, r) {
  const outputs = r.cli?.outputs || {};
  const okOut = (k) => (outputs[k] && !/^%VC-ERROR|^\s*\^?\s*\n?%\s*(Invalid|Incomplete|Ambiguous|Authorization)/im.test(outputs[k].slice(0, 300)) ? outputs[k] : null);
  let v = parseVersion(okOut('show version') || '');
  let versionSource = v.version ? 'show version' : null;
  if (!v.version && r.snmp) { for (const d of Object.values(r.snmp)) { const x = parseVersion(d); if (x.version) { v = x; versionSource = 'SNMP sysDescr'; break; } } }
  if (!v.version) {
    const n = String(asset.notes || '');
    const ver = (n.match(/^\s*version\s*[:=]\s*(\S+)/im) || [])[1];
    const fam = ((n.match(/^\s*platform\s*[:=]\s*(ios-xe|iosxe|ios xe|nx-os|nxos|ios)\b/im) || [])[1] || '').toLowerCase().replace(/\s|iosxe/g, (m) => (m === 'iosxe' ? 'ios-xe' : '-')).replace('nxos', 'nx-os');
    if (ver) { v = { ...v, family: fam === 'ios-xe' || fam === 'nx-os' ? fam : /^1[6-9]\.|^3\.\d+\.\d+S/i.test(ver) ? 'ios-xe' : 'ios', version: ver }; versionSource = 'asset Notes (entered manually)'; }
  }
  const cfgRaw = okOut('show running-config');
  const cfgOk = cfgRaw && /(^|\n)(hostname|version|interface|line vty)\b/.test(cfgRaw) ? cfgRaw : null;
  const checks = checksFrom(r, cfgOk ? sanitizeConfig(cfgOk) : null); // checks read the type numbers / DEFAULT markers
  if (v.family === 'cbs') cbsChecks(checks, cfgOk ? sanitizeConfig(cfgOk) : null); // VC_CBS_V29
  const label = v.family ? FAMILY_LABEL[v.family] : 'Cisco (version unknown)';
  const ports = (r.openPorts || []).map((p) => ({ port: p, process: { 22: 'ssh', 23: 'telnet', 80: 'http', 443: 'https' }[p] || '' }));
  const openPorts = okOut('show control-plane host open-ports');
  if (openPorts) for (const l of openPorts.split('\n')) { const m = l.match(/^\s*tcp\s+\S+:(\d+)\s+\S+\s+LISTEN\s+(.*)$/i); if (m && !ports.some((x) => x.port === Number(m[1]))) ports.push({ port: Number(m[1]), process: m[2].trim().slice(0, 40) }); }
  const pid = ((okOut('show inventory') || '').match(/PID:\s*(\S+)/) || [])[1] || null;
  return {
    platform: 'cisco',
    hostname: r.cli?.hostname || asset.name,
    os: { caption: `${label}${v.version ? ` ${v.version}` : ''}${v.model || pid ? ` (${v.model || pid})` : ''}`, family: v.family, version: v.version, versionSource, model: v.model || pid, uptime: v.uptime, image: v.image, versionLine: v.line },
    software: v.version ? [{ name: label, version: v.version, publisher: 'Cisco' }] : [],
    ports, checks, packages: [],
    network: {
      mode: r.mode, sshServerId: r.sshServerId || null, hostKey: r.ssh?.fingerprint || null, hostKeyType: r.ssh?.hostKeyType || null,
      negotiated: r.ssh?.negotiated || null, offers: r.ssh?.offers || null, weakAlgorithms: r.weakAlgorithms || [],
      authMethod: r.ssh?.authMethod || null, enable: r.cli?.enable || null, privileged: !!r.cli?.privileged,
      snmpDefaultCommunities: Object.keys(r.snmp || {}), openPorts: r.openPorts || [], configCollected: !!cfgOk,
    },
    // stored for re-verification and troubleshooting (secrets removed)
    rawOutputs: Object.fromEntries(Object.entries(outputs).map(([k, x]) => [k, k === 'show running-config' ? sanitizeConfig(x) : String(x).slice(0, 200000)])),
  };
}

async function collectCisco(asset, timeoutMs = 10 * 60000) {
  if (!SAFE_HOST.test(asset.host)) throw new Error('Invalid host name');
  const cred = asset.secretBlob ? await readCredential(asset.secretBlob) : null;
  const full = !!(cred && cred.password && asset.username);
  const r = await runSession({ host: asset.host, port: asset.sshPort || 22, mode: full ? 'full' : 'probe', username: asset.username, password: cred?.password || '', enable: cred?.enable || '', trustNew: false, commands: COMMANDS }, Math.min(timeoutMs, 15 * 60000));
  if (!r.ok && full) throw new Error(r.error || 'Switch collection failed');
  if (!r.ok && !r.openPorts) throw new Error(r.error || 'Switch not reachable');
  const inv = inventoryFrom(asset, r);
  if (!r.ok) inv.network.probeError = r.error;
  return inv;
}

async function testCisco(asset, trustNew) {
  if (!SAFE_HOST.test(asset.host)) throw new Error('Invalid host name');
  const cred = asset.secretBlob ? await readCredential(asset.secretBlob) : null;
  const full = !!(cred && cred.password && asset.username);
  const r = await runSession({ host: asset.host, port: asset.sshPort || 22, mode: full ? 'full' : 'trust-only', username: asset.username, password: cred?.password || '', enable: cred?.enable || '', trustNew: !!trustNew, commands: ['show version'] }, 90000);
  if (!r.ok) throw new Error(r.error || 'Connection failed');
  const v = parseVersion(r.cli?.outputs?.['show version'] || '');
  return {
    device: r.sshServerId, hostKey: `${r.ssh?.hostKeyType || ''} ${r.ssh?.fingerprint || ''}`.trim(),
    hostKeyStatus: r.ssh?.newlyTrusted ? 'trusted now' : r.ssh?.alreadyTrusted ? 'already trusted' : 'trusted',
    login: full ? `ok (${r.ssh?.authMethod})` : 'not tested - no credential stored (network-side checks only)',
    hostname: r.cli?.hostname || '', privilege: full ? (r.cli?.privileged ? 'privileged (#)' : `user mode (>) - enable ${r.cli?.enable}`) : '',
    software: v.version ? `${FAMILY_LABEL[v.family]} ${v.version}${v.model ? ` (${v.model})` : ''}` : full ? 'version not recognised - send the stored output' : '',
    weakAlgorithms: (r.weakAlgorithms || []).join(', ') || 'none',
  };
}

module.exports = { collectCisco, testCisco, parseVersion, sanitizeConfig, checksFrom, inventoryFrom, COMMANDS };

// VC_CBS_V29: Cisco Business switches use their own configuration language - IOS-only checks are replaced.
function cbsChecks(checks, cfg) {
  const IOS_ONLY = new Set(['vty-telnet', 'vty-acl', 'exec-timeout', 'ssh-v1-config', 'http-server', 'https-server', 'enable-secret', 'user-passwords',
    'service-password-encryption', 'aaa', 'ntp', 'banner', 'small-services', 'source-route', 'smart-install']);
  for (let i = checks.length - 1; i >= 0; i--) if (IOS_ONLY.has(checks[i].id)) checks.splice(i, 1);
  for (const c of checks) {
    if (c.id === 'net-telnet') c.advice = 'Disable Telnet: "no ip telnet server".';
    if (c.id === 'net-http') c.advice = 'Use HTTPS only: "no ip http server" (keep "ip https server" if the web UI is needed).';
    if (c.id === 'ssh-v1') c.advice = 'Use SSH version 2 only.';
    if (c.id === 'config-read') c.advice = 'Store the switch username and password (the account needs privilege 15 to read the configuration).';
  }
  if (!cfg) return;
  const add = (id, title, state, detail, severity, advice) => checks.push({ id, title, state, detail: String(detail || '').slice(0, 900), severity, advice });
  const has = (re) => re.test(cfg);
  add('cbs-telnet', 'Telnet server disabled', has(/^ip telnet server\b/m) ? 'fail' : 'pass', has(/^ip telnet server\b/m) ? 'ip telnet server is enabled - passwords travel in clear text' : 'Telnet server not enabled', 'High', 'no ip telnet server');
  add('cbs-http', 'Web management uses HTTPS only', has(/^no ip http server\b/m) ? 'pass' : 'review', has(/^no ip http server\b/m) ? 'no ip http server' : 'HTTP web management is not explicitly disabled (enabled by default on these switches)', 'High', 'no ip http server');
  add('cbs-sntp', 'Time synchronised (SNTP)', has(/^sntp (server|unicast)/m) ? 'pass' : 'review', has(/^sntp (server|unicast)/m) ? 'SNTP configured' : 'No SNTP server - log timestamps unreliable', 'Low', 'sntp server <server>');
}
