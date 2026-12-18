'use strict';
// Linux inventory over SSH using the OpenSSH client built into Windows (ssh.exe). Key-based login only.
// Host keys are pinned in data/ssh_known_hosts: the first trust must be approved in the app ("Test & trust").
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const cfgPaths = require('../paths');
const { SAFE_HOST, SAFE_PATH } = require('../util');

const SCRIPT = (apps) => [
  "echo '##OS'; cat /etc/os-release",
  "echo '##KERNEL'; uname -r",
  "echo '##DPKG'; command -v dpkg-query >/dev/null && dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\n'",
  "echo '##RPM'; command -v rpm >/dev/null && rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n'",
  "echo '##PORTS'; (ss -tlnpH 2>/dev/null || ss -tlnH 2>/dev/null)",
  "echo '##SSHD'; (sshd -T 2>/dev/null || sudo -n sshd -T 2>/dev/null) | grep -Ei '^(permitrootlogin|passwordauthentication|permitemptypasswords|x11forwarding) '",
  "echo '##UPGRADABLE'; (command -v apt >/dev/null && apt list --upgradable 2>/dev/null | grep -c upgradable) || true",
  "echo '##REBOOT'; [ -f /var/run/reboot-required ] && echo yes",
  "echo '##UFW'; (command -v ufw >/dev/null && sudo -n ufw status 2>/dev/null | head -1) || true",
  ...apps.map((p) => `echo '##LOCK ${p}'; cat '${p.replace(/\/$/, '')}/package-lock.json' 2>/dev/null`),
  "echo '##END'",
].map((c) => `{ ${c}; } ; true`).join('\n') + '\n';

function parse(text) {
  const sec = {}, locks = [];
  let cur = null, buf = [];
  const flush = () => { if (!cur) return; if (cur.startsWith('LOCK ')) locks.push({ app: cur.slice(5), content: buf.join('\n') }); else sec[cur] = buf; };
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^##(.+)$/);
    if (m) { flush(); cur = m[1].trim(); buf = []; } else if (cur) buf.push(line);
  }
  flush();
  const osr = {};
  for (const l of sec.OS || []) { const m = l.match(/^([A-Z_]+)=(.*)$/); if (m) osr[m[1]] = m[2].replace(/^"|"$/g, ''); }
  const packages = [];
  for (const l of sec.DPKG || []) {
    const [st, name, version, src, srcVer] = l.split('\t');
    if (st && st.startsWith('ii')) packages.push({ name, version, source: (src || name).split(' ')[0], sourceVersion: srcVer || version });
  }
  for (const l of sec.RPM || []) { const [name, v] = l.split('\t'); if (name && v && name !== 'gpg-pubkey') packages.push({ name, version: v.replace(/^0:/, '') }); }
  const ports = [];
  for (const l of sec.PORTS || []) {
    const cols = l.trim().split(/\s+/), local = cols.find((c) => /:\d+$/.test(c));
    if (local) ports.push({ port: Number(local.split(':').pop()), address: local.slice(0, local.lastIndexOf(':')), process: (l.match(/users:\(\("([^"]+)"/) || [])[1] || '' });
  }
  const sshd = {};
  for (const l of sec.SSHD || []) { const [k, v] = l.trim().split(/\s+/); if (k) sshd[k.toLowerCase()] = (v || '').toLowerCase(); }
  const checks = [];
  const add = (id, title, state, detail, severity, advice) => checks.push({ id, title, state, detail, severity, advice });
  if (Object.keys(sshd).length) {
    add('ssh-root', 'SSH root login disabled', sshd.permitrootlogin === 'yes' ? 'fail' : sshd.permitrootlogin === 'no' ? 'pass' : 'review', `PermitRootLogin=${sshd.permitrootlogin}`, 'High', 'Set PermitRootLogin no.');
    add('ssh-password', 'SSH password authentication disabled', sshd.passwordauthentication === 'yes' ? 'review' : 'pass', `PasswordAuthentication=${sshd.passwordauthentication}`, 'Medium', 'Prefer key-based login.');
    add('ssh-empty', 'SSH empty passwords forbidden', sshd.permitemptypasswords === 'yes' ? 'fail' : 'pass', `PermitEmptyPasswords=${sshd.permitemptypasswords}`, 'Critical', 'Set PermitEmptyPasswords no.');
  } else add('sshd', 'SSH daemon configuration readable', 'review', 'Could not read sshd -T (needs sudo for sshd -T)', 'Low', 'Allow the scan user: sudo -n /usr/sbin/sshd -T');
  const up = Number((sec.UPGRADABLE || []).join('').trim());
  if (!Number.isNaN(up) && (sec.UPGRADABLE || []).join('').trim() !== '') add('pending-updates', 'No pending package updates', up === 0 ? 'pass' : 'fail', `${up} package(s) can be upgraded`, up > 20 ? 'High' : 'Medium', 'Apply updates (apt upgrade).');
  const reboot = (sec.REBOOT || []).some((l) => l.trim() === 'yes');
  add('reboot', 'No pending reboot', reboot ? 'review' : 'pass', reboot ? 'Reboot required to activate updates (e.g. new kernel)' : 'OK', 'Medium', 'Reboot in the next maintenance window.');
  const ufw = (sec.UFW || []).join(' ').trim();
  if (ufw) add('ufw', 'Host firewall active', /inactive/i.test(ufw) ? 'review' : 'pass', ufw, 'Medium', 'Enable ufw or confirm a network firewall protects this host.');
  return { platform: 'linux', hostname: osr.HOSTNAME, os: { ...osr, kernel: (sec.KERNEL || [])[0] || '' }, packages, ports, checks, lockfiles: locks };
}

function ssh(asset, script, { trustNew = false, timeoutMs }) {
  return new Promise((resolve, reject) => {
    if (!SAFE_HOST.test(asset.host)) return reject(new Error('Invalid host name'));
    if (!asset.username || !/^[A-Za-z0-9._-]{1,64}$/.test(asset.username)) return reject(new Error('Set the SSH username for this Linux asset'));
    if (!asset.sshKeyPath || !fs.existsSync(asset.sshKeyPath)) return reject(new Error('Set a valid SSH private key path for this Linux asset (password login is not supported)'));
    const args = ['-i', asset.sshKeyPath, '-p', String(asset.sshPort || 22), '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=20',
      '-o', `UserKnownHostsFile=${cfgPaths.knownHosts}`, '-o', `StrictHostKeyChecking=${trustNew ? 'accept-new' : 'yes'}`,
      `${asset.username}@${asset.host}`, 'sh -s'];
    const child = spawn(process.platform === 'win32' ? 'ssh.exe' : 'ssh', args, { windowsHide: true });
    let out = '', err = '';
    const t = setTimeout(() => { child.kill(); reject(new Error('SSH timed out')); }, timeoutMs);
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));
    child.on('error', (e) => { clearTimeout(t); reject(new Error(`Cannot start ssh: ${e.message}. Install the Windows "OpenSSH Client" optional feature.`)); });
    child.on('close', (code) => {
      clearTimeout(t);
      if (code !== 0 && !out) {
        if (/Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED/i.test(err)) return reject(new Error('Host key is not trusted or has CHANGED. Use "Test & trust host key" only if you are sure this is the right server.'));
        return reject(new Error(err.trim().slice(0, 500) || `ssh exited with code ${code}`));
      }
      resolve(out);
    });
    child.stdin.end(script);
  });
}

async function collectLinux(asset, timeoutMs = 10 * 60000) {
  const apps = (asset.nodeAppPaths || []).filter((p) => SAFE_PATH.test(p) && !p.includes("'"));
  return parse(await ssh(asset, SCRIPT(apps), { timeoutMs }));
}

async function testLinux(asset, trustNew) {
  const out = await ssh(asset, "echo \"hostname=$(hostname)\"; . /etc/os-release; echo \"os=$PRETTY_NAME\"; echo \"user=$(id -un)\"\n", { trustNew, timeoutMs: 60000 });
  return Object.fromEntries(out.trim().split(/\r?\n/).map((l) => l.split('=')).filter((x) => x.length >= 2).map(([k, ...v]) => [k, v.join('=')]));
}

module.exports = { collectLinux, testLinux, parse };
