'use strict';
// Windows inventory over WinRM (PowerShell remoting). Runs as the Windows account of this app,
// or with a DPAPI-protected credential stored for the asset.
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const paths = require('../paths');
const { SAFE_HOST, SAFE_PATH } = require('../util');

const SCRIPT = path.join(__dirname, 'windows-collect.ps1');

const WRAPPER = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$apps = @(); if ($env:VS_APPS) { $apps = $env:VS_APPS -split '\\|' }
$pyapps = @(); if ($env:VS_PYAPPS) { $pyapps = $env:VS_PYAPPS -split '\\|' }
$exes = @(); if ($env:VS_EXES) { $exes = $env:VS_EXES -split '\\|' }
$probes = "$env:VS_PROBES"
$p = @{}
if ($env:VS_LOCAL -ne '1') {
  $p.ComputerName = $env:VS_HOST
  $p.SessionOption = New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 900000
  if ($env:VS_SSL -eq '1') { $p.UseSSL = $true }
  if ($env:VS_BLOB) {
    $sec = ConvertTo-SecureString $env:VS_BLOB
    $p.Credential = New-Object System.Management.Automation.PSCredential($env:VS_USER, $sec)
  }
}
if ($env:VS_MODE -eq 'test') {
  $sb = { [pscustomobject]@{ hostname = $env:COMPUTERNAME; os = (Get-CimInstance Win32_OperatingSystem).Caption; build = [Environment]::OSVersion.Version.ToString(); user = [Security.Principal.WindowsIdentity]::GetCurrent().Name } }
  if ($env:VS_LOCAL -eq '1') { $r = & $sb } else { $r = Invoke-Command @p -ScriptBlock $sb }
} else {
  if ($env:VS_LOCAL -eq '1') { $r = & $env:VS_SCRIPT -AppPaths $apps -ProbesJson $probes -PythonPaths $pyapps -ExePaths $exes }
  else {
    $argList = New-Object 'System.Collections.Generic.List[object]'
    $argList.Add([string[]]$apps); $argList.Add([string]$probes); $argList.Add([string[]]$pyapps); $argList.Add([string[]]$exes)
    $r = Invoke-Command @p -FilePath $env:VS_SCRIPT -ArgumentList $argList.ToArray()
  }
}
$r | Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName | ConvertTo-Json -Depth 6 -Compress
`;

function isLocal(host) {
  const h = host.toLowerCase();
  return ['localhost', '127.0.0.1', '::1'].includes(h) || h === os.hostname().toLowerCase();
}

function friendly(msg) {
  const m = String(msg);
  if (/default authentication may be used with an IP address|TrustedHosts/i.test(m)) return 'Kerberos does not work with an IP address. Use the server HOSTNAME (e.g. SERVER01) in the Host field, or enable WinRM HTTPS with a stored credential.';
  if (/Access is denied/i.test(m)) return 'Access denied. The account needs administrator rights on the target (or set a credential for this asset).';
  if (/WinRM cannot complete the operation|cannot connect to the destination|network path was not found/i.test(m)) return 'WinRM is not reachable. Check that WinRM is enabled on the target, the hostname resolves, and TCP 5985 (or 5986 for HTTPS) is allowed from this computer.';
  if (/Key not valid for use in specified state|ConvertTo-SecureString/i.test(m)) return 'The stored credential cannot be decrypted by the Windows account now running this app (DPAPI). Re-enter the credential on the asset page.';
  return m.replace(/\s+/g, ' ').slice(0, 600);
}

const asArray = (x) => (x == null ? [] : Array.isArray(x) ? x : [x]);

/** Read-only probes declared in config/product-identities.json (registry values / file versions). */
function loadProbes() {
  try {
    const file = path.join(paths.config, 'product-identities.json');
    const list = [];
    for (const idn of JSON.parse(fs.readFileSync(file, 'utf8')).identities || []) {
      for (const p of idn.probes || []) {
        if (!['registry', 'file-version'].includes(p.type)) continue;
        if (p.type === 'registry' && !/^HKLM:\\/.test(String(p.path || ''))) continue;
        if (p.type === 'file-version' && !/^[A-Za-z]:\\/.test(String(p.path || ''))) continue;
        list.push({ identity: idn.id, id: String(p.id), type: p.type, path: String(p.path), value: String(p.value || '') });
      }
    }
    return list.slice(0, 50);
  } catch { return []; }
}

function run(asset, mode, timeoutMs) {
  return new Promise((resolve, reject) => {
    if (process.platform !== 'win32') return reject(new Error('Windows targets can only be scanned when this app runs on Windows.'));
    if (!SAFE_HOST.test(asset.host)) return reject(new Error('Invalid host name'));
    const apps = asArray(asset.nodeAppPaths).filter((p) => SAFE_PATH.test(p));
    const pyapps = asArray(asset.pythonPaths).filter((p) => SAFE_PATH.test(p)); // VC_APPSCAN_V1
    const exes = asArray(asset.exePaths).filter((p) => SAFE_PATH.test(p));
    const env = {
      ...process.env, VS_MODE: mode, VS_HOST: asset.host, VS_SCRIPT: SCRIPT, VS_APPS: apps.join('|'), VS_PYAPPS: pyapps.join('|'), VS_EXES: exes.join('|'),
      VS_LOCAL: isLocal(asset.host) ? '1' : '0', VS_SSL: asset.useSsl ? '1' : '0',
      VS_USER: asset.username || '', VS_BLOB: asset.username && asset.secretBlob ? asset.secretBlob : '',
      VS_PROBES: JSON.stringify(loadProbes()),
    };
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', WRAPPER], { env, windowsHide: true });
    let out = '', err = '';
    const t = setTimeout(() => { child.kill(); reject(new Error('Collection timed out')); }, timeoutMs);
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));
    child.on('error', (e) => { clearTimeout(t); reject(e); });
    child.on('close', (code) => {
      clearTimeout(t);
      const text = out.trim();
      if (!text) return reject(new Error(friendly(err || `PowerShell exited with code ${code}`)));
      try { resolve(JSON.parse(text)); } catch (e) { reject(new Error(`Could not read collector output: ${e.message}`)); }
    });
  });
}

/** Attaches executable versions, install folder and services to each program (collected as flat lists). */
function attachEvidence(software, versionEvidence, programEvidence) {
  const key = (n, v) => `${n}|${v}`.toLowerCase();
  const versions = new Map(), programs = new Map();
  for (const e of versionEvidence) {
    if (!e || !e.program) continue;
    const k = key(e.program, e.version);
    if (!versions.has(k)) versions.set(k, []);
    versions.get(k).push({ source: String(e.source || ''), fileVersion: String(e.fileVersion || ''), productVersion: String(e.productVersion || '') });
  }
  for (const p of programEvidence) if (p && p.program) programs.set(key(p.program, p.version), p);
  return software.map((s) => {
    const k = key(s.name, s.version);
    const p = programs.get(k);
    return {
      ...s,
      ...(versions.has(k) ? { versionEvidence: versions.get(k) } : {}),
      ...(p ? { installLocation: p.installLocation || null, services: asArray(p.services).map((x) => ({ name: x.name, state: x.state, startMode: x.startMode, startName: x.startName, path: x.path })) } : {}),
    };
  });
}

async function collectWindows(asset, timeoutMs = 15 * 60000) {
  const r = await run(asset, 'collect', timeoutMs);
  const seen = new Set();
  const software = asArray(r.software).filter((s) => { const k = `${s.name}|${s.version}`.toLowerCase(); if (seen.has(k)) return false; seen.add(k); return true; });
  let exeRes = { executables: [], checks: [] }; // VC_APPSCAN_V1
  try { exeRes = require('./exe-collect').process(asArray(r.executables)); } catch (e) { exeRes.checks.push({ id: 'exe-analysis', title: 'Executable analysis failed', state: 'review', detail: String(e.message).slice(0, 400), severity: 'Low', advice: '' }); }
  return {
    platform: 'windows', hostname: r.hostname, os: r.os || {},
    hotfixes: asArray(r.hotfixes), ports: asArray(r.ports), sqlInstances: asArray(r.sqlInstances),
    checks: asArray(r.checks).concat(exeRes.checks), pythonEnvs: asArray(r.pythonEnvs), executables: exeRes.executables.concat((() => { try { return require('../match/depfiles').dotnetEntries(asArray(r.lockfiles)); } catch (e) { return []; } })()), lockfiles: (() => { try { return require('../match/depfiles').npmLockfiles(asArray(r.lockfiles)); } catch (e) { return asArray(r.lockfiles); } })(), /* VC_DEPFILES_V1 */ probes: asArray(r.probes), ocxFiles: asArray(r.ocxFiles), libraryFiles: asArray(r.libraryFiles), libraryErrors: asArray(r.libraryErrors), /* VC_DLL_OCX_V1 */ /* VC_OCXVER_V1 */
    ...(r.dotnetCollected ? { dotnet: asArray(r.dotnet) } : {}),
    ...(r.netFramework !== undefined ? { netFramework: asArray(r.netFramework) } : {}),
    software: attachEvidence(software, asArray(r.versionEvidence), asArray(r.programEvidence)),
  };
}

const testWindows = (asset) => run(asset, 'test', 90000);

module.exports = { collectWindows, testWindows, friendly, attachEvidence, loadProbes };
