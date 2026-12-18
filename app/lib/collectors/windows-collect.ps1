# VC collector - read-only inventory and configuration collection. It changes nothing on the server.
# Compatible with Windows PowerShell 5.1. Lockfiles are transferred as Base64 bytes.
# ProbesJson: optional read-only registry/file probes from config\product-identities.json (naming config).
param([string[]]$AppPaths = @(), [string]$ProbesJson = '', [string[]]$PythonPaths = @(), [string[]]$ExePaths = @())
$ErrorActionPreference = 'SilentlyContinue'

$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$displayVersion = if ($cv.DisplayVersion) { $cv.DisplayVersion } else { $cv.ReleaseId }
$hotfixes = @(Get-HotFix | ForEach-Object {
    [pscustomobject]@{
        id = $_.HotFixID
        installedOn = if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } else { $null }
    }
})
$regPaths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'

# ---------- installed programs + per-program evidence ----------
# VC_VERSION_EVIDENCE: version numbers stamped into each program's own executables, its install folder and
# the Windows services running from it. Generic: no product names. Used only when the installer version
# alone cannot decide a comparison, and shown as evidence in the report.
$allServices = @(Get-CimInstance Win32_Service | ForEach-Object {
    $m = [regex]::Match("$($_.PathName)".Trim(), '^"?(.+?\.exe)', 'IgnoreCase')
    [pscustomobject]@{ name = "$($_.Name)"; state = "$($_.State)"; startMode = "$($_.StartMode)"; startName = "$($_.StartName)"; exe = $(if ($m.Success) { $m.Groups[1].Value } else { '' }) }
})
function Get-ExePath([string]$text) {
    $t = "$text".Trim()
    if (-not $t) { return $null }
    $m = [regex]::Match($t, '^"?([A-Za-z]:\\[^"]+?\.exe)', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}
function Get-ProgramEvidence($entry) {
    $dirs = New-Object System.Collections.ArrayList
    $exes = New-Object System.Collections.ArrayList
    $icon = Get-ExePath ((("$($entry.DisplayIcon)") -split ',')[0])
    if ($icon) { [void]$exes.Add($icon) }
    $loc = "$($entry.InstallLocation)".Trim().Trim('"').TrimEnd('\')
    if ($loc.Length -gt 3) { [void]$dirs.Add($loc); [void]$dirs.Add((Join-Path $loc 'bin')) }
    $un = Get-ExePath "$($entry.UninstallString)"
    if ($un -and $un -notmatch '\\(Windows|ProgramData)\\(Installer|Package Cache)\\' -and $un -notmatch 'msiexec') {
        $ud = Split-Path -Path $un -Parent
        if ($ud.Length -gt 3) { [void]$dirs.Add($ud); [void]$dirs.Add((Join-Path $ud 'bin')) }
    }
    $services = @()
    foreach ($d in @($dirs | Select-Object -Unique)) {
        $prefix = $d.TrimEnd('\') + '\'
        foreach ($s in $allServices) {
            if ($s.exe -and $s.exe.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                [void]$exes.Add($s.exe)
                $services += [pscustomobject]@{ name = $s.name; state = $s.state; startMode = $s.startMode; startName = $s.startName; path = $s.exe }
            }
        }
        if (Test-Path -LiteralPath $d -PathType Container) {
            foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter '*.exe' -File | Select-Object -First 15)) { [void]$exes.Add($f.FullName) }
        }
    }
    $versions = @()
    foreach ($path in @($exes | Select-Object -Unique | Select-Object -First 25)) {
        if ([System.IO.Path]::GetFileName($path) -match '^(unins|uninst|setup|install)') { continue }
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $vi = (Get-Item -LiteralPath $path).VersionInfo
        if (-not $vi) { continue }
        $versions += [pscustomobject]@{ source = [string]$path; fileVersion = "$($vi.FileVersion)".Trim(); productVersion = "$($vi.ProductVersion)".Trim() }
    }
    return [pscustomobject]@{ installLocation = $(if ($loc.Length -gt 3) { $loc } else { $null }); services = @($services | Sort-Object name -Unique); versions = $versions }
}
$software = @(); $versionEvidence = @(); $programEvidence = @()
foreach ($entry in @(Get-ItemProperty $regPaths | Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName })) {
    $swName = "$($entry.DisplayName)".Trim(); $swVersion = "$($entry.DisplayVersion)".Trim()
    $software += [pscustomobject]@{ name = $swName; version = $swVersion; publisher = "$($entry.Publisher)".Trim() }
    $ev = Get-ProgramEvidence $entry
    foreach ($e in @($ev.versions)) {
        $versionEvidence += [pscustomobject]@{ program = $swName; version = $swVersion; source = $e.source; fileVersion = $e.fileVersion; productVersion = $e.productVersion }
    }
    $programEvidence += [pscustomobject]@{ program = $swName; version = $swVersion; installLocation = $ev.installLocation; services = @($ev.services) }
}

# ---------- optional read-only probes (configured in product-identities.json) ----------
$probeResults = @()
if ($ProbesJson) {
    $probes = $null
    try { $probes = $ProbesJson | ConvertFrom-Json } catch { $probes = $null }   # PS 5.1 returns a JSON array as one object
    foreach ($p in @($probes) | Select-Object -First 50) {
        $found = $false; $value = $null
        if ($p.type -eq 'registry' -and "$($p.path)" -match '^HKLM:\\') {
            $item = Get-ItemProperty -LiteralPath "$($p.path)"
            if ($item -and $item.PSObject.Properties.Name -contains "$($p.value)") { $found = $true; $value = "$($item."$($p.value)")" }
        } elseif ($p.type -eq 'file-version' -and "$($p.path)" -match '^[A-Za-z]:\\') {
            if (Test-Path -LiteralPath "$($p.path)" -PathType Leaf) { $found = $true; $value = "$((Get-Item -LiteralPath "$($p.path)").VersionInfo.ProductVersion)".Trim() }
        }
        if ($value -and $value.Length -gt 300) { $value = $value.Substring(0, 300) }
        $probeResults += [pscustomobject]@{ identity = "$($p.identity)"; id = "$($p.id)"; found = $found; value = $value }
    }
}

$ports = @(Get-NetTCPConnection -State Listen | ForEach-Object {
    [pscustomobject]@{ port = $_.LocalPort; address = $_.LocalAddress; process = (Get-Process -Id $_.OwningProcess).ProcessName }
})
$sql = @()
$inst = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'
if ($inst) {
    foreach ($p in $inst.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
        $setup = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($p.Value)\Setup"
        $sql += [pscustomobject]@{ name = $p.Name; version = "$($setup.PatchLevel)"; edition = "$($setup.Edition)" }
    }
}

# Installed .NET runtimes and SDKs.
# VC_DOTNET_FOLDERS_V137: the install folders are the source of truth (the same list `dotnet --list-runtimes`
# shows). The installer registry (HKLM:\SOFTWARE\dotnet\Setup\InstalledVersions) can keep versions after they
# are uninstalled, so it is used only to find the install folder, and as a fallback when no folder is found.
# Read-only.
$dotnet = @()
$dotnetRoots = @(
    @{ arch = 'x64';   reg = 'HKLM:\SOFTWARE\dotnet\Setup\InstalledVersions\x64';             def = (Join-Path $env:ProgramFiles 'dotnet') },
    @{ arch = 'arm64'; reg = 'HKLM:\SOFTWARE\dotnet\Setup\InstalledVersions\arm64';           def = (Join-Path $env:ProgramFiles 'dotnet') },
    @{ arch = 'x86';   reg = 'HKLM:\SOFTWARE\WOW6432Node\dotnet\Setup\InstalledVersions\x86'; def = $(if (${env:ProgramFiles(x86)}) { Join-Path ${env:ProgramFiles(x86)} 'dotnet' } else { $null }) }
)
# 1. Install folders (registry InstallLocation if present, else the default folder); each folder once.
$dotnetDirs = @(); $seenDotnetDir = @{}
foreach ($r in $dotnetRoots) {
    $loc = $null
    $rk = Get-ItemProperty -LiteralPath $r.reg
    if ($rk -and $rk.InstallLocation) { $loc = "$($rk.InstallLocation)".Trim().Trim('"').TrimEnd('\') }
    if (-not $loc -and $r.def) { $loc = $r.def }
    if (-not $loc -or -not (Test-Path -LiteralPath $loc -PathType Container)) { continue }
    $key = $loc.ToLowerInvariant()
    if ($seenDotnetDir.ContainsKey($key)) { continue }
    $seenDotnetDir[$key] = $true
    $dotnetDirs += @{ arch = $r.arch; path = $loc }
}
foreach ($b in $dotnetDirs) {
    $sharedDir = Join-Path $b.path 'shared'
    if (Test-Path -LiteralPath $sharedDir) {
        foreach ($fw in @(Get-ChildItem -LiteralPath $sharedDir -Directory)) {
            foreach ($ver in @(Get-ChildItem -LiteralPath $fw.FullName -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+' })) {
                $dotnet += [pscustomobject]@{ name = [string]$fw.Name; version = [string]$ver.Name; arch = $b.arch }
            }
        }
    }
    $sdkDir = Join-Path $b.path 'sdk'
    if (Test-Path -LiteralPath $sdkDir) {
        foreach ($ver in @(Get-ChildItem -LiteralPath $sdkDir -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+' })) {
            $dotnet += [pscustomobject]@{ name = 'SDK'; version = [string]$ver.Name; arch = $b.arch }
        }
    }
}
# 2. Fallback only when no .NET folder was found: the installer registry (previous behaviour).
if (-not $dotnet.Count) {
    foreach ($r in $dotnetRoots) {
        $fxRoot = Join-Path $r.reg 'sharedfx'
        if (Test-Path $fxRoot) {
            foreach ($fx in Get-ChildItem $fxRoot) {
                foreach ($v in (Get-Item $fx.PSPath).Property) {
                    if ($v -match '^\d+\.\d+\.\d+') { $dotnet += [pscustomobject]@{ name = [string]$fx.PSChildName; version = [string]$v; arch = $r.arch } }
                }
            }
        }
        $sdkRoot = Join-Path $r.reg 'sdk'
        if (Test-Path $sdkRoot) {
            foreach ($v in (Get-Item $sdkRoot).Property) {
                if ($v -match '^\d+\.\d+\.\d+') { $dotnet += [pscustomobject]@{ name = 'SDK'; version = [string]$v; arch = $r.arch } }
            }
        }
    }
}

# VC_NETFX_V12: .NET Framework 4.x (part of Windows), read-only. Version = clr.dll file version (the servicing build).
$netfx = @()
$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
if ($ndp -and $ndp.Version) {
    $clr = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\clr.dll'
    if (-not (Test-Path -LiteralPath $clr)) { $clr = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\clr.dll' }
    $build = $null
    if (Test-Path -LiteralPath $clr) {
        $fv = (Get-Item -LiteralPath $clr).VersionInfo
        $build = ('{0}.{1}.{2}.{3}' -f $fv.FileMajorPart, $fv.FileMinorPart, $fv.FileBuildPart, $fv.FilePrivatePart)
    }
    $line = (("$($ndp.Version)" -split '\.')[0..1]) -join '.'
    $netfx += [pscustomobject]@{ name = ".NET Framework $line"; version = $(if ($build) { $build } else { "$($ndp.Version)" }); release = "$($ndp.Release)"; registryVersion = "$($ndp.Version)" }
}

# Configuration checks. These are heuristics, not exploit tests.
$checks = New-Object System.Collections.ArrayList
function Add-Check($id, $title, $state, $detail, $severity, $advice) {
    [void]$checks.Add([pscustomobject]@{ id = $id; title = $title; state = $state; detail = "$detail"; severity = $severity; advice = $advice })
}
$smb = Get-SmbServerConfiguration
if ($smb) {
    Add-Check 'smb1' 'SMBv1 protocol disabled' $(if ($smb.EnableSMB1Protocol) { 'fail' } else { 'pass' }) "EnableSMB1Protocol=$($smb.EnableSMB1Protocol)" 'High' 'Disable SMBv1 after confirming no legacy clients.'
    Add-Check 'smb-signing' 'SMB signing required' $(if ($smb.RequireSecuritySignature) { 'pass' } else { 'review' }) "RequireSecuritySignature=$($smb.RequireSecuritySignature) (signing may still be negotiated)" 'Medium' 'Require SMB signing via Group Policy if your baseline mandates it; test compatibility first.'
}
foreach ($t in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$t\Server"
    $p = Get-ItemProperty $k
    $id = 'proto-' + ($t -replace '[ .]', '').ToLower()
    if ($p -and $p.Enabled -eq 0) { Add-Check $id "$t disabled (server)" 'pass' 'Explicitly disabled (Enabled=0)' 'Medium' '' }
    elseif ($p -and $p.Enabled -ne $null -and $p.Enabled -ne 0) { Add-Check $id "$t disabled (server)" 'fail' "Explicitly ENABLED (Enabled=$($p.Enabled))" 'High' "Disable $t unless a documented legacy dependency exists." }
    else { Add-Check $id "$t disabled (server)" 'review' 'Not explicitly configured - the operating system default applies' 'Low' "Confirm against your baseline; explicitly disable $t if required." }
}
$ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
if ($ts.fDenyTSConnections -eq 0) {
    $pol = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services').UserAuthentication
    $loc = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
    $eff = if ($pol -ne $null) { $pol } else { $loc }
    $src = if ($pol -ne $null) { 'Group Policy' } else { 'local setting' }
    Add-Check 'rdp-nla' 'RDP requires Network Level Authentication' $(if ($eff -eq 1) { 'pass' } else { 'fail' }) "UserAuthentication=$eff ($src)" 'High' 'Enable NLA for Remote Desktop via approved policy; keep console access available while changing it.'
} else { Add-Check 'rdp-nla' 'RDP requires Network Level Authentication' 'pass' 'Remote Desktop is disabled' 'High' '' }
$fw = @(Get-NetFirewallProfile)
if ($fw.Count) {
    $off = @($fw | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
    Add-Check 'firewall' 'Windows Firewall enabled on all profiles' $(if ($off.Count) { 'fail' } else { 'pass' }) $(if ($off.Count) { "Disabled: $($off -join ', ')" } else { 'All profiles enabled' }) 'High' 'Enable the firewall on every profile; use rules instead of disabling it.'
}
$mp = Get-MpComputerStatus
if ($mp) {
    $mode = "$($mp.AMRunningMode)"
    if ($mode -eq 'Normal' -and $mp.RealTimeProtectionEnabled) { Add-Check 'av' 'Antivirus real-time protection' 'pass' 'Microsoft Defender active (Normal mode, real-time on)' 'High' '' }
    elseif ($mode -match 'Passive|EDR') { Add-Check 'av' 'Antivirus real-time protection' 'review' "Defender is in $mode - usually means another antivirus/EDR is primary" 'Medium' 'Confirm third-party protection is healthy. Do not enable two active AV engines.' }
    else { Add-Check 'av' 'Antivirus real-time protection' 'review' "Defender mode='$mode', real-time=$($mp.RealTimeProtectionEnabled)" 'High' 'Confirm another endpoint protection product is active; otherwise investigate Defender.' }
    $age = $mp.AntivirusSignatureAge
    if ($mode -eq 'Normal') {
        if ($age -eq $null -or $age -ge 65535) { Add-Check 'av-sig' 'Antivirus signatures up to date' 'review' 'Signature age unknown / never updated' 'Medium' 'Check Defender update source.' }
        elseif ($age -gt 3) { Add-Check 'av-sig' 'Antivirus signatures up to date' 'fail' "Signatures are $age days old" 'Medium' 'Fix the signature update source.' }
        else { Add-Check 'av-sig' 'Antivirus signatures up to date' 'pass' "Signatures $age day(s) old" 'Medium' '' }
    }
}
$last = $hotfixes | Where-Object { $_.installedOn } | Sort-Object installedOn -Descending | Select-Object -First 1
if ($last) {
    $d = ((Get-Date) - [datetime]$last.installedOn).Days
    Add-Check 'patch-age' 'Updates installed within 45 days' $(if ($d -le 45) { 'pass' } else { 'fail' }) "Last update $($last.id) on $($last.installedOn) ($d days ago)" 'High' 'Assess the latest cumulative update.'
}
$guest = Get-LocalUser -Name 'Guest'
if ($guest) { Add-Check 'guest' 'Guest account disabled' $(if ($guest.Enabled) { 'fail' } else { 'pass' }) "Enabled=$($guest.Enabled)" 'Medium' 'Disable the Guest account.' }
$wd = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest').UseLogonCredential
Add-Check 'wdigest' 'WDigest plaintext credential caching off' $(if ($wd -eq 1) { 'fail' } else { 'pass' }) $(if ($wd -eq 1) { 'UseLogonCredential=1 (passwords kept in memory)' } else { 'Not enabled' }) 'High' 'Set UseLogonCredential=0 via approved change.'
$aal = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').AutoAdminLogon
Add-Check 'autologon' 'Automatic administrator logon disabled' $(if ("$aal" -eq '1') { 'fail' } else { 'pass' }) "AutoAdminLogon=$aal" 'High' 'Disable AutoAdminLogon and remove any stored DefaultPassword.'
$lsa = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').RunAsPPL
Add-Check 'lsa-ppl' 'LSA protection (RunAsPPL)' $(if ($lsa -ge 1) { 'pass' } else { 'review' }) "RunAsPPL=$lsa" 'Low' 'Consider LSA protection after compatibility testing.'

# Unquoted service paths: the executable part is separated from its arguments first, then every
# directory Windows would try (e.g. C:\Program.exe) is checked for write access by non-admin groups.
# FAIL only when such a directory is writable; otherwise REVIEW. Nothing is changed.
$weakIds = 'BUILTIN\\Users$|Authenticated Users$|\\Everyone$|^Everyone$|INTERACTIVE$|Domain Users$'
$svcFail = @(); $svcReview = @()
foreach ($s in Get-CimInstance Win32_Service) {
    $pn = "$($s.PathName)".Trim()
    if (-not $pn -or $pn.StartsWith('"')) { continue }
    $m = [regex]::Match($pn, '^(.+?\.exe)(?=\s|$)', 'IgnoreCase')
    if (-not $m.Success) { continue }
    $exe = $m.Groups[1].Value
    if ($exe -notmatch '\s') { continue }
    $writable = @()
    $parts = $exe -split ' '
    for ($i = 0; $i -lt $parts.Count - 1; $i++) {
        $candidate = ($parts[0..$i] -join ' ')
        $dir = Split-Path -Path $candidate -Parent
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
        $acl = Get-Acl -LiteralPath $dir
        $hit = @($acl.Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and "$($_.IdentityReference)" -match $weakIds -and
            -not ($_.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -and
            (([int]$_.FileSystemRights -band 0x50000002) -ne 0)
        })
        if ($hit.Count) { $writable += "$dir (allows $candidate.exe)" }
    }
    $entry = "$($s.Name) [runs as $($s.StartName)]: executable '$exe'"
    if ($writable.Count) { $svcFail += "$entry; writable by non-admin users: $($writable -join '; ')" } else { $svcReview += $entry }
}
if ($svcFail.Count) {
    Add-Check 'unquoted-svc' 'Unquoted service paths are not exploitable' 'fail' ($svcFail -join ' | ') 'High' 'Quote ONLY the executable part of ImagePath (keep arguments outside the quotes) or remove the write permission; test the service restart in a maintenance window.'
} elseif ($svcReview.Count) {
    Add-Check 'unquoted-svc' 'Unquoted service paths are not exploitable' 'review' "Unquoted but no non-admin-writable directory found: $($svcReview -join ' | ')" 'Low' 'Low risk with current permissions. Quote the executable part of ImagePath during the next change window.'
} else {
    Add-Check 'unquoted-svc' 'Unquoted service paths are not exploitable' 'pass' 'None found' 'Medium' ''
}

$spool = Get-Service -Name Spooler
if ($spool) { Add-Check 'spooler' 'Print Spooler not running (if not a print server)' $(if ($spool.Status -eq 'Running') { 'review' } else { 'pass' }) "Status=$($spool.Status)" 'Low' 'Disable Print Spooler if not needed.' }
$risky = @($ports | Where-Object { $_.port -in 21, 23, 69, 512, 513, 514 } | ForEach-Object { "$($_.port)/$($_.process)" })
Add-Check 'legacy-ports' 'No legacy clear-text services listening' $(if ($risky.Count) { 'review' } else { 'pass' }) $(if ($risky.Count) { "Listening: $($risky -join ', ')" } else { 'None' }) 'Medium' 'Replace clear-text services with encrypted alternatives.'
$reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
Add-Check 'reboot' 'No pending reboot' $(if ($reboot) { 'review' } else { 'pass' }) $(if ($reboot) { 'A reboot is pending; some installed updates may not be active yet' } else { 'OK' }) 'Medium' 'Reboot in an approved maintenance window.'

# One result for EVERY requested folder, including failures. Base64 is transport encoding, NOT encryption.
$lockfiles = @()
$seenApps = @{}
foreach ($ap in $AppPaths) {
    if ([string]::IsNullOrWhiteSpace($ap)) { continue }
    $folder = $ap.Trim()
    $key = $folder.ToLowerInvariant()
    if ($seenApps.ContainsKey($key)) { continue }
    $seenApps[$key] = $true
    $lf = $null
    try {
        $lf = $folder  # VC_DEPFILES_V1: a file path is used as given; a folder is searched for a known dependency file
if (Test-Path -LiteralPath $folder -PathType Container) {
  $lf = $null
  foreach ($cn in @('package-lock.json', 'pnpm-lock.yaml', 'npm-shrinkwrap.json', 'packages.lock.json', 'packages.config', 'Directory.Packages.props')) {
    $cand = Join-Path -Path $folder -ChildPath $cn
    if (Test-Path -LiteralPath $cand -PathType Leaf) { $lf = $cand; break }
  }
  if (-not $lf) {
    $c2 = @(Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*.deps.json' -or $_.Name -like '*.csproj' } | Select-Object -First 1)
    if ($c2.Count -gt 0) { $lf = $c2[0].FullName }
  }
  if (-not $lf) { $lf = Join-Path -Path $folder -ChildPath 'package-lock.json' }
}
        $item = Get-Item -LiteralPath $lf -ErrorAction Stop
        if ($item.PSIsContainer) { throw 'Expected a file, but the path is a directory.' }
        if ($item.Length -eq 0) { throw 'Lockfile is empty.' }
        if ($item.Length -ge 50MB) { throw 'Lockfile reaches/exceeds the 50 MB collection limit.' }
        $bytes = [System.IO.File]::ReadAllBytes($item.FullName)
        if ($bytes.Length -ge 50MB) { throw 'Lockfile reaches/exceeds the 50 MB collection limit.' }
        $hashAlgorithm = [System.Security.Cryptography.SHA256]::Create()
        try { $digest = $hashAlgorithm.ComputeHash($bytes) } finally { $hashAlgorithm.Dispose() }
        $sha = ([System.BitConverter]::ToString($digest)).Replace('-', '').ToLowerInvariant()
        $lockfiles += [pscustomobject]@{
            app = [string]$folder; path = [string]$item.FullName; status = 'ok'; encoding = 'base64'
            byteLength = [long]$bytes.Length; sha256 = [string]$sha
            contentBase64 = [string][System.Convert]::ToBase64String($bytes); error = $null
        }
    }
    catch {
        $lockfiles += [pscustomobject]@{
            app = [string]$folder; path = [string]$lf; status = 'error'; encoding = 'base64'
            byteLength = $null; sha256 = $null; contentBase64 = $null; error = [string]$_.Exception.Message
        }
    }
}

# VC_APPSCAN_V1 - Python environments and in-house executables. Read-only: files are read, never run or changed.
# Python: installed packages come from the *.dist-info / *.egg-info folder names inside every site-packages folder.
# Executables: each .exe is read as bytes (size-limited) and analysed on the VAPT server; Windows signature status is read here.
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Stop'
$pythonEnvs = @()
$seenPy = @{}
foreach ($pp in $PythonPaths) {
    if ([string]::IsNullOrWhiteSpace($pp)) { continue }
    $folder = $pp.Trim()
    $key = $folder.ToLowerInvariant()
    if ($seenPy.ContainsKey($key)) { continue }
    $seenPy[$key] = $true
    try {
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw 'Folder not found or not readable.' }
        $sites = New-Object System.Collections.ArrayList
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue(@($folder, 0))
        $visited = 0
        while ($queue.Count -gt 0 -and $visited -lt 20000) {
            $item = $queue.Dequeue()
            $dir = [string]$item[0]
            $depth = [int]$item[1]
            $visited++
            if ((Split-Path -Path $dir -Leaf) -ieq 'site-packages') { [void]$sites.Add($dir); continue }
            if ($depth -ge 6) { continue }
            foreach ($sub in @(Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue)) {
                if (@('node_modules', '.git', '__pycache__', '$Recycle.Bin') -contains $sub.Name) { continue }
                $queue.Enqueue(@($sub.FullName, ($depth + 1)))
            }
        }
        $packages = @()
        $seenPk = @{}
        foreach ($sp in $sites) {
            foreach ($d in @(Get-ChildItem -LiteralPath $sp -Filter '*-info' -ErrorAction SilentlyContinue)) {
                $m = [regex]::Match($d.Name, '^(?<n>.+?)-(?<v>\d[^-]*?)(?:-py[\d.]+)?\.(?:dist|egg)-info$')
                if (-not $m.Success) { continue }
                $pk = ($m.Groups['n'].Value + '|' + $m.Groups['v'].Value).ToLowerInvariant()
                if ($seenPk.ContainsKey($pk)) { continue }
                $seenPk[$pk] = $true
                $packages += [pscustomobject]@{ name = [string]$m.Groups['n'].Value; version = [string]$m.Groups['v'].Value }
            }
        }
        $pyver = ''
        $cfgs = @((Join-Path $folder 'pyvenv.cfg'))
        foreach ($sp in $sites) {
            $up = Split-Path -Path $sp -Parent
            $cfgs += (Join-Path $up 'pyvenv.cfg')
            $up2 = Split-Path -Path $up -Parent
            if ($up2) { $cfgs += (Join-Path $up2 'pyvenv.cfg') }
        }
        foreach ($c in $cfgs) {
            if (Test-Path -LiteralPath $c -PathType Leaf) {
                $mv = [regex]::Match((Get-Content -LiteralPath $c -Raw), '(?im)^\s*version(?:_info)?\s*=\s*([\d.]+)')
                if ($mv.Success) { $pyver = $mv.Groups[1].Value; break }
            }
        }
        $pythonEnvs += [pscustomobject]@{ path = [string]$folder; status = 'ok'; error = $null; pythonVersion = [string]$pyver; sitePackages = @($sites | ForEach-Object { [string]$_ }); packages = @($packages) }
    }
    catch {
        $pythonEnvs += [pscustomobject]@{ path = [string]$folder; status = 'error'; error = [string]$_.Exception.Message; pythonVersion = ''; sitePackages = @(); packages = @() }
    }
}

$executables = @()
$exeMaxFile = 150MB  # VC_EXELIMITS_V1
$exeMaxTotal = 300MB
$exeSent = 0
$exeMaxCount = 1000
$exeClock = [System.Diagnostics.Stopwatch]::StartNew()
$seenExe = @{}
foreach ($ep in $ExePaths) {
    if ([string]::IsNullOrWhiteSpace($ep)) { continue }
    $folder = $ep.Trim()
    $key = $folder.ToLowerInvariant()
    if ($seenExe.ContainsKey($key)) { continue }
    $seenExe[$key] = $true
    try {
        if (-not (Test-Path -LiteralPath $folder)) { throw 'Folder not found or not readable.' }
        $files = @(Get-ChildItem -LiteralPath $folder -Filter '*.exe' -File -Recurse -Depth 10 -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '\\(node_modules|\.git|\$Recycle\.Bin)\\' } | Select-Object -First $exeMaxCount)
        foreach ($f in $files) {
            $o = [pscustomobject]@{
                folder = [string]$folder; file = [string]$f.FullName; status = 'ok'; error = $null; size = [long]$f.Length
                modified = $f.LastWriteTimeUtc.ToString('o'); sha256 = $null; signatureStatus = ''; signatureSubject = ''
                fileVersion = ''; productVersion = ''; productName = ''; company = ''
                contentBase64 = $null; depsJson = $null; runtimeConfigJson = $null; skipReason = $null
            }
            try {
                $vi = $f.VersionInfo
                if ($vi) {
                    $o.fileVersion = "$($vi.FileVersion)".Trim(); $o.productVersion = "$($vi.ProductVersion)".Trim()
                    $o.productName = "$($vi.ProductName)".Trim(); $o.company = "$($vi.CompanyName)".Trim()
                }
                if ($exeClock.Elapsed.TotalMinutes -ge 30) {
                    $o.status = 'skipped'; $o.skipReason = 'collection time limit (30 min) reached'
                } elseif ($f.Length -gt $exeMaxFile) {
                    $o.status = 'skipped'; $o.skipReason = 'larger than 150 MB'
                    try { $o.sha256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant() } catch { }
                } elseif (($exeSent + $f.Length) -gt $exeMaxTotal) {
                    $o.status = 'skipped'; $o.skipReason = 'transfer limit (300 MB per scan) reached'
                    try { $o.sha256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant() } catch { }
                } else {
                    $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
                    $alg = [System.Security.Cryptography.SHA256]::Create()
                    try { $o.sha256 = ([System.BitConverter]::ToString($alg.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() } finally { $alg.Dispose() }
                    $o.contentBase64 = [System.Convert]::ToBase64String($bytes)
                    $exeSent += $bytes.Length
                    $baseName = $f.FullName.Substring(0, $f.FullName.Length - 4)
                    foreach ($side in @(@('.deps.json', 'depsJson'), @('.runtimeconfig.json', 'runtimeConfigJson'))) {
                        $sf = $baseName + $side[0]
                        if (Test-Path -LiteralPath $sf -PathType Leaf) {
                            if ((Get-Item -LiteralPath $sf).Length -lt 2MB) { $o.($side[1]) = [System.IO.File]::ReadAllText($sf) }
                        }
                    }
                }
                try {
                    $sg = Get-AuthenticodeSignature -LiteralPath $f.FullName
                    $o.signatureStatus = "$($sg.Status)"
                    if ($sg.SignerCertificate) { $o.signatureSubject = "$($sg.SignerCertificate.Subject)" }
                } catch { }
            }
            catch {
                $o.status = 'error'; $o.error = [string]$_.Exception.Message; $o.contentBase64 = $null
            }
            $executables += $o
        }
    }
    catch {
        $executables += [pscustomobject]@{ folder = [string]$folder; file = ''; status = 'error'; error = [string]$_.Exception.Message }
    }
}
# VC_OCXVER_V1 - read-only: file versions of the ActiveX controls used by VB6 programs (only when exe folders are configured)
$ocxFiles = @()
try {
 if (@($ExePaths | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
 $ocxNames = @('mscomctl.ocx','mscomct2.ocx','msdatgrd.ocx','msflxgrd.ocx','tabctl32.ocx','comdlg32.ocx','hhctrl.ocx','mscomm32.ocx','richtx32.ocx','msinet.ocx','mswinsck.ocx','msmask32.ocx','mschart.ocx','msadodc.ocx','dblist32.ocx')
 $ocxDirs = @()
 foreach ($d in @("$env:windir\SysWOW64", "$env:windir\System32")) { if (Test-Path -LiteralPath $d) { $ocxDirs += $d } }
 foreach ($ep in $ExePaths) { if (-not [string]::IsNullOrWhiteSpace($ep)) { $e2 = $ep.Trim(); if (Test-Path -LiteralPath $e2) { $ocxDirs += $e2 } } }
 foreach ($dir in @($ocxDirs | Select-Object -Unique)) {
 foreach ($n in $ocxNames) {
 $p = Join-Path $dir $n
 if (Test-Path -LiteralPath $p -PathType Leaf) {
 $vi = (Get-Item -LiteralPath $p).VersionInfo
 $ocxFiles += [pscustomobject]@{ name = $n; path = $p; version = ('{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart); fileVersion = "$($vi.FileVersion)".Trim(); company = "$($vi.CompanyName)".Trim() }
 }
 }
 }
 }
} catch { }
# VC_DLL_OCX_V1 - bounded, read-only DLL/OCX metadata inventory
$libraryFiles = @()
$libraryErrors = @()
try {
  $maxFiles = 300
  $maxSeconds = 90
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $seenLib = @{}
  $roots = @($ExePaths | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
  foreach ($root in $roots) {
    if ($libraryFiles.Count -ge $maxFiles -or $clock.Elapsed.TotalSeconds -ge $maxSeconds) { break }
    try {
      if (-not (Test-Path -LiteralPath $root -PathType Container)) { $libraryErrors += "Missing folder: $root"; continue }
      # Enumerate bounded paths. No binary transfer; metadata only.
      $queue = New-Object 'System.Collections.Generic.Queue[object]'
      $queue.Enqueue([pscustomobject]@{ path = [string]$root; depth = 0 })
      while ($queue.Count -gt 0 -and $libraryFiles.Count -lt $maxFiles -and $clock.Elapsed.TotalSeconds -lt $maxSeconds) {
        $entry = $queue.Dequeue()
        foreach ($f in @(Get-ChildItem -LiteralPath $entry.path -File -ErrorAction SilentlyContinue)) {
          if ($libraryFiles.Count -ge $maxFiles -or $clock.Elapsed.TotalSeconds -ge $maxSeconds) { break }
          if ($f.Extension -notin @('.dll','.ocx')) { continue }
          $key = $f.FullName.ToLowerInvariant()
          if ($seenLib.ContainsKey($key)) { continue }
          $seenLib[$key] = $true
          try {
            $v = $f.VersionInfo
            $libraryFiles += [pscustomobject]@{
              name = $f.Name; path = $f.FullName; type = $f.Extension.ToLowerInvariant(); size = [long]$f.Length
              version = "$($v.FileVersion)".Trim(); productVersion = "$($v.ProductVersion)".Trim()
              product = "$($v.ProductName)".Trim(); company = "$($v.CompanyName)".Trim()
              source = 'application-folder'; status = 'inventoried'
            }
          } catch { $libraryErrors += "Metadata error: $($f.FullName)" }
        }
        if ($entry.depth -ge 4) { continue }
        foreach ($dir in @(Get-ChildItem -LiteralPath $entry.path -Directory -ErrorAction SilentlyContinue)) {
          if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
          if ($dir.Name -in @('node_modules','.git','$Recycle.Bin')) { continue }
          $queue.Enqueue([pscustomobject]@{ path = $dir.FullName; depth = ($entry.depth + 1) })
        }
      }
    } catch { $libraryErrors += "Folder error: $root" }
  }
  # Registered OCX paths are additional evidence. Registry read only, bounded by time and count.
  foreach ($view in @([Microsoft.Win32.RegistryView]::Registry32,[Microsoft.Win32.RegistryView]::Registry64)) {
    if ($clock.Elapsed.TotalSeconds -ge $maxSeconds -or $libraryFiles.Count -ge $maxFiles) { break }
    $base = $null; $cls = $null
    try {
      $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::ClassesRoot,$view)
      $cls = $base.OpenSubKey('CLSID')
      if ($null -eq $cls) { continue }
      foreach ($id in $cls.GetSubKeyNames()) {
        if ($clock.Elapsed.TotalSeconds -ge $maxSeconds -or $libraryFiles.Count -ge $maxFiles) { break }
        $key = $null
        try {
          $key = $cls.OpenSubKey("$id\InprocServer32")
          if ($null -eq $key) { continue }
          $p = [Environment]::ExpandEnvironmentVariables([string]$key.GetValue('')).Trim('"')
          if (-not $p.EndsWith('.ocx',[StringComparison]::OrdinalIgnoreCase)) { continue }
          if (-not [IO.Path]::IsPathRooted($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
          $normalized = $p.ToLowerInvariant()
          if ($seenLib.ContainsKey($normalized)) { continue }
          $seenLib[$normalized] = $true
          $f = Get-Item -LiteralPath $p
          $v = $f.VersionInfo
          $libraryFiles += [pscustomobject]@{
            name = $f.Name; path = $f.FullName; type = '.ocx'; size = [long]$f.Length
            version = "$($v.FileVersion)".Trim(); productVersion = "$($v.ProductVersion)".Trim()
            product = "$($v.ProductName)".Trim(); company = "$($v.CompanyName)".Trim()
            source = "COM-$view"; status = 'inventoried'
          }
        } catch { } finally { if ($null -ne $key) { $key.Dispose() } }
      }
    } catch { $libraryErrors += "COM registry enumeration error: $view" }
    finally { if ($null -ne $cls) { $cls.Dispose() }; if ($null -ne $base) { $base.Dispose() } }
  }
  if ($clock.Elapsed.TotalSeconds -ge $maxSeconds) { $libraryErrors += 'DLL/OCX inventory time limit reached (90 seconds)' }
  if ($libraryFiles.Count -ge $maxFiles) { $libraryErrors += 'DLL/OCX inventory file limit reached (300 files)' }
} catch { $libraryErrors += "DLL/OCX inventory error: $($_.Exception.Message)" }
$ErrorActionPreference = $prevEap

[pscustomobject]@{
    hostname = $env:COMPUTERNAME
    os = [pscustomobject]@{
        caption = $os.Caption; version = $os.Version; build = $os.BuildNumber; ubr = $cv.UBR
        displayVersion = $displayVersion; arch = $os.OSArchitecture; installationType = $cv.InstallationType
        lastBoot = $(if ($os.LastBootUpTime) { $os.LastBootUpTime.ToString('o') } else { $null })
    }
    hotfixes = $hotfixes; software = $software; ports = $ports; sqlInstances = $sql
    dotnetCollected = $true; dotnet = @($dotnet); netFramework = @($netfx)
    versionEvidence = @($versionEvidence); programEvidence = @($programEvidence); probes = @($probeResults)
    checks = @($checks); lockfiles = @($lockfiles); pythonEnvs = @($pythonEnvs); executables = @($executables); ocxFiles = @($ocxFiles); libraryFiles = @($libraryFiles); libraryErrors = @($libraryErrors)
}
