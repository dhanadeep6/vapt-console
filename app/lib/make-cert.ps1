# VC VAPT update 38 - creates a self-signed HTTPS certificate for the console and sets .env (VC_HTTPS_V38).
# Run through MAKE-HTTPS-Cert.cmd. Re-run it to renew (valid 3 years). Uses only built-in Windows PowerShell.
param([Parameter(Mandatory = $true)][string]$Root)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path $Root).Path
$tlsDir = Join-Path $Root 'data\tls'
$pfx = Join-Path $tlsDir 'console.pfx'
$cer = Join-Path $tlsDir 'console.cer'
$envFile = Join-Path $Root '.env'
New-Item -ItemType Directory -Force -Path $tlsDir | Out-Null

# names the browser may use: computer name, full DNS name, localhost and the IPv4 addresses of this server
$short = $env:COMPUTERNAME
try { $fqdn = [System.Net.Dns]::GetHostEntry($short).HostName } catch { $fqdn = $short }
$dns = @($short, $fqdn, 'localhost') | Where-Object { $_ } | Select-Object -Unique
$ips = @()
try { $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -ExpandProperty IPAddress) } catch { }
if (-not ($ips -contains '127.0.0.1')) { $ips += '127.0.0.1' }
$extra = $env:VC_EXTRA_NAMES
if ($extra) { $dns += ($extra -split '[,; ]+' | Where-Object { $_ }) }
$san = ((@($dns | Select-Object -Unique) | ForEach-Object { "DNS=$_" }) + ($ips | ForEach-Object { "IPAddress=$_" })) -join '&'

Write-Host "Creating certificate for:"
Write-Host ("  " + (($dns + $ips) -join ', '))
$cert = New-SelfSignedCertificate -Subject "CN=$fqdn" -FriendlyName 'VAPT Console (HTTPS)' `
  -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
  -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(3) `
  -TextExtension @("2.5.29.17={text}$san", "2.5.29.37={text}1.3.6.1.5.5.7.3.1")

$chars = [char[]]((48..57) + (65..90) + (97..122))
$pass = -join (1..28 | ForEach-Object { $chars | Get-Random })
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (Test-Path $pfx) { Copy-Item $pfx "$pfx.$stamp.bak" }
Export-PfxCertificate -Cert $cert -FilePath $pfx -Password (ConvertTo-SecureString $pass -AsPlainText -Force) | Out-Null
Export-Certificate -Cert $cert -FilePath $cer -Type CERT | Out-Null
Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -ErrorAction SilentlyContinue

# .env: replace the certificate lines, keep everything else
if (Test-Path $envFile) { Copy-Item $envFile "$envFile.$stamp.bak"; $lines = [System.IO.File]::ReadAllLines($envFile) } else { $lines = @() }
$keep = @($lines | Where-Object { $_ -notmatch '^\s*(VAPT_TLS_PFX|VAPT_TLS_PFX_PASS|VAPT_TLS_CERT|VAPT_TLS_KEY|VAPT_TLS_KEY_PASS|VAPT_TLS)\s*=' })
$keep += '# HTTPS certificate (VC_HTTPS_V38) - created by MAKE-HTTPS-Cert.cmd'
$keep += 'VAPT_TLS_PFX=data\tls\console.pfx'
$keep += "VAPT_TLS_PFX_PASS=$pass"
[System.IO.File]::WriteAllLines($envFile, [string[]]$keep, (New-Object System.Text.UTF8Encoding($false)))

# trust it on this server (needs "Run as administrator"; other PCs: import console.cer, see README)
$trusted = $false
try { Import-Certificate -FilePath $cer -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null; $trusted = $true } catch { }

Write-Host ""
Write-Host "Done."
Write-Host "  PFX (private key, keep secret): $pfx"
Write-Host "  CER (public, give to client PCs): $cer"
Write-Host "  Thumbprint: $($cert.Thumbprint)   valid until $($cert.NotAfter.ToString('yyyy-MM-dd'))"
Write-Host "  .env updated (backup .env.$stamp.bak)"
if ($trusted) { Write-Host "  Trusted on this server." } else { Write-Host "  Not trusted on this server yet (run MAKE-HTTPS-Cert.cmd as administrator, or import console.cer)." }
Write-Host ""
Write-Host "Next: restart the console, then open https://$($fqdn):<port>/"
