# Shared by the install scripts.
$ErrorActionPreference = 'Stop'
$Name    = 'MsDnsGateway'
$DataDir = Join-Path $env:ProgramData $Name
$Config  = Join-Path $DataDir 'appsettings.json'

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Invoke-Tool([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed with code $LASTEXITCODE." }
}

function Assert-Admin {
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in PowerShell as administrator.' }
}

function Assert-Runtime {
    $list = if (Get-Command dotnet -ErrorAction SilentlyContinue) { dotnet --list-runtimes } else { @() }
    if (-not ($list -match '^Microsoft\.AspNetCore\.App 10\.')) { throw 'Install the ASP.NET Core 10 Runtime first (for IIS: the .NET 10 Hosting Bundle).' }
}

# Returns the account's SID. Accepts NetworkService or a gMSA such as CORP\gmsa-dns$.
function Resolve-Account([string]$Account) {
    if ($Account -eq 'NetworkService') { return 'S-1-5-20' }
    if ($Account -notmatch '^[^\\]+\\[^\\]+\$$') { throw "Account must be NetworkService or a gMSA written as DOMAIN\name`$. Got '$Account'." }
    try { (New-Object Security.Principal.NTAccount $Account).Translate([Security.Principal.SecurityIdentifier]).Value }
    catch { throw "The account $Account was not found in Active Directory." }
}

function Get-ServerCertificate([string]$Subject) {
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and $_.NotBefore -le (Get-Date) -and
                       $_.GetNameInfo('SimpleName', $false) -eq $Subject } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) { throw "No valid certificate with a private key and subject CN=$Subject in LocalMachine\My." }
    $cert
}

function Grant-PrivateKey($Certificate, [string]$Sid) {
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    $file = if ($rsa -is [Security.Cryptography.RSACng]) { $rsa.Key.UniqueName } elseif ($rsa) { $rsa.CspKeyContainerInfo.UniqueKeyContainerName }
    $path = 'Crypto\Keys', 'Crypto\RSA\MachineKeys' | ForEach-Object { Join-Path $env:ProgramData "Microsoft\$_\$file" } |
        Where-Object { $file -and (Test-Path $_ -PathType Leaf) } | Select-Object -First 1
    if ($path) { Invoke-Tool icacls.exe @($path, '/grant', "*${Sid}:R") }
    else { Write-Warning 'Could not find the private key file. In certlm.msc, give the account Read permission on the private key.' }
}

# Only administrators may change the settings, and only the gateway's account may write the audit log.
function Initialize-DataFolder([string]$Sid) {
    New-Item $DataDir, (Join-Path $DataDir 'logs') -ItemType Directory -Force | Out-Null
    Invoke-Tool icacls.exe @($DataDir, '/setowner', '*S-1-5-32-544', '/T', '/C', '/Q')
    Invoke-Tool icacls.exe @($DataDir, '/reset', '/T', '/C', '/Q')
    Invoke-Tool icacls.exe @($DataDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "*${Sid}:(OI)(CI)RX")
    Invoke-Tool icacls.exe @((Join-Path $DataDir 'logs'), '/grant', "*${Sid}:(OI)(CI)M")
}

# Writes the first settings file. An existing one is kept, so running the installer again is an upgrade.
function Initialize-Config([string]$AppDir, [string]$DnsServer, [string]$AdminGroup, $Kestrel) {
    if (Test-Path $Config) {
        Write-Host "Kept the existing settings in $Config. -DnsServer, -AdminGroup, -Port and -CertificateSubject do not change them."
        return
    }
    if (-not $DnsServer) { throw 'The first install needs -DnsServer, for example dc1.corp.example.' }
    if ($DnsServer -notmatch '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$' -or $DnsServer -match '^[0-9.]+$') { throw '-DnsServer must be a full host name, not an IP address.' }

    $out  = & dotnet (Join-Path $AppDir 'DnsGateway.Api.dll') new-key
    $key  = (($out | Select-String '^Key')    -split ':\s+')[-1].Trim()
    $hash = (($out | Select-String '^Sha256') -split ':\s+')[-1].Trim()
    if ($key.Length -ne 64 -or $hash.Length -ne 64) { throw 'Could not create an API key.' }

    $access = @(@{ Principals = @('apikey:first'); Servers = @('*'); Zones = @('*'); Permission = 'Read' })
    if ($AdminGroup) { $access += @{ Principals = @($AdminGroup); Servers = @('*'); Zones = @('*'); Permission = 'ZoneAdmin' } }
    $domain = (Get-CimInstance Win32_ComputerSystem).Domain
    $settings = [ordered]@{
        Gateway = [ordered]@{
            WindowsAuthentication = [bool]$AdminGroup
            AuditFile      = (Join-Path $DataDir 'logs\audit.jsonl')
            ProtectedZones = @('_msdcs.*', $domain)
            Servers        = @{ dc1 = @{ Host = $DnsServer } }
            ApiKeys        = @(@{ Name = 'first'; Sha256 = $hash })
            Access         = $access
        }
    }
    if ($Kestrel) { $settings.Kestrel = $Kestrel }
    [IO.File]::WriteAllText($Config, ($settings | ConvertTo-Json -Depth 8))
    Write-Host ''
    Write-Host "API key 'first' (read-only, shown once): $key" -ForegroundColor Yellow
    Write-Host "Settings: $Config. Restart the gateway after you change them."
}

function Copy-App([string]$Source, [string]$Target) {
    if (-not (Test-Path (Join-Path $Source 'DnsGateway.Api.dll'))) { throw "No built program in $Source. Run publish.ps1 first." }
    # robocopy /MIR deletes everything else in the target, so never point it at a folder that is not ours.
    if ((Test-Path $Target) -and (Get-ChildItem $Target -Force | Select-Object -First 1) -and -not (Test-Path (Join-Path $Target 'DnsGateway.Api.dll'))) {
        throw "$Target is not empty and does not contain the gateway. Choose another -InstallDir."
    }
    New-Item $Target -ItemType Directory -Force | Out-Null
    robocopy.exe $Source $Target /MIR /NFL /NDL /NJH /NJS /NP /R:5 /W:2 | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copying the program failed (robocopy code $LASTEXITCODE)." }
}

function Test-Gateway([string]$Url) {
    foreach ($i in 1..20) {
        try { if ((Invoke-WebRequest "$Url/healthz" -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200) { Write-Host "Running: $Url/swagger/" -ForegroundColor Green; return } }
        catch { $last = $_.Exception.Message }
        Start-Sleep 1
    }
    Write-Warning "No answer from $Url/healthz: $last"
    Write-Warning 'Look in Event Viewer > Windows Logs > Application for ".NET Runtime", "DnsGateway.Api" or "IIS AspNetCore Module V2".'
}
