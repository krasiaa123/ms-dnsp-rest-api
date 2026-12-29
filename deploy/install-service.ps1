<#
Installs or upgrades the gateway as a Windows Service. Run as administrator, in Windows PowerShell, on the server.

  First try, reachable from this server only, over HTTP:
    .\install-service.ps1 -DnsServer dc1.corp.example

  For real use, with HTTPS, a gMSA and Windows sign-in:
    .\install-service.ps1 -DnsServer dc1.corp.example -Account 'CORP\gmsa-dns$' `
        -CertificateSubject dnsapi.corp.example -AdminGroup 'CORP\DNS-Gateway-Admins'

  Upgrade: run it again with the same -Account. The settings file is kept.
#>
param(
    [string]$DnsServer,
    [string]$Account = 'NetworkService',
    [string]$CertificateSubject,
    [string]$AdminGroup,
    [int]$Port = 8443,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'MsDnsGateway')
)
. (Join-Path $PSScriptRoot 'common.ps1')

# Lets an account log on as a service. A domain policy that sets this right wins over the local setting.
function Grant-ServiceLogon([string]$Sid) {
    $inf = [IO.Path]::GetTempFileName(); $db = [IO.Path]::GetTempFileName(); Remove-Item $db
    try {
        Invoke-Tool secedit.exe @('/export', '/cfg', $inf, '/areas', 'USER_RIGHTS', '/quiet')
        $line = Get-Content $inf | Where-Object { $_ -match '^SeServiceLogonRight\s*=' } | Select-Object -First 1
        if ($line -match "\*$([regex]::Escape($Sid))(,|\s*$)") { return }
        $value = if ($line) { "$($line.TrimEnd()),*$Sid" } else { "SeServiceLogonRight = *$Sid" }
        Set-Content $inf -Encoding Unicode -Value @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]', $value)
        Invoke-Tool secedit.exe @('/configure', '/db', $db, '/cfg', $inf, '/areas', 'USER_RIGHTS', '/quiet')
    }
    finally { Remove-Item $inf, $db, "$db.jfm" -ErrorAction SilentlyContinue }
}

Assert-Admin
Assert-Runtime
$sid = Resolve-Account $Account
$source = Join-Path $PSScriptRoot 'app'
if (-not (Test-Path (Join-Path $source 'Microsoft.Extensions.Hosting.WindowsServices.dll'))) {
    throw 'This build has no Windows Service support. Run publish.ps1 on Windows without -NoNuGet.'
}
$certificate = if ($CertificateSubject) { Get-ServerCertificate $CertificateSubject }

$service = Get-Service $Name -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') { Stop-Service $Name; $service.WaitForStatus('Stopped', '00:00:30') }

Copy-App $source $InstallDir
Initialize-DataFolder $sid
$endpoint = if ($certificate) {
    @{ Endpoints = @{ Https = @{ Url = "https://*:$Port"; Certificate = @{ Subject = $CertificateSubject; Store = 'My'; Location = 'LocalMachine'; AllowInvalid = $false } } } }
} else { @{ Endpoints = @{ Local = @{ Url = "http://localhost:$Port" } } } }
Initialize-Config $InstallDir $DnsServer $AdminGroup $endpoint
if ($certificate) { Grant-PrivateKey $certificate $sid }

if (-not $service) {
    New-Service $Name -BinaryPathName "`"$(Join-Path $InstallDir 'DnsGateway.Api.exe')`"" -DisplayName 'MS-DNSP Gateway' `
        -Description 'REST API for Microsoft DNS Server.' -StartupType Automatic | Out-Null
}
if ($Account -eq 'NetworkService') { $logon = 'NT AUTHORITY\NetworkService' } else { Grant-ServiceLogon $sid; $logon = $Account }
$change = Get-CimInstance Win32_Service -Filter "Name='$Name'" | Invoke-CimMethod -MethodName Change -Arguments @{ StartName = $logon; StartPassword = '' }
if ($change.ReturnValue -ne 0) { throw "Setting the service account failed (Win32_Service code $($change.ReturnValue)). For a gMSA, check Test-ADServiceAccount on this server." }
if ($Account -ne 'NetworkService') { Invoke-Tool sc.exe @('managedaccount', $Name, 'true') }
Invoke-Tool sc.exe @('failure', $Name, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000')
if (-not [Diagnostics.EventLog]::SourceExists('DnsGateway.Api')) { [Diagnostics.EventLog]::CreateEventSource('DnsGateway.Api', 'Application') }

if ($certificate -and -not (Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name $Name -DisplayName 'MS-DNSP Gateway (HTTPS)' -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain | Out-Null
}
Start-Service $Name

# Read the address from the settings in use, because an upgrade keeps the old ones.
$used = (Get-Content $Config -Raw | ConvertFrom-Json).Kestrel.Endpoints
$url = if ($used.Https) { "https://$($used.Https.Certificate.Subject):$(([uri]($used.Https.Url -replace '\*', 'x')).Port)" } else { $used.Local.Url }
Test-Gateway $url
if ($AdminGroup -and $Account -ne 'NetworkService') {
    Write-Host "For Kerberos sign-in, a domain admin must run once:  setspn -S HTTP/$CertificateSubject $Account"
}
