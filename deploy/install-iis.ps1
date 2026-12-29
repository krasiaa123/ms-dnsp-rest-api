<#
Installs or upgrades the gateway as an IIS site. Run as administrator, in Windows PowerShell, on the server.
Needs IIS with Windows Authentication, and the .NET 10 Hosting Bundle (install it after IIS).

  First try, reachable from this server only, over HTTP:
    .\install-iis.ps1 -DnsServer dc1.corp.example

  For real use, with HTTPS, a gMSA and Windows sign-in:
    .\install-iis.ps1 -DnsServer dc1.corp.example -Account 'CORP\gmsa-dns$' `
        -CertificateSubject dnsapi.corp.example -AdminGroup 'CORP\DNS-Gateway-Admins' -Port 443

  Upgrade: run it again with the same parameters. The settings file is kept.
#>
param(
    [string]$DnsServer,
    [string]$Account = 'NetworkService',
    [string]$CertificateSubject,
    [string]$AdminGroup,
    [int]$Port = 8443,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'MsDnsGateway-IIS')
)
. (Join-Path $PSScriptRoot 'common.ps1')

Assert-Admin
if (Get-Service $Name -ErrorAction SilentlyContinue) { throw "The $Name Windows Service is installed. Both would share the same settings and audit log, so remove it first: .\uninstall.ps1" }
if (-not (Get-Module -ListAvailable WebAdministration)) { throw 'IIS is not installed. Run: Install-WindowsFeature Web-Server, Web-Windows-Auth -IncludeManagementTools' }
Import-Module WebAdministration
if (-not (Get-WebGlobalModule -Name AspNetCoreModuleV2)) { throw 'Install the .NET 10 Hosting Bundle, and then restart IIS.' }
if (-not (Get-WebGlobalModule -Name WindowsAuthenticationModule)) { throw 'Windows Authentication is missing. Run: Install-WindowsFeature Web-Windows-Auth' }
Assert-Runtime
$sid = Resolve-Account $Account
$certificate = if ($CertificateSubject) { Get-ServerCertificate $CertificateSubject }

$pool = "IIS:\AppPools\$Name"
if (-not (Test-Path $pool)) { New-WebAppPool $Name | Out-Null }
if ((Get-WebAppPoolState $Name).Value -ne 'Stopped') {
    Stop-WebAppPool $Name
    foreach ($i in 1..60) { if ((Get-WebAppPoolState $Name).Value -eq 'Stopped') { break }; Start-Sleep -Milliseconds 500 }
}

Copy-App (Join-Path $PSScriptRoot 'app') $InstallDir
Invoke-Tool icacls.exe @($InstallDir, '/grant', "*${sid}:(OI)(CI)RX", '/Q')
Initialize-DataFolder $sid
Initialize-Config $InstallDir $DnsServer $AdminGroup $null

# One process, always on, never two at once: the check for stale changes only works inside one process.
Set-ItemProperty $pool -Name managedRuntimeVersion -Value ''
Set-ItemProperty $pool -Name startMode -Value AlwaysRunning
Set-ItemProperty $pool -Name processModel.idleTimeout -Value ([TimeSpan]::Zero)
Set-ItemProperty $pool -Name processModel.maxProcesses -Value 1
Set-ItemProperty $pool -Name recycling.disallowOverlappingRotation -Value $true
if ($Account -eq 'NetworkService') { Set-ItemProperty $pool -Name processModel.identityType -Value NetworkService }
else { Set-ItemProperty $pool -Name processModel -Value @{ identityType = 'SpecificUser'; userName = $Account; password = '' } }

if (-not (Test-Path "IIS:\Sites\$Name")) {
    if ($certificate) {
        New-Website -Name $Name -PhysicalPath $InstallDir -ApplicationPool $Name -Port $Port -Ssl | Out-Null
    } else {
        New-Website -Name $Name -PhysicalPath $InstallDir -ApplicationPool $Name -Port $Port -IPAddress 127.0.0.1 | Out-Null
    }
}
if ($certificate) {
    $binding = Get-WebBinding -Name $Name -Protocol https
    if (-not $binding) { throw "The site $Name has no HTTPS binding, because it was first installed without a certificate. Run .\uninstall.ps1, and then install again." }
    if ($binding.certificateHash -ne $certificate.Thumbprint) { $binding.AddSslCertificate($certificate.Thumbprint, 'My') }
}

# Anonymous stays on for API keys and /healthz. Every DNS call still needs a key or Windows sign-in.
$auth = '/system.webServer/security/authentication'
$windows = [bool](Get-Content $Config -Raw | ConvertFrom-Json).Gateway.WindowsAuthentication
Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Name -Filter "$auth/anonymousAuthentication" -Name enabled -Value $true
Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Name -Filter "$auth/windowsAuthentication" -Name enabled -Value $windows
Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Name -Filter "$auth/windowsAuthentication" -Name useAppPoolCredentials -Value $true

if ($certificate -and -not (Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name $Name -DisplayName 'MS-DNSP Gateway (HTTPS)' -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain | Out-Null
}
Start-WebAppPool $Name
if ((Get-WebsiteState $Name).Value -ne 'Started') { Start-Website $Name }
$url = if ($certificate) { "https://${CertificateSubject}:$Port" } else { "http://127.0.0.1:$Port" }
Test-Gateway $url
if ($AdminGroup -and $Account -ne 'NetworkService') {
    Write-Host "For Kerberos sign-in, a domain admin must run once:  setspn -S HTTP/$CertificateSubject $Account"
}
