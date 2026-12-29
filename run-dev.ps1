# Starts the API on this PC only, with a new API key, and opens Swagger UI.
# The key can read all zones, but can change only the zone given in -ChangeZone.
#   powershell -ExecutionPolicy Bypass -File .\run-dev.ps1 -DnsServer dc1.lab.example
param(
    [Parameter(Mandatory = $true)][string]$DnsServer,
    [string]$ChangeZone = 'gwapi.local',
    [int]$Port = 5080
)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot 'src\DnsGateway.Api')
try {
    dotnet build --nologo -v quiet -p:WindowsServiceSupport=false
    if ($LASTEXITCODE -ne 0) { throw 'The build failed.' }

    $out  = dotnet run --no-build -- new-key
    $key  = (($out | Select-String '^Key')    -split ':\s+')[-1].Trim()
    $hash = (($out | Select-String '^Sha256') -split ':\s+')[-1].Trim()
    if ($key.Length -ne 64 -or $hash.Length -ne 64) { throw 'Could not create an API key.' }

    # Settings for this window only
    $env:Gateway__Servers__dc1__Host       = $DnsServer
    $env:Gateway__ApiKeys__0__Name         = 'dev'
    $env:Gateway__ApiKeys__0__Sha256       = $hash
    $env:Gateway__Access__0__Principals__0 = 'apikey:dev'
    $env:Gateway__Access__0__Servers__0    = 'dc1'
    $env:Gateway__Access__0__Zones__0      = $ChangeZone
    $env:Gateway__Access__0__Permission    = 'ZoneAdmin'
    $env:Gateway__Access__1__Principals__0 = 'apikey:dev'
    $env:Gateway__Access__1__Servers__0    = 'dc1'
    $env:Gateway__Access__1__Zones__0      = '*'
    $env:Gateway__Access__1__Permission    = 'Read'

    $url = "http://localhost:$Port/swagger/"
    Write-Host ''
    Write-Host "Swagger UI: $url"
    Write-Host "API key:    $key"
    Write-Host "Server:     dc1 = $DnsServer"
    Write-Host "Can change: $ChangeZone only"
    Write-Host 'Press Ctrl+C to stop. Reload the page if it opens before the API is ready.'
    Write-Host ''
    Start-Process $url
    dotnet run --no-build --urls "http://localhost:$Port"
}
finally { Pop-Location }
