# Step 1, on a PC with the .NET 10 SDK: builds the folder you copy to the server.
#   powershell -ExecutionPolicy Bypass -File .\deploy\publish.ps1
# -NoNuGet builds without the two Microsoft packages. IIS works, the Windows Service does not.
param([string]$Output = (Join-Path (Split-Path $PSScriptRoot) 'publish'), [switch]$NoNuGet)
$ErrorActionPreference = 'Stop'
$app = Join-Path $Output 'app'
if (Test-Path $app) { Remove-Item $app -Recurse -Force }
$project = Join-Path (Split-Path $PSScriptRoot) 'src/DnsGateway.Api'
$options = @()
if ($NoNuGet) { $options += '-p:WindowsServiceSupport=false' }
dotnet publish $project -c Release -o $app --nologo @options
if ($LASTEXITCODE -ne 0) { throw 'The build failed. If NuGet could not be reached, try -NoNuGet (IIS only).' }
Copy-Item (Join-Path $PSScriptRoot 'common.ps1'), (Join-Path $PSScriptRoot 'install-service.ps1'),
    (Join-Path $PSScriptRoot 'install-iis.ps1'), (Join-Path $PSScriptRoot 'uninstall.ps1') $Output
Write-Host "Ready: $Output. Copy this folder to the server, then run install-service.ps1 or install-iis.ps1 there."
