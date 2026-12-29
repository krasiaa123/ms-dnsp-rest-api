# Removes the Windows Service, the IIS site, or both. Keeps the settings and the audit log unless you add -RemoveData.
param([switch]$RemoveData)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-Admin
if (Get-Service $Name -ErrorAction SilentlyContinue) {
    Stop-Service $Name -Force
    Invoke-Tool sc.exe @('delete', $Name)
    Write-Host 'Removed the Windows Service.'
}
if (Get-Module -ListAvailable WebAdministration) {
    Import-Module WebAdministration
    if (Test-Path "IIS:\Sites\$Name") { Remove-Website $Name; Write-Host 'Removed the IIS site.' }
    if (Test-Path "IIS:\AppPools\$Name") {
        if ((Get-WebAppPoolState $Name).Value -ne 'Stopped') { Stop-WebAppPool $Name }
        Remove-WebAppPool $Name
    }
}
Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Start-Sleep 3
foreach ($dir in "$Name", "$Name-IIS") {
    $path = Join-Path $env:ProgramFiles $dir
    if (Test-Path $path) { Remove-Item $path -Recurse -Force }
}
if ($RemoveData) { if (Test-Path $DataDir) { Remove-Item $DataDir -Recurse -Force } } else { Write-Host "Kept $DataDir" }
