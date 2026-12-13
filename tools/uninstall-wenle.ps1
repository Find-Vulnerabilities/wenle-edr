#requires -Version 5.1
<#
.SYNOPSIS
  Remove Wenle AV from this machine through its Windows Hello-authorized path.

.DESCRIPTION
  The service and filter intentionally refuse administrator STOP/DELETE. This
  wrapper delegates to `wenle uninstall`, which asks Windows Hello/TPM, stops
  the service through the one-shot authorization, and then removes the
  service, driver registration, integrations and installation as SYSTEM.

  ProgramData (quarantine, logs and rules) is kept by default. Pass
  -PurgeData to delete it as well.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$InstallDir = 'C:\WenleAV',
    [switch]$PurgeData
)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    throw 'run this script from an elevated PowerShell'
}

$wenle = Join-Path $InstallDir 'wenle.exe'
if (-not (Test-Path $wenle)) {
    throw "wenle.exe not found at $wenle"
}

if (-not $PSCmdlet.ShouldProcess('Wenle AV', 'authorize with Windows Hello and uninstall')) {
    return
}

$arguments = @('uninstall')
if ($PurgeData) { $arguments += '--purge-data' }

Write-Host 'requesting Windows Hello authorization...'
& $wenle @arguments
if ($LASTEXITCODE -ne 0) {
    throw 'the authorized uninstall failed; nothing further was done'
}

Write-Host 'Wenle AV service, driver registration and installation removed.'
if (-not $PurgeData) {
    Write-Host 'Data was kept at C:\ProgramData\WenleAV (quarantine, logs, rules).'
}
