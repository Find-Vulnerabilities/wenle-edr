#requires -Version 5.1
<#
.SYNOPSIS
  Remove the Wenle browser guard native host, leaving the browser extension
  itself to the browser's own Remove button.

.DESCRIPTION
  The host is installed machine-wide under ProgramData and registered in HKLM.
  Administrators keep FullControl on that directory, so this script is the
  supported uninstall path. Removing the extension in Chrome/Edge does not
  depend on this host and is never blocked by its file ACL.

  This does not touch the Wenle AV service, driver, or rules.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$InstallDir = 'C:\ProgramData\WenleAV\WebGuard'
)

$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

if (-not $PSCmdlet.ShouldProcess('Wenle browser guard native host', 'remove registration and files')) {
    return
}

# The host is spawned per browser session; it is not a service and can be
# stopped normally.
Get-Process -Name wenle-webbridge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
    Remove-Item -Path "HKLM:\Software\$browser\NativeMessagingHosts\com.wenle.webguard" `
        -Force -ErrorAction SilentlyContinue
    Remove-Item -Path "HKCU:\Software\$browser\NativeMessagingHosts\com.wenle.webguard" `
        -Force -ErrorAction SilentlyContinue
}

if (Test-Path $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}

Write-Host 'Wenle browser guard native host removed.'
Write-Host 'Remove the extension itself with the browser UI:'
Write-Host '  chrome://extensions  -> Wenle Web Guard -> Remove'
Write-Host '  edge://extensions    -> Wenle Web Guard -> Remove'
