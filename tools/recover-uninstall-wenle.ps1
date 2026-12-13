#requires -Version 5.1
<#
.SYNOPSIS
  Emergency uninstall for a Wenle AV build whose service DACL predates the
  Windows Hello uninstall path.

.DESCRIPTION
  Old builds removed STOP/DELETE/WRITE_DAC from both SYSTEM and Administrators.
  The service API can no longer be opened, but the service's registry key is
  still owned by Administrators. This script disables both service keys, removes
  them, and registers a one-shot SYSTEM startup cleanup. The reboot is the step
  that unloads the mapped filter image and lets the cleanup delete the files.

  This is recovery, not the normal uninstall. Current builds use:

      wenle uninstall

  which asks Windows Hello and removes the service through the SYSTEM DACL.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$InstallDir = 'C:\WenleAV',
    [switch]$Reboot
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

if (-not $PSCmdlet.ShouldProcess('Wenle AV', 'disable services, remove SCM keys, schedule cleanup, and reboot')) {
    return
}

$root = 'HKLM:\SYSTEM\CurrentControlSet\Services'
foreach ($name in 'WenleAvService', 'WenleAvFilter') {
    $key = Join-Path $root $name
    if (Test-Path $key) {
        try {
            Set-ItemProperty -Path $key -Name Start -Value 4 -Type DWord -Force
            Write-Host "disabled $name"
        } catch {
            Write-Warning "could not disable $name : $($_.Exception.Message)"
        }
        try {
            Remove-Item -Path $key -Recurse -Force
            Write-Host "removed SCM key $name"
        } catch {
            Write-Warning "could not remove $name : $($_.Exception.Message)"
        }
    }
}

$cleanup = 'cmd.exe /c ping -n 5 127.0.0.1 >nul & ' +
    "rmdir /s /q `"$InstallDir`" & " +
    'del /f /q "C:\Windows\System32\drivers\WenleAvFilter.sys" & ' +
    'schtasks /delete /tn WenleRecoveryCleanup /f'
& schtasks.exe /create /tn WenleRecoveryCleanup /tr $cleanup /sc onstart /ru SYSTEM /rl HIGHEST /f | Out-Null
Write-Host 'startup cleanup registered'
Write-Host 'reboot is required to unload the running filter and delete its image'

if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\WenleAvService') {
    Write-Warning 'WenleAvService key still exists. That build may have an explicit deny ACE; live removal can fail even for SYSTEM.'
    Write-Warning 'If it survives the reboot, remove it offline: boot WinRE, reg load HKLM\OFFLINE C:\Windows\System32\config\SYSTEM, delete OFFLINE\ControlSet001\Services\WenleAvService, reg unload HKLM\OFFLINE.'
}

if ($Reboot) {
    Restart-Computer -Force
} else {
    Write-Host 'run `Restart-Computer -Force` when ready'
}
