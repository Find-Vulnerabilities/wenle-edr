#requires -Version 5.1
<#
.SYNOPSIS
  Remove Wenle AV from this machine.

.DESCRIPTION
  The service is self-protected twice: its service DACL denies DELETE to
  administrators, and its registry key denies Start writes. Windows Hello is
  used for the one operation the product exposes to the signed-in user, STOP.
  The actual service removal is done by a SYSTEM scheduled task, because the
  service DACL intentionally refuses DELETE to an administrator token.

  This script does not delete ProgramData (quarantine, logs, rules). Those are
  data, not installation, and removing them is a separate decision.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$InstallDir = 'C:\WenleAV',
    [string]$DataDir = (Join-Path $env:ProgramData 'WenleAV')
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

if (-not $PSCmdlet.ShouldProcess('Wenle AV', 'stop, remove the service, and delete the installation')) {
    return
}

# 1. Windows Hello STOP. This is the product's own authorization path, not a
#    registry or service-DACL bypass.
$service = Get-Service -Name WenleAvService -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') {
    Write-Host 'requesting Windows Hello STOP authorization...'
    & $wenle auth stop
    if ($LASTEXITCODE -ne 0) {
        throw 'Windows Hello STOP failed; nothing was removed'
    }
    for ($i = 0; $i -lt 30; $i++) {
        $service = Get-Service -Name WenleAvService -ErrorAction SilentlyContinue
        if (-not $service -or $service.Status -eq 'Stopped') { break }
        Start-Sleep -Seconds 1
    }
}

# 2. Remove the service as SYSTEM. Administrator DELETE is denied by design.
$taskName = 'WenleUninstallService'
try {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute $wenle -Argument 'service remove' -WorkingDirectory $InstallDir
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Seconds 1
        $state = (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue).State
        if ($state -eq 'Ready') { break }
    }
    $service = Get-Service -Name WenleAvService -ErrorAction SilentlyContinue
    if ($service) {
        throw 'the service still exists after the SYSTEM removal task'
    }
} finally {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
}

# 3. Remove the watchdog and the other integration points. Each command is
#    safe to call when that integration was never installed.
foreach ($command in @(
    'integrate startup remove',
    'integrate shell remove',
    'integrate notifications remove',
    'integrate driver remove'
)) {
    try {
        $parts = $command.Split(' ')
        & $wenle @parts | Out-Null
    } catch {
        Write-Warning ("$command failed: " + $_.Exception.Message)
    }
}
if (Get-ScheduledTask -TaskName 'WenleAvWatchdog' -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName 'WenleAvWatchdog' -Confirm:$false
}

# 4. Remove binaries. The service is gone, so no file is held open.
Remove-Item -LiteralPath $InstallDir -Recurse -Force
Write-Host 'Wenle AV service and installation removed.'
Write-Host "Data was kept at $DataDir (quarantine, logs, rules)."
