#requires -Version 5.1
<#
.SYNOPSIS
  Restrict write access to a Windows service's registry key.

.DESCRIPTION
  The Start value of a service is a local-admin bypass: setting it to 4
  disables the service before it can protect itself. This script changes the
  service key DACL so that SYSTEM can still manage it, while Administrators can
  read the key but cannot set values, create subkeys, delete it, change its
  permissions, or take ownership through the ordinary registry APIs.

  This raises the bar; it is not an absolute guarantee. An administrator with
  SeTakeOwnershipPrivilege can still take the key offline. The point is to stop
  the one-line regedit/sc.exe path that was measured.

.PARAMETER ServiceName
  Service whose registry key is hardened. Defaults to WenleAvService.

.PARAMETER TestOnly
  Create a throwaway service, apply the DACL to it, prove that a Start write is
  denied, then delete the throwaway service. The product key is not touched.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = 'WenleAvService',
    [switch]$TestOnly
)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Protect-ServiceKey {
    param([string]$Name)

    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if (-not (Test-Path $key)) {
        throw "service key not found: $key"
    }

    $acl = Get-Acl -Path $key
    $acl.SetAccessRuleProtection($true, $true)

    $system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')

    # Do not change the owner. A service key owned by the service account is
    # rejected by Set-Acl ("The security identifier is not allowed to be the
    # owner of this object."). The protected DACL below is the enforceable part.
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
        $system, 'FullControl', 'Allow')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
        $admins, 'ReadKey, EnumerateSubKeys, Notify, ReadPermissions', 'Allow')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
        $admins, 'SetValue, CreateSubKey, Delete, ChangePermissions, TakeOwnership', 'Deny')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
        $users, 'ReadKey, EnumerateSubKeys, Notify, ReadPermissions', 'Allow')))

    Set-Acl -Path $key -AclObject $acl
    return $key
}

if (-not (Test-Admin)) {
    throw 'run this script from an elevated PowerShell'
}

if ($TestOnly) {
    $testName = 'WenleAclTest'
    & sc.exe delete $testName 2>$null | Out-Null
    & sc.exe create $testName binPath= 'C:\Windows\System32\cmd.exe /c exit' start= demand | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'could not create test service' }
    try {
        $key = Protect-ServiceKey -Name $testName
        "hardened $key"

        $denied = $false
        try {
            & reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\$testName" /v Start /t REG_DWORD /d 4 /f 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) { $denied = $true }
        } catch {
            $denied = $true
        }
        if (-not $denied) {
            throw 'TEST FAILED: an administrator could still write Start=4'
        }
        'TEST PASSED: Start write was denied'
    } finally {
        & sc.exe delete $testName 2>$null | Out-Null
    }
    exit 0
}

$key = Protect-ServiceKey -Name $ServiceName
"hardened $key"
