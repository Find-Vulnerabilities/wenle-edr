param(
    [string]$InstallDir = 'C:\ProgramData\WenleAV\WebGuard',
    [string]$BridgeExe = ''
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$extension = Join-Path $here 'wenle-webguard'
$idFile = Join-Path $extension 'extension-id.txt'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this installer from an elevated PowerShell: it writes ProgramData and HKLM'
}

if (-not (Test-Path $idFile)) {
    throw "extension-id.txt is missing from $extension"
}
$id = (Get-Content $idFile -Raw).Trim()

if (-not $BridgeExe) {
    $candidates = @(
        (Join-Path $here 'wenle-webbridge.exe'),
        (Join-Path $here '..\target\release\wenle-webbridge.exe'),
        (Join-Path $here '..\..\target\release\wenle-webbridge.exe')
    )
    $BridgeExe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $BridgeExe -or -not (Test-Path $BridgeExe)) {
    throw 'wenle-webbridge.exe not found. Build it with: cargo build --release -p av-web --bin wenle-webbridge, then pass -BridgeExe.'
}

New-Item -ItemType Directory -Force $InstallDir | Out-Null
$bridge = Join-Path $InstallDir 'wenle-webbridge.exe'
Copy-Item $BridgeExe $bridge -Force

$manifest = Join-Path $InstallDir 'com.wenle.webguard.json'
$definition = [ordered]@{
    name = 'com.wenle.webguard'
    description = 'Wenle web behaviour bridge'
    path = $bridge
    type = 'stdio'
    allowed_origins = @("chrome-extension://$id/")
}
$definition | ConvertTo-Json -Depth 5 | Set-Content $manifest -Encoding UTF8

# This is a machine-wide host. Users may execute it, but cannot replace it;
# Administrators keep FullControl so uninstall/update is never locked out.
& icacls.exe $InstallDir /inheritance:r `
    /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' 'Users:(OI)(CI)RX' | Out-Null

foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
    $key = "HKLM:\Software\$browser\NativeMessagingHosts\com.wenle.webguard"
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name '(default)' -Value $manifest

    # Remove the old per-user registration so it cannot shadow the protected
    # machine-wide manifest.
    Remove-Item -Path "HKCU:\Software\$browser\NativeMessagingHosts\com.wenle.webguard" `
        -Force -ErrorAction SilentlyContinue
}

"Installed native host: $bridge"
"Native manifest:       $manifest"
"Extension ID:          $id"
""
"Now load the unpacked extension:"
"  chrome://extensions  -> Developer mode -> Load unpacked"
"  edge://extensions    -> Developer mode -> Load unpacked"
"  folder: $extension"
