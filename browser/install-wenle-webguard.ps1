param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'WenleAV\WebGuard'),
    [string]$BridgeExe = ''
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$extension = Join-Path $here 'wenle-webguard'
$idFile = Join-Path $extension 'extension-id.txt'

if (-not (Test-Path $idFile)) {
    throw "extension-id.txt is missing from $extension"
}
$id = (Get-Content $idFile -Raw).Trim()

if (-not $BridgeExe) {
    $candidates = @(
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

# The page-novelty profile is data, not code. It is copied beside the native
# host so the host can load it without needing ProgramData write access.
$pageAi = Join-Path $here '..\tools\page-ai-novelty-runtime.json'
if (Test-Path $pageAi) {
    Copy-Item $pageAi (Join-Path $InstallDir 'page-ai-novelty.json') -Force
}
$manifest = Join-Path $InstallDir 'com.wenle.webguard.json'
$definition = [ordered]@{
    name = 'com.wenle.webguard'
    description = 'Wenle web behaviour bridge'
    path = $bridge
    type = 'stdio'
    allowed_origins = @("chrome-extension://$id/")
}
$definition | ConvertTo-Json -Depth 5 | Set-Content $manifest -Encoding UTF8

foreach ($browser in @('Google\Chrome', 'Microsoft\Edge')) {
    $key = "HKCU:\Software\$browser\NativeMessagingHosts\com.wenle.webguard"
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name '(default)' -Value $manifest
}

"Installed native host: $bridge"
"Native manifest:       $manifest"
"Extension ID:          $id"
""
"Now load the unpacked extension:"
"  chrome://extensions  -> Developer mode -> Load unpacked"
"  edge://extensions    -> Developer mode -> Load unpacked"
"  folder: $extension"
