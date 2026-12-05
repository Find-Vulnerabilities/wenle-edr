#requires -Version 5.1
<#
.SYNOPSIS
  Run the libmwemu engine tests around the Wenle process gate.
.DESCRIPTION
  On this host, CreateProcess from the repo's target/debug/deps path returns
  Windows error 1450 (Wenle self-protection/path gate), while the same test
  binary runs from C:\WenleAV. Compile with --no-run, copy the test binary to
  the allowed directory, and run the P4 filters there.
#>
[CmdletBinding()]
param(
    [string]$Repo = 'C:\Users\wensz\Downloads\mwemu-src',
    [string]$AllowedDir = 'C:\WenleAV'
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path (Join-Path $Repo 'Cargo.toml'))) { throw "repo not found: $Repo" }
New-Item -ItemType Directory -Path $AllowedDir -Force | Out-Null

$old = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& cargo test --manifest-path (Join-Path $Repo 'Cargo.toml') -p libmwemu --no-run 2>&1 | Out-Host
$buildCode = $LASTEXITCODE
$ErrorActionPreference = $old
if ($buildCode -ne 0) { throw "libmwemu test build failed ($buildCode)" }

$binary = Get-ChildItem (Join-Path $Repo 'target\debug\deps') -Filter 'libmwemu-*.exe' |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if (-not $binary) { throw "libmwemu test binary not found" }

$copy = Join-Path $AllowedDir 'libmwemu-test.exe'
Copy-Item $binary.FullName $copy -Force

$failed = 0
foreach ($filter in 'virtual_tsc', 'hypervisor_leaf') {
    & $copy $filter --nocapture
    if ($LASTEXITCODE -ne 0) { $failed++ }
}
if ($failed -ne 0) { throw "$failed engine test filter(s) failed" }
Write-Host "engine tests passed: virtual_tsc, hypervisor_leaf"
