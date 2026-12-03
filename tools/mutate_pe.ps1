#requires -Version 5.1
<#
.SYNOPSIS
  Create overlay-mutation copies of a PE for detector regression.

.DESCRIPTION
  The mutation appends random bytes to the overlay, preserving the PE headers
  and executable sections. It is a robustness check, not an evasion corpus: it
  answers "does a different file hash/size change the CFG verdict?" It does not
  claim to model a malware author changing control flow.

  Never execute the generated files. Feed them to the emulator only.

.EXAMPLE
  .\tools\mutate_pe.ps1 `
    -SourcePath C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\winmaster_inst.exe `
    -OutDir C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\mutations `
    -Count 5
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SourcePath,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [int]$Count = 5
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $SourcePath)) { throw "input not found: $SourcePath" }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$source = [System.IO.File]::ReadAllBytes($SourcePath)
$random = [System.Random]::new(20261204)

for ($index = 1; $index -le $Count; $index++) {
    $extra = $random.Next(1024, 8192)
    $overlay = New-Object byte[] $extra
    $random.NextBytes($overlay)
    $bytes = New-Object byte[] ($source.Length + $extra)
    [Array]::Copy($source, 0, $bytes, 0, $source.Length)
    [Array]::Copy($overlay, 0, $bytes, $source.Length, $extra)
    $name = '{0}.mut{1:D2}.exe' -f [IO.Path]::GetFileNameWithoutExtension($SourcePath), $index
    $path = Join-Path $OutDir $name
    [System.IO.File]::WriteAllBytes($path, $bytes)
    Write-Host ("{0}  {1:N0} bytes" -f $path, $bytes.Length)
}
