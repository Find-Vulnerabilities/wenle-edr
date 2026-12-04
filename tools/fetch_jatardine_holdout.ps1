#requires -Version 5.1
<#
.SYNOPSIS
  Fetch post-freeze holdout families from jatardine/MalwareDatabase.
.DESCRIPTION
  Archives are unencrypted. Samples are never executed; one PE per unseen
  SHA-256 is copied to OutDir. No rule tuning is performed here.
#>
[CmdletBinding()]
param(
    [int]$TargetNew = 18,
    [string]$OutDir = 'C:\ProgramData\WenleAV\sandbox\cfg-corpus\holdout2',
    [string[]]$ExistingDirs = @(
        'C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\families',
        'C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\families2',
        'C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\families3',
        'C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\families4',
        'C:\ProgramData\WenleAV\sandbox\cfg-corpus\holdout',
        'C:\ProgramData\WenleAV\sandbox\cfg-corpus\holdout2'
    )
)

$ErrorActionPreference = 'Stop'
$rar = 'C:\Program Files\WinRAR\WinRAR.exe'
if (-not (Test-Path $rar)) { throw "WinRAR not found" }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$work = Join-Path $env:TEMP 'wenle-jatardine'
New-Item -ItemType Directory -Path $work -Force | Out-Null

$hashes = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$existingNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($dir in $ExistingDirs) {
    if (-not (Test-Path $dir)) { continue }
    foreach ($file in Get-ChildItem $dir -File -Recurse) {
        [void]$existingNames.Add([IO.Path]::GetFileNameWithoutExtension($file.Name))
        [void]$hashes.Add((Get-FileHash $file.FullName -Algorithm SHA256).Hash)
    }
}

$repo = Join-Path $work 'repo'
if (-not (Test-Path (Join-Path $repo '.git'))) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    git clone --depth 1 --filter=blob:none --no-checkout https://github.com/jatardine/MalwareDatabase.git $repo 2>&1 | Out-Null
    $ErrorActionPreference = $old
}
$old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$paths = git -C $repo ls-tree -r --name-only HEAD 2>$null | Where-Object { $_ -match '\.zip$' }
$ErrorActionPreference = $old

$manifest = New-Object System.Collections.Generic.List[object]
$added = 0
foreach ($path in $paths) {
    if ($added -ge $TargetNew) { break }
    $base = [IO.Path]::GetFileNameWithoutExtension($path)
    if ($existingNames.Contains($base)) { continue }
    $safe = $base -replace '[^A-Za-z0-9._-]', '_'
    $dest = Join-Path $OutDir ($safe + '.exe')
    if (Test-Path $dest) { continue }

    $segments = $path -split '/' | ForEach-Object { [Uri]::EscapeDataString($_) }
    $url = 'https://raw.githubusercontent.com/jatardine/MalwareDatabase/master/' + ($segments -join '/')
    $zip = Join-Path $work ($safe + '.zip')
    try { Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 120 } catch { continue }

    $extract = Join-Path $work ('x-' + $safe)
    Remove-Item $extract -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $extract | Out-Null
    & $rar x -y $zip "$extract\" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Remove-Item $extract -Recurse -Force -ErrorAction SilentlyContinue
        continue
    }

    $pe = Get-ChildItem $extract -File -Recurse -ErrorAction SilentlyContinue |
        Sort-Object Length -Descending |
        Where-Object {
            $b = Get-Content $_.FullName -Encoding Byte -TotalCount 0x200 -ErrorAction SilentlyContinue
            if ($b.Count -lt 0x40 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return $false }
            $e = [BitConverter]::ToInt32($b, 0x3C)
            if ($e -lt 0x40 -or ($e + 6) -ge $b.Count) { return $false }
            if ($b[$e] -ne 0x50 -or $b[$e + 1] -ne 0x45 -or $b[$e + 2] -ne 0 -or $b[$e + 3] -ne 0) { return $false }
            $machine = [BitConverter]::ToUInt16($b, $e + 4)
            return ($machine -eq 0x14C -or $machine -eq 0x8664)
        } |
        Select-Object -First 1
    if (-not $pe) {
        Remove-Item $extract -Recurse -Force -ErrorAction SilentlyContinue
        continue
    }
    $hash = (Get-FileHash $pe.FullName -Algorithm SHA256).Hash
    if ($hashes.Contains($hash)) {
        Remove-Item $extract -Recurse -Force -ErrorAction SilentlyContinue
        continue
    }
    [void]$hashes.Add($hash)
    Copy-Item $pe.FullName $dest -Force
    $manifest.Add([pscustomobject]@{ family=$base; file=[IO.Path]::GetFileName($dest); sha256=$hash; source=$url; original=$pe.Name })
    $added++
    Remove-Item $extract -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host ("added {0}/{1}: {2}" -f $added, $TargetNew, $base)
}
$manifest | Export-Csv (Join-Path $OutDir 'manifest-jatardine.csv') -NoTypeInformation
Write-Host ("added={0} manifest={1}" -f $added, $manifest.Count)
