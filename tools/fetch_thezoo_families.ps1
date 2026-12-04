#requires -Version 5.1
<#
.SYNOPSIS
  Add real Windows PE families from theZoo into the labelled corpus.

.DESCRIPTION
  Downloads only public theZoo archives, extracts them with WinRAR using the
  archive's .pass file (falling back to "infected"), verifies the MZ header and
  SHA-256, and copies one PE per previously unseen family into <OutDir>.

  Samples are never executed. The emulator only reads them later. Do not commit
  the downloaded binaries.
#>
[CmdletBinding()]
param(
    [int]$TargetNew = 89,
    [int]$MaxDownloadMb = 30,
    [string]$OutDir = 'C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\families3',
    [string[]]$ExistingDirs = @(
        'C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\families',
        'C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\families2',
        'C:\ProgramData\WenleAV\sandbox\cfg-corpus\malicious\families3'
    )
)

$ErrorActionPreference = 'Stop'
$rar = 'C:\Program Files\WinRAR\WinRAR.exe'
if (-not (Test-Path $rar)) { throw "WinRAR not found: $rar" }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$work = Join-Path $env:TEMP 'wenle-thezoo'
New-Item -ItemType Directory -Path $work -Force | Out-Null

$existingNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$hashes = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($dir in $ExistingDirs) {
    if (-not (Test-Path $dir)) { continue }
    foreach ($file in Get-ChildItem $dir -File -Recurse) {
        [void]$existingNames.Add([IO.Path]::GetFileNameWithoutExtension($file.Name))
        [void]$hashes.Add((Get-FileHash $file.FullName -Algorithm SHA256).Hash)
    }
}

$treeRepo = Join-Path $work 'thezoo-repo'
if (-not (Test-Path (Join-Path $treeRepo '.git'))) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    git clone --depth 1 --filter=blob:none --no-checkout https://github.com/ytisf/theZoo.git $treeRepo 2>&1 | Out-Null
    $ErrorActionPreference = $old
}
$old = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$paths = git -C $treeRepo ls-tree -r --name-only HEAD 2>$null |
    Where-Object { $_ -match '^malware/Binaries/[^/]+/[^/]+\.zip$' }
$ErrorActionPreference = $old

# Obvious non-Windows-PE families are cheap to skip; the MZ check below is final.
$skip = 'Android|Andro|DOS\.|BAT\.|JS\.|VBS|Macro|Linux|OSX|Brain\.|Cascade|Civil_War|CIH|Concept|Boot\.|Worm\.VBS|PHP\.|Perl|Ruby|PowerShell|Python|ELF|MachO|iPhone|Symbian|WinCE|MSIL'
$candidates = foreach ($path in $paths) {
    $base = [IO.Path]::GetFileNameWithoutExtension($path)
    if ($base -match $skip) { continue }
    if ($existingNames.Contains($base)) { continue }
    [pscustomobject]@{ Path = $path; Base = $base }
}

$manifest = New-Object System.Collections.Generic.List[object]
$added = 0
foreach ($candidate in $candidates) {
    if ($added -ge $TargetNew) { break }
    $base = $candidate.Base
    $safe = $base -replace '[^A-Za-z0-9._-]', '_'
    $dest = Join-Path $OutDir ($safe + '.exe')
    if (Test-Path $dest) { continue }

    $rawBase = 'https://raw.githubusercontent.com/ytisf/theZoo/master/' + $candidate.Path
    $zip = Join-Path $work ($safe + '.zip')
    try {
        $head = Invoke-WebRequest -Uri $rawBase -Method Head -UseBasicParsing -TimeoutSec 30
        $len = [int64]$head.Headers['Content-Length']
        if ($len -gt ($MaxDownloadMb * 1MB)) { Write-Verbose "skip large $base ($len)"; continue }
        Invoke-WebRequest -Uri $rawBase -OutFile $zip -UseBasicParsing -TimeoutSec 120
    } catch {
        Write-Warning "download failed: $base : $($_.Exception.Message)"
        continue
    }

    $pass = 'infected'
    try {
        $passUrl = $rawBase -replace '\.zip$', '.pass'
        $pass = (Invoke-WebRequest -Uri $passUrl -UseBasicParsing -TimeoutSec 20).Content.Trim()
        if (-not $pass) { $pass = 'infected' }
    } catch { }

    $extract = Join-Path $work ('x-' + $safe)
    Remove-Item $extract -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $extract | Out-Null
    & $rar x -y "-p$pass" $zip "$extract\" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        & $rar x -y -pinfected $zip "$extract\" 2>&1 | Out-Null
    }

    $pe = Get-ChildItem $extract -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in '.exe', '.dll' } |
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
    $manifest.Add([pscustomobject]@{
        family = $base
        file = [IO.Path]::GetFileName($dest)
        sha256 = $hash
        source = $rawBase
        original = $pe.Name
    })
    $added++
    Remove-Item $extract -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host ("added {0}/{1}: {2}" -f $added, $TargetNew, $base)
}

$manifest | Export-Csv (Join-Path $OutDir 'manifest.csv') -NoTypeInformation
Write-Host ("added={0} total_manifest={1}" -f $added, $manifest.Count)
