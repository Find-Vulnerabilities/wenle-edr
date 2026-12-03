#requires -Version 5.1
<#
.SYNOPSIS
  Evaluate the worker with family/split-aware FPR/FNR and Wilson 95% CIs.

.DESCRIPTION
  The manifest is the unit of review. Required columns:

    path      absolute or relative to -ManifestRoot
    label     benign | malicious
    family    independent family name (mutations must reuse the family)
    split     train | test

  A sample is flagged when summary.score >= -Threshold. Mutations are reported
  as samples but never counted as independent families. Wilson intervals are
  reported for FPR/FNR; a 0/24 result is not evidence of <5% FNR (upper bound
  is still ~12%).

.EXAMPLE
  .\tools\detection_eval.ps1 `
    -Manifest .\corpus-manifest.csv `
    -Worker C:\WenleAV\wenle-mwemu.exe `
    -Seconds 5
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Manifest,
    [string]$Worker = 'C:\WenleAV\wenle-mwemu.exe',
    [string]$ManifestRoot = (Get-Location).Path,
    [int]$Seconds = 5,
    [double]$Threshold = 0.5,
    [string]$OutDir = (Join-Path (Get-Location).Path 'eval-out')
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Manifest)) { throw "manifest not found: $Manifest" }
if (-not (Test-Path $Worker)) { throw "worker not found: $Worker" }
New-Item -ItemType Directory -Force $OutDir | Out-Null

function Get-Wilson {
    param([int]$Successes, [int]$Total)
    if ($Total -le 0) { return @{ low = 0.0; high = 1.0 } }
    $z = 1.96
    $p = $Successes / $Total
    $denominator = 1 + ($z * $z / $Total)
    $center = ($p + ($z * $z / (2 * $Total))) / $denominator
    $margin = $z * [math]::Sqrt(($p * (1 - $p) / $Total) + ($z * $z / (4 * $Total * $Total))) / $denominator
    return @{
        low  = [math]::Max(0.0, [math]::Round($center - $margin, 4))
        high = [math]::Min(1.0, [math]::Round($center + $margin, 4))
    }
}

$rows = Import-Csv $Manifest
$required = 'path', 'label', 'family', 'split'
foreach ($column in $required) {
    if (-not ($rows[0].PSObject.Properties.Name -contains $column)) {
        throw "manifest missing column: $column"
    }
}

$results = @()
foreach ($row in $rows) {
    $path = $row.path
    if (-not [IO.Path]::IsPathRooted($path)) { $path = Join-Path $ManifestRoot $path }
    if (-not (Test-Path $path)) {
        Write-Warning "missing sample: $path"
        continue
    }
    $out = Join-Path $env:TEMP ('wenle-eval-' + [IO.Path]::GetFileNameWithoutExtension($path) + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    & $Worker --sample $path --out $out --seconds $Seconds 2>&1 | Out-Null
    $ErrorActionPreference = $old
    $summaryPath = Join-Path $out 'summary.json'
    if (-not (Test-Path $summaryPath)) {
        Write-Warning "no summary: $path"
        continue
    }
    $summary = Get-Content $summaryPath -Raw | ConvertFrom-Json
    $flagged = $summary.score -ge $Threshold
    $results += [pscustomobject]@{
        path          = $path
        label         = $row.label
        family        = $row.family
        split         = $row.split
        score         = [double]$summary.score
        flagged       = [bool]$flagged
        mode          = $summary.detection_mode
        enforced      = $summary.enforced
        findings      = ($summary.findings | ForEach-Object { $_.family }) -join ';'
        timed_out     = $summary.mwemu.timed_out
    }
}

function Get-Metrics {
    param([object[]]$Rows)
    $benign = @($Rows | Where-Object label -eq 'benign')
    $malicious = @($Rows | Where-Object label -eq 'malicious')
    $fp = @($benign | Where-Object flagged).Count
    $tp = @($malicious | Where-Object flagged).Count
    $fpr = if ($benign.Count) { $fp / $benign.Count } else { 0 }
    $fnr = if ($malicious.Count) { ($malicious.Count - $tp) / $malicious.Count } else { 0 }
    $fprCi = Get-Wilson $fp $benign.Count
    $fnrCi = Get-Wilson ($malicious.Count - $tp) $malicious.Count
    [pscustomobject]@{
        benign        = $benign.Count
        malicious     = $malicious.Count
        families      = @($malicious.family | Sort-Object -Unique).Count
        tp            = $tp
        fp            = $fp
        fpr           = [math]::Round($fpr, 4)
        fnr           = [math]::Round($fnr, 4)
        fpr_ci_low    = $fprCi.low
        fpr_ci_high   = $fprCi.high
        fnr_ci_low    = $fnrCi.low
        fnr_ci_high   = $fnrCi.high
    }
}

$all = Get-Metrics $results
$bySplit = foreach ($split in $results.split | Sort-Object -Unique) {
    $metrics = Get-Metrics @($results | Where-Object split -eq $split)
    $metrics | Add-Member -NotePropertyName split -NotePropertyValue $split -PassThru
}

$results | Export-Csv (Join-Path $OutDir 'eval-results.csv') -NoTypeInformation
$all | ConvertTo-Json | Set-Content (Join-Path $OutDir 'eval-summary.json') -Encoding UTF8

Write-Host 'Overall'
$all | Format-List | Out-String | Write-Host
Write-Host 'By split'
$bySplit | Format-Table split, benign, malicious, families, fpr, fnr, fpr_ci_high, fnr_ci_high -AutoSize |
    Out-String | Write-Host
Write-Host ("Results: {0}" -f (Join-Path $OutDir 'eval-results.csv'))
