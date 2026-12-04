#requires -Version 5.1
<#
.SYNOPSIS
  Run the CFG/emulator detector over a labelled corpus.

.DESCRIPTION
  The corpus layout is:

    <Root>\benign\*.exe
    <Root>\malicious\*.exe

  Malicious files are never executed. They are only read by the emulator.
  Results go to <Root>\cfg-results.csv. A row is "flagged" when the worker
  score is at or above -Threshold.

.EXAMPLE
  .\tools\cfg_corpus.ps1 -Root C:\ProgramData\WenleAV\sandbox\cfg-corpus
#>
[CmdletBinding()]
param(
    [string]$Root = 'C:\ProgramData\WenleAV\sandbox\cfg-corpus',
    [string]$Worker = 'C:\WenleAV\wenle-mwemu.exe',
    [int]$Seconds = 30,
    [double]$Threshold = 0.5
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Worker)) { throw "worker not found: $Worker" }
if (-not (Test-Path $Root)) { throw "corpus not found: $Root" }

$rows = @()
foreach ($label in 'benign', 'malicious') {
    $dir = Join-Path $Root $label
    if (-not (Test-Path $dir)) { continue }
    foreach ($file in Get-ChildItem $dir -File -Recurse | Where-Object { $_.Extension -in '.exe', '.dll' }) {
        # Quarantine exports sometimes keep the .exe extension on a script.
        $head = Get-Content $file.FullName -Encoding Byte -TotalCount 2 -ErrorAction SilentlyContinue
        if ($head.Count -lt 2 -or $head[0] -ne 0x4D -or $head[1] -ne 0x5A) {
            Write-Warning ("skipping non-PE: {0}" -f $file.FullName)
            continue
        }
        $out = Join-Path $env:TEMP ('wenle-cfg-' + $label + '-' + $file.BaseName)
        Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
        $old = $ErrorActionPreference
        $ErrorActionPreference = 'SilentlyContinue'
        & $Worker --sample $file.FullName --out $out --seconds $Seconds 2>&1 | Out-Null
        $ErrorActionPreference = $old
        $summaryPath = Join-Path $out 'summary.json'
        if (-not (Test-Path $summaryPath)) {
            Write-Verbose ("not a usable PE: {0}" -f $file.FullName)
            continue
        }
        $summary = Get-Content $summaryPath -Raw | ConvertFrom-Json
        $flagged = $summary.score -ge $Threshold
        $rows += [pscustomobject]@{
            label     = $label
            name      = $file.Name
            size      = $file.Length
            score     = $summary.score
            flagged   = [int]$flagged
            findings  = ($summary.findings | ForEach-Object { $_.family }) -join ';'
            timed_out = $summary.mwemu.timed_out
            instructions = $summary.cfg.instructions
            branches  = $summary.cfg.conditional_branches
        }
    }
}

$rows | Export-Csv (Join-Path $Root 'cfg-results.csv') -NoTypeInformation
$benign = @($rows | Where-Object label -eq 'benign')
$malicious = @($rows | Where-Object label -eq 'malicious')
$falsePositives = @($benign | Where-Object flagged -eq 1)
$falseNegatives = @($malicious | Where-Object flagged -eq 0)
$fpr = if ($benign.Count) { $falsePositives.Count / $benign.Count } else { 0 }
$fnr = if ($malicious.Count) { $falseNegatives.Count / $malicious.Count } else { 0 }

[pscustomobject]@{
    benign           = $benign.Count
    malicious        = $malicious.Count
    false_positives  = $falsePositives.Count
    false_negatives  = $falseNegatives.Count
    fpr              = [math]::Round($fpr, 4)
    fnr              = [math]::Round($fnr, 4)
} | Format-List | Out-String | Write-Host

$rows | Format-Table label, name, size, score, flagged, findings, timed_out -AutoSize |
    Out-String | Write-Host
