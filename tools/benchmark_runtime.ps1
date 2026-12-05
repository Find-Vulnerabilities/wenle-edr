#requires -Version 5.1
<#
.SYNOPSIS
  Measure emulator runtime, CPU, peak working set and detection on samples.
.DESCRIPTION
  Runs wenle-mwemu (which drives mwemu) and samples the worker/engine process
  tree for peak working set and CPU. Malware is only read by the emulator.
#>
[CmdletBinding()]
param(
    [int]$Seconds = 10,
    [string]$Root = 'C:\ProgramData\WenleAV\sandbox\cfg-corpus',
    [string]$Worker = 'C:\WenleAV\wenle-mwemu.exe',
    [string]$OutCsv = 'C:\Users\wensz\Downloads\wenle-av\runtime-benchmark.csv'
)

$ErrorActionPreference = 'Stop'
$samples = @(
    @{ label = 'benign'; name = 'hello_win_x64' },
    @{ label = 'malicious'; name = 'CryptoLocker' },
    @{ label = 'malicious'; name = 'Petya' },
    @{ label = 'malicious'; name = 'BlackEnergy' },
    @{ label = 'malicious'; name = 'Destover' },
    @{ label = 'malicious'; name = 'Ransomware.WannaCry_Plus' },
    @{ label = 'malicious'; name = 'ZeroAccess' },
    @{ label = 'malicious'; name = 'Win32.AgentTesla' },
    @{ label = 'malicious'; name = 'W32.CodeRed.Worm.C' },
    @{ label = 'malicious'; name = 'winmaster_inst' }
)

$rows = @()
foreach ($entry in $samples) {
    $file = Get-ChildItem $Root -Recurse -File -Filter ($entry.name + '.exe') -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $file) { Write-Warning "missing $($entry.name)"; continue }
    $out = Join-Path $env:TEMP ('bench-' + ($file.BaseName -replace '[^A-Za-z0-9._-]', '_'))
    Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue

    $sw = [Diagnostics.Stopwatch]::StartNew()
    $proc = Start-Process -FilePath $Worker -ArgumentList @(
        '--sample', $file.FullName, '--out', $out, '--seconds', "$Seconds"
    ) -PassThru -WindowStyle Hidden
    $peakWs = 0L
    $peakCpu = 0.0
    while (-not $proc.HasExited) {
        $live = Get-Process -Name mwemu, wenle-mwemu -ErrorAction SilentlyContinue
        if ($live) {
            $ws = ($live | Measure-Object WorkingSet64 -Sum).Sum
            if ($ws -gt $peakWs) { $peakWs = [int64]$ws }
            $cpu = ($live | ForEach-Object { $_.CPU } | Measure-Object -Sum).Sum
            if ($cpu -gt $peakCpu) { $peakCpu = [double]$cpu }
        }
        Start-Sleep -Milliseconds 50
    }
    $proc.WaitForExit()
    $sw.Stop()

    $summaryPath = Join-Path $out 'summary.json'
    if (-not (Test-Path $summaryPath)) {
        Write-Warning "no summary: $($file.Name)"
        continue
    }
    $s = Get-Content $summaryPath -Raw | ConvertFrom-Json
    $engine = [double]$s.mwemu.elapsed_seconds
    $ins = [int64]$s.cfg.instructions
    $wall = $sw.Elapsed.TotalSeconds
    $rows += [pscustomobject]@{
        label          = $entry.label
        sample         = $file.BaseName
        size_mb        = [math]::Round($file.Length / 1MB, 2)
        wall_sec       = [math]::Round($wall, 2)
        engine_sec     = [math]::Round($engine, 2)
        overhead_sec   = [math]::Round($wall - $engine, 2)
        instructions   = $ins
        ins_per_sec    = if ($engine -gt 0) { [math]::Round($ins / $engine) } else { 0 }
        peak_ws_mb     = [math]::Round($peakWs / 1MB, 1)
        peak_cpu_sec   = [math]::Round($peakCpu, 2)
        timed_out      = [bool]$s.mwemu.timed_out
        score          = [double]$s.score
        detected       = [int]([double]$s.score -ge 0.5)
        findings       = (($s.findings | ForEach-Object { $_.family }) -join ';')
    }
    Write-Host ("{0}: wall={1:n2}s engine={2:n2}s peak={3:n1}MB score={4}" -f $file.BaseName, $wall, $engine, ($peakWs / 1MB), $s.score)
}
$rows | Export-Csv $OutCsv -NoTypeInformation
$rows | Format-Table -AutoSize | Out-String -Width 240
