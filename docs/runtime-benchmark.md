# Emulator runtime benchmark

Date: 2026-12-05  
Host: Windows, Wenle worker `C:\WenleAV\wenle-mwemu.exe`  
Command: `tools/benchmark_runtime.ps1 -Seconds 10`  
Samples: read-only emulation, never executed natively.

## Method

- Worker timeout: 10 seconds.
- Wall time: `Start-Process` of the worker through process exit.
- Engine time: `summary.mwemu.elapsed_seconds`.
- Overhead: wall minus engine; includes worker startup, signature trust
  (`Get-AuthenticodeSignature`), and report/trace parsing.
- Peak working set / CPU: process-tree polling every 50 ms for `mwemu` and
  `wenle-mwemu`; values are approximate and may miss a short spike.
- Instructions/sec: executed instructions divided by engine time.
- Detection: score >= 0.5.

## Results

| Sample | Size MB | Wall s | Engine s | Overhead s | Instructions | Ins/s | Peak WS MB | CPU s | Timeout | Score | Detected |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|
| hello_win_x64 (benign) | 0.08 | 6.18 | 2.87 | 3.31 | 14,077 | 4,905 | 227.3 | 3.78 | no | 0.40 | no |
| CryptoLocker | 0.33 | 1.71 | 0.33 | 1.38 | 573 | 1,736 | 64.8 | 0.30 | no | 0.54 | yes |
| Petya | 0.22 | 11.66 | 10.04 | 1.62 | 42,038 | 4,187 | 59.5 | 12.55 | yes | 0.60 | yes |
| BlackEnergy | 0.07 | 1.42 | 0.09 | 1.33 | 14 | 156 | 35.7 | 0.06 | no | 0.82 | yes |
| Destover | 0.09 | 11.98 | 10.01 | 1.97 | 35,546 | 3,551 | 56.6 | 12.25 | yes | 0.58 | yes |
| WannaCry_Plus | 5.02 | 1.56 | 0.13 | 1.43 | 75 | 577 | 41.4 | 0.12 | no | 0.55 | yes |
| ZeroAccess | 0.07 | 1.40 | 0.13 | 1.27 | 76 | 585 | 40.6 | 0.05 | no | 0.55 | yes |
| AgentTesla | 0.44 | 1.57 | 0.09 | 1.48 | 1 | 11 | 43.1 | 0.05 | no | 0.56 | yes |
| W32.CodeRed.Worm.C | 0.23 | 1.49 | 0.09 | 1.40 | 9 | 100 | 31.4 | 0.03 | no | 0.00 | no |
| winmaster_inst | 58.63 | 12.37 | 10.02 | 2.35 | 34,668 | 3,460 | 284.7 | 12.16 | yes | 0.86 | yes |

## Interpretation

- Fast-stopping loaders: 0.09–0.33 engine seconds (BlackEnergy, CryptoLocker,
  WannaCry, ZeroAccess, AgentTesla, CodeRed). The emulator sees only a shallow
  trace; detection for those relies mostly on PE/static facts.
- Deep runs: Petya, Destover, winmaster consume the full 10 s budget and execute
  34k–42k instructions. The wall-clock cost is ~12 s, including ~1.6–2.4 s of
  worker overhead.
- Peak working set ranges from ~31 MB to ~285 MB. winmaster's 61 MiB image is
  the largest, and the x64 deep hello pass also reaches ~227 MB.
- Overhead is roughly 1.3–2.0 s for normal runs and 1.6–3.3 s for deep runs on
  this host. It is not emulator CPU; it is worker startup, Authenticode lookup,
  and report/trace parsing.
- Detection on this selected set: 9/10. The miss is `W32.CodeRed.Worm.C`, which
  is a valid Microsoft-signed binary and is suppressed by the Microsoft signer
  trust policy. That is a deliberate policy tradeoff, not a classifier crash.

## Limits

- Ten samples are a measurement, not a representative performance benchmark.
- CPU seconds can exceed wall seconds because several emulator threads are
  counted; they are not a single-core utilization number.
- Peak working set is sampled every 50 ms; short spikes can be missed.
- No native malware run was performed, so there is no native-vs-emulator speed
  ratio. Running these samples natively would be unsafe and was not done.
- Detection latency (time to first finding) was not measured; score is final.
