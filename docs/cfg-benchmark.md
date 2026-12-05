# CFG / CPU-emulator benchmark (C5 + D)

This is the first measured baseline for the control-flow detector. It is a
small local corpus, not a claim of general precision.

## What is measured

The worker runs `wenle-mwemu`, parses the instruction trace, builds the executed
control-flow metrics, and applies two API-independent rules:

```
cfg_volume
  20,000+ instructions
  5,000+ conditional branches
  conditional-branch density >= 0.22

cfg_branch_density
  5,000+ instructions
  conditional-branch density >= 0.22

cfg_call_starvation
  20,000+ instructions, 5,000+ branches, density >= 0.22, <= 3 calls

cfg_address_starvation
  20,000+ instructions, 5,000+ branches, density >= 0.22,
  <= 2,000 unique addresses, unique/instruction <= 0.05

cfg_return_starvation
  20,000+ instructions, 5,000+ branches, density >= 0.22, <= 3 returns
```

All rules use only `trace.csv`; API names are not consulted. A score of 0.5
or more is treated as flagged for this benchmark. The starvation rules require
the density guard on purpose: `sppsvc.exe` is also call/address-starved
(calls=6, unique=82) but its density is 0.166, so it must not be convicted.

## Correlation

Two correlation rules combine independent CFG signals:

```
corr/cfg-volume-address-starvation
  requires cfg/volume + cfg/address-starvation   score 0.86

corr/cfg-volume-call-star
  requires cfg/volume + cfg/call-starvation      score 0.84
```

`winmaster_inst.exe` now returns six findings: five atomic rules plus the
address-starvation correlation. The correlation finding carries `sources`, so
the score is explainable rather than a larger unexplained number.

## Audit / shadow mode

The worker accepts `--audit` or `WENLE_DETECTION_MODE=audit`:

```
detection_mode = audit
enforced       = false
finding action = report
```

The score and findings are still recorded; the caller is told not to enforce.
Default is `enforce`, so existing behavior does not change silently.

## Allowlist and suppression

Allowlists are per rule. The example in `cfg/address-starvation` names
`vulkaninfo.exe`; when it matches, the worker returns:

```
suppressed_rules = ["cfg/address-starvation"]
```

Other rules still fire, and a global verdict is not hidden. This is a
scoped suppression, not a SHA-256 blocklist.

## Multi-family coverage

The family corpus was expanded from one fake installer to theZoo research
samples. Only PE files were scanned; nothing was executed. Sixty additional
Windows families were covered; the table shows the representative original
set plus the two signed boundary samples.

| Family | Score | Main static evidence |
|---|---:|---|
| BlackEnergy | 0.82 | W+X + entropy + few imports |
| CryptoLocker | 0.60 | entropy 7.97 |
| Duqu2 | 0.55 | 4 imports |
| Dyre | 0.55 | 5 imports |
| EquationDrug | 0.62 | entropy 7.76 + 4 imports |
| FancyBear | 0.52 | 5 imports, 23 KiB stub |
| WannaCry | 0.62 | entropy 8.0 + 4 imports |
| Petya | 0.60 | entropy 7.19 + 10 imports |
| Cerber | 0.56 | entropy 6.55 + 8 imports |
| TeslaCrypt | 0.62 | entropy 7.22 + 7 imports |
| Cryptowall | 0.56 | entropy 6.52 + 6 imports |
| PlugX | 0.58 | signed + 2 imports |
| Regin | 0.58 | W+X + 2 imports |
| Shamoon | 0.62 | entropy 7.68 + 6 imports |
| Kelihos | 0.55 | 1.9 MB + 12 imports |
| Rombertik | 0.54 | small + 6 imports |
| Destover-SonySigned | 0.58 | signed + 4 imports |
| Raccoon | 0.58 | 2 imports, small stub |

Together with `winmaster_inst.exe` (0.86), the 754-sample corpus contains
**150 real malicious families / 153 samples**. The detector flagged **152/153**
malicious samples (1 miss) and **0/601** benign PE files. The only miss is
`Melting`; `W32.CodeRed.Worm.C` is caught by the signed packed-container rule.

The additional 42 theZoo families include Artemis, Equation Group tooling,
KRBanker, Nivdort, Poweliks, Proteus, Hive, Jigsaw, Mamba, Petrwrap, Radamant,
Satana, Thanos, Vipasana, XData, YggGuru, Rustock, Bladabindi, Kovter,
Loadmoney, NSIS, Ransom.Hells, Shylock, Sinowal, Stabuniq, Waski.Upatre,
W32.Duni, Elkern, Hybris, Klez, MyDoom, Nimda and Swen. After the rule
consolidation the complete set is 66/66 flagged, including these 42.

The two signed samples are the useful boundary. PlugX is signed with 2
imports; Destover is Sony-signed with 4. The signed-import rule was widened
from 3 to 4 for Destover. A signed binary with a normal import table still
evades this fallback, which remains a documented limitation.

The families stopped in the loader after 6-235 instructions, which is why the
CFG signatures could not cover them. The worker now falls back to static PE
facts when the trace is below 1,000 instructions:

```
section entropy
W+X section count
import descriptor count
file size / overlay ratio
Authenticode certificate size
```

These are hybrid static facts, not API-name signatures. The signed
`aitstatic.exe` and `MRT.exe` initially caused two false positives (entropy
7.74/7.54); a signed PE (certificate size > 0) is now excluded from the static
packer rules. This is a trade-off: signed malware can evade the fallback.

## Mutation check

Five overlay mutations of the fake installer were generated with
`tools/mutate_pe.ps1` and scanned:

```
5/5 flagged
score 0.86
FNR 0/5 for this mutation set
```

Overlay mutations change file bytes/size but not control flow; this is a
robustness check, not an evasion corpus. It says the detector is not tied to a
hash or exact file length.

## Detection-as-code

The 22 atomic rules are not hardcoded in Rust. They live in
`crates/av-mwemu-worker/rules/cfg.json` and are embedded into the worker at
build time. Each rule carries:

```
id, version, status, severity, score, family, telemetry,
description, falsepositives, match[]
```

The evaluator only understands known numeric fields (`instructions`,
`conditional_branches`, `calls`, `returns`, `unique_addresses`, `density`,
`unique_density`) and operators (`>=`, `>`, `<=`, `<`, `==`). Unknown fields or
operators never match, and a schema test rejects duplicate ids, missing
`falsepositives`, unknown telemetry, empty match lists and invalid scores.

The 22 atomic rules and three correlation rules are now `status: test`.
`experimental -> test` required the per-rule negative fixture, the benign FPR
run and `docs/cfg-rule-fp.md`; this is recorded rather than implied.
Promotion to `stable` is deliberately withheld: 150 families and five overlay
mutations are still a corpus, not a production observation window.

The snapshot explorer (`--explore`) is separate. It is bounded by
`WENLE_MWEMU_EXPLORE_BUDGET` (default 64) and returns:

```
explored_paths
explored_edges
queued_paths
```

Large packed samples can spend the whole worker timeout in the loader, so the
volume/density rules are evaluated from the partial trace rather than waiting
for the explorer.

The explorer now gives a cheap coverage signal without an instruction hook: it
prefers a queued branch target whose RIP has not been resumed yet, reports
`explored_targets`, and remains bounded by `WENLE_MWEMU_EXPLORE_BUDGET`.
Measured hello x64 (budget 3): 3 paths, 8 edges, 2 distinct targets. Explore
mode deliberately does not pass `--api-mode simulate-success`; doing so stalled
in the loader before the first branch.

Normal and deep runs pass `--realistic-tick`, so `GetTickCount` advances at the
real Windows 64 Hz cadence instead of one millisecond per read.

## x64 deep pass

For an x64 sample whose first trace has fewer than 500 instructions, the worker
runs a second pass with `--ssdt --banzai` in a nested output directory. If the
second trace is deeper, its summary is promoted to the outer result. The deep
pass disables the `-L` log because `--ssdt` can write hundreds of megabytes in
seconds; trace/events remain enabled.

Measured fixture:

```
hello_win_x64.exe
first pass   438 instructions
deep pass  14,077 instructions
```

The 754-sample regression is 601 benign PE / 153 malicious samples, 0 FP /
1 FN.

The engine's `--ssdt` is x64-only; 32-bit families cannot use this deep pass and
continue through the PE static fallback. The deep pass is a coverage
improvement, not full unpacking: it still relies on the engine reaching the
unpacked code within the timeout.

## P1 memory facts

Normal runs enable `-m` and parse `mem_trace` writes:

```
memory_writes
code_writes    writes whose section name contains .text/code
```

Two rules consume them:

```
mem/code-write       code_writes >= 2, instructions >= 500   0.60
mem/self-modifying   code_writes >= 5, memory_writes >= 20    0.66
```

The 754-sample corpus is 601 benign PE / 153 malicious, 0 FP / 1 FN. In the
current public corpus the memory rules are mostly silent; they are a hook for
packed/self-modifying samples, not a replacement for unpacking.

## P2 syscall facts

The x64 deep pass now writes `syscalls.jsonl` through `--syscall_json`. The
worker counts object operations by syscall name:

```
syscall_file
syscall_registry
syscall_process
syscall_memory
syscall_write_memory
```

`sys/process-memory-chain` requires a process syscall plus a write-memory
syscall (`NtWriteVirtualMemory` / `NtMapViewOfSection`), not merely
`NtProtectVirtualMemory`. The first version used `syscall_memory` and
immediately false-positived on the benign `hello_win_x64.exe` fixture; the
write-memory distinction fixes that.

Measured hello x64 deep pass:

```
28 syscalls
process 1, memory 7, write_memory 0
score 0.40 (anti-analysis), not the chain rule
```

PE32 `--banzai` does not traverse the Windows syscall gateway, so 32-bit
samples still rely on event-derived objects/static fallback. This is a P2
limitation, not a completed syscall surface.

Deep promotion is score-aware: a deeper trace only replaces the original result
when its score is at least as high. This fixed a Destover regression where the
deep trace hid the signed-import finding.

## Corpus

| Label | Count | Source |
|---|---:|---|
| benign PE files | 601 | 14 original benign files plus 586 unique System32 PE/DLL files; the harness scans EXE and DLL |
| malicious families | 150 | 18 `families`, 42 `families2`, 34 theZoo families, 55 Endermanch/MalwareDatabase families, plus `winmaster_inst.exe` |
| malicious mutations | 5 | overlay mutations of `winmaster_inst.exe` |

The malicious samples are **not** in this repository. Do not commit them.

## Results

```
benign PE       601
malicious       153   (150 families + 5 mutations, 2 overlaps)
false_positives   0
false_negatives   1
fpr            0.0000
fnr            0.0065
```

The only miss is `Melting`; `W32.CodeRed.Worm.C` is now caught by the signed packed-container rule.
The families are public research samples; all were scanned statically or in the
emulator, none were executed on the host.

Wilson 95% intervals on this run:

```
FNR 1/153 -> approximately 0.000 .. 0.036
FPR 0/601 -> approximately 0.000 .. 0.006
```

The benign corpus now covers EXE and DLL and rules out the earlier 20% upper
bound. There is still no family-disjoint/temporal hold-out.

Microsoft-signed binaries (including catalog signatures) are suppressed via
`Get-AuthenticodeSignature` with a `Microsoft` signer check. This is a trust
policy, not a claim that every Microsoft-signed binary is benign.

Representative rows:

| label | name | instructions | branches | score | findings |
|---|---|---:|---:|---:|---|
| benign | `notepad.exe` | 1,693 | 22 | 0.25 | environment_probe |
| benign | `sppsvc.exe` | 85,969 | 14,321 | 0.00 | |
| benign | `vulkaninfo.exe` | 69,966 | 12,185 | 0.00 | |
| malicious | `winmaster_inst.exe` | 85,048 | 25,193 | 0.78 | cfg_volume; cfg_branch_density; cfg_call_starvation; cfg_address_starvation; cfg_return_starvation |

The first large-benign run produced three false positives (`sppsvc.exe`,
`vulkaninfo.exe`, `vulkaninfo-1-999-0-0-0.exe`). Their branch density is
0.166-0.174, below the final 0.22 threshold. The threshold was raised and the
full corpus was rerun; the table above is the rerun.

`notepad.exe` scores 0.25 from the existing API environment-probe family. It is
below the 0.5 flag threshold in this benchmark; the API finding is not hidden.

## Reproduce

```powershell
.\tools\cfg_corpus.ps1 `
  -Root C:\ProgramData\WenleAV\sandbox\cfg-corpus `
  -Worker C:\WenleAV\wenle-mwemu.exe `
  -Seconds 30
```

Unit tests:

```powershell
cargo test -p av-mwemu-worker
```

Fourteen tests cover the five CFG rule families, the large-benign density
boundary, a short clean run, an unavailable trace, schema/metadata validation,
unknown fields/operators, correlation metadata, per-rule allowlist scoping, the
static fallback, signed-binary exclusion, the h2testw/CryptoLocker entropy
boundary, memory code-write rules, event-derived object facts and the
process+write-memory syscall chain.

## P4 anti-emulation additions

- `GetTickCount`/`GetTickCount64` use the real 64 Hz cadence with
  `--realistic-tick`.
- `RDTSC`/`RDTSCP` return a deterministic virtual TSC with a plausible boot
  base and a fixed cycles-per-instruction ratio instead of the host wall clock.
- CPUID leaf `0x40000000` returns zero (no hypervisor vendor) instead of
  stopping execution on the anti-VM probe.

These are environment-realism improvements, not a complete anti-VM/anti-debug
implementation.

Engine unit tests:

```
cargo test -p libmwemu virtual_tsc
cargo test -p libmwemu hypervisor_leaf
```

On this host the test binary cannot be started from `target/debug/deps` (Windows
error 1450); `tools/run_engine_tests.ps1` builds with `--no-run`, copies the
binary to `C:\WenleAV`, and runs both filters there. Both pass.

## Held-out check

After the rule set was frozen, 50 new families were fetched into separate
`holdout`/`holdout2` directories (MalwareDatabase + jatardine) and scanned
without tuning:

```
holdout        50
flagged        45
missed          5
holdout FNR   0.10
```

The five misses are FakeActivation, RegistrySmart, Email-Worm.Win32.Duksten,
Email-Worm.Win32.Magistr and Spark. They were recorded and left untuned so the
split stays honest.

## Limitations

- The 150 families are public, mostly older, and equal-weighted. They are not a
  prevalence sample and do not include API-obfuscated mutants beyond the five
  overlay mutations.
- `winmaster_inst.exe` is 61 MiB; many runs hit the worker timeout. The detector
  is explicitly allowed to decide from a partial trace, which is why the
  instruction and branch counts are lower than a full run.
- Signed malware with a normal import table can evade the static fallback; the
  signed-import rule only covers tiny import tables.
- The snapshot explorer is bounded and does not merge state or roll back
  external side effects.
- No number here is a production FPR/FNR claim; this is a regression baseline
  with 601 benign PE files and 153 malicious samples.


