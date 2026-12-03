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

## Detection-as-code

The five rules are not hardcoded in Rust. They live in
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

`status` starts at `experimental`. Promotion to `test`/`stable` requires a
larger corpus and a per-rule false-positive record; the current one-malicious
sample is not enough.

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

## Corpus

| Label | Count | Source |
|---|---:|---|
| benign | 15 | Windows PE files, test fixtures, `h2testw` |
| malicious | 1 | `winmaster_inst.exe` (test-signed fake installer, VM) |

The malicious sample is **not** in this repository. It was exported from the
test environment only for this run. Do not commit it.

## Results

```
benign          15
malicious        1
false_positives   0
false_negatives   0
fpr            0.0000
fnr            0.0000
```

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

Four tests cover the volume rule, the large-benign density boundary, a short
clean run, and an unavailable trace.

## Limitations

- One malicious family is not enough to estimate FNR. A second family, packers,
  and API-obfuscated mutants are still required.
- The malware is 61 MiB; many runs hit the worker timeout. The detector is
  explicitly allowed to decide from a partial trace, which is why the
  instruction and branch counts are lower than a full run.
- The snapshot explorer is bounded and does not merge state or roll back
  external side effects.
- No number here is a production FPR/FNR claim; this is a regression baseline.
