# Detection evaluation method

The detector is not declared "good" because all samples happened to be flagged.
The unit of evidence is a family/split-aware manifest with confidence
intervals.

## Manifest

`tools/detection_eval.ps1` requires:

```
path      sample path (absolute or relative)
label     benign | malicious
family    independent family name
split     train | test
```

Mutations reuse their parent family. A mutation is not a new independent
family for any statistic.

## Metrics

A sample is flagged when the worker summary score is at or above the threshold
(default 0.5).

```
FPR = FP / (FP + TN)
FNR = FN / (FN + TP)
```

Both are reported with Wilson 95% intervals. A zero miss in n trials does not
mean zero; for n=15 the upper bound is still 20%, for n=66 it is about 4.5%.

## Why this matters

```
FNR 0/66  -> upper bound ~4.5%
FPR 0/15  -> upper bound ~20.4%
```

The current malicious corpus supports a narrow FNR statement for this corpus.
It does not support a narrow FPR claim; hundreds of benign files are required.

## Scope

This detector covers:

```
Windows PE
packed/loader/ransomware/banker/RAT/rootkit/worm behaviors
static structure + CFG when the emulator can run
```

It does not cover:

```
scripts, Office macros, fileless/LOLBin, cloud/identity
kernel drivers as an execution target
signed malware with a normal import table and no CFG signal
```

Those require separate telemetry and separate evaluation. Reporting one FPR/FNR
across them would be misleading.

## Evaluation command

```powershell
.\tools\detection_eval.ps1 `
  -Manifest .\corpus-manifest.csv `
  -Worker C:\WenleAV\wenle-mwemu.exe `
  -Seconds 5 `
  -OutDir .\eval-out
```

Outputs:

```
eval-out\eval-results.csv
eval-out\eval-summary.json
```

The CSV has the score, findings, mode (`audit`/`enforce`), timeout and split for
each sample, so a failure can be traced to a family and a rule.

## Promotion gate

```
experimental -> test
  positive + negative fixture
  schema/metadata validation
  at least one benign FP run

test -> stable
  family-disjoint test split
  FNR upper bound below the target
  FPR measured on hundreds of benign samples
  no rule-level FP open
```

The rules are `test`; `stable` is withheld until the benign side is large
enough. This is intentional.
