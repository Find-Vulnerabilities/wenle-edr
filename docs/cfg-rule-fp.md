# CFG rule false-positive record

This file is the per-rule history that `status: test` requires. A rule is not
promoted because its threshold looks reasonable; it is promoted because a
measured benign sample hit it and the rule was changed or scoped.

## Observed false positives

| Rule | Version | Sample | Score | Cause | Resolution |
|---|---|---:|---:|---|---|
| `cfg/volume` | 1 | `sppsvc.exe` | 0.78 | 85,969 instructions / 14,321 branches; volume alone matched | density guard `>= 0.22`; sppsvc density is 0.166 |
| `cfg/volume` | 1 | `vulkaninfo.exe` | 0.78 | 69,966 instructions / 12,185 branches; volume alone matched | same density guard |
| `cfg/volume` | 1 | `vulkaninfo-1-999-0-0-0.exe` | 0.78 | same binary, different name | same density guard |
| `pe/high-entropy` | 1 | `aitstatic.exe` | 0.62 | Microsoft-signed, entropy 7.74 | signed PE (`certificate_size > 0`) excluded from static rules |
| `pe/high-entropy` | 1 | `MRT.exe` | 0.60 | Microsoft-signed, entropy 7.54 | same signed-PE exclusion |
| `pe/signed-import-starved` | 1 | `vulkaninfo.exe`, `vulkaninfo-1-999-0-0-0.exe` | 0.58 | signed, 2 imports, but 26k-instruction trace | rule now requires `instructions <= 3000` (loader-stopped only) |
| `pe/mid-entropy` | 2 | `h2testw.exe` | 0.56 | merged rule accepted imports <= 15 at entropy 6.59 | split: `pe/mid-entropy` imports <= 10; `pe/mid-entropy-15` imports 11-15 and entropy >= 6.6 |

After the guard, the 15-sample benign corpus is 0/15 flagged. The
`vulkaninfo.exe` name is also present in the `cfg/address-starvation`
allowlist as a scoped example; the guard is the primary fix, not the
allowlist.

## Rule state

```
cfg/volume             test   (was experimental)
cfg/branch-density     test
cfg/call-starvation    test
cfg/address-starvation test
cfg/return-starvation  test
pe/wx-entropy          test
pe/high-entropy        test
pe/mid-entropy         test
pe/mid-entropy-15      test
pe/import-starvation   test
pe/tiny-import-starvation test
pe/small-mid-entropy   test
pe/signed-import-starved test
pe/signed-high-entropy test
corr/cfg-volume-address-starvation test
corr/cfg-volume-call-star          test
corr/pe-wx-entropy                 test
```

`stable` is deliberately not claimed. The corpus now has 15 benign files and
61 malicious families (66 samples with mutations), but it is still a static
corpus: no observation window, no API-obfuscated mutants beyond the overlay
mutations, and no representative prevalence sample.

## Allowlist policy

Allowlists are per rule and by sample name, never by SHA-256. A name match
suppresses only that rule and is reported in `suppressed_rules`; it does not
hide the other findings or change the global verdict. Production deployments
should replace name allowlists with signer/path scope once signer telemetry is
available.
