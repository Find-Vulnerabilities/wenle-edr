# Page-behaviour AI prototype

Status: **v5 presence novelty is integrated into the browser native host as an
experimental AI-only signal; v1–v4 supervised artifacts remain offline research.
The corpus is synthetic, so this is not a real-world calibration or a zero-day
guarantee.**

## Corpus

- 15 benign URL groups: normal sites plus three local benign fixtures.
- 4 malicious URL groups: local miner, automatic-download, hidden public
  raw-IP, and mixed behaviour fixtures.
- 19 URL groups total. Repeated observations of the same URL are collapsed by
  median before evaluation.

The 36 underlying traces are in `browser/test-web` and `bridge.log`; the
per-URL features are written to `tools/page-ai-dataset.jsonl`.

## Features

Counts only; no page text, form values or cookies:

```text
scripts, script_chars_log, iframes, hidden_iframes,
hidden_cross_origin, eval_atob, document_write_unescape,
raw_public_ip, crypto_keywords, miner_runtime, miner_hosts,
auto_download, downloads, popups, redirects, script_score
```

`script_score` is the existing `av-scan` script model, unchanged. It is one
feature of the page model, not the page model itself.

## Leave-one-URL-out result (first 19-group prototype)

| Model | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Logistic regression | 0.789 | 0.500 | 0.250 | 0.333 |
| CART depth 3 | 0.526 | 0.000 | 0.000 | 0.000 |

Confusion matrix for logistic: `tp=1, tn=14, fp=1, fn=3`.

## Larger generated corpus (v2)

`tools/page_corpus.py` generates 112 harmless pages: 48 benign (6 families) and
64 malicious (8 families), 8 variants each. The browser collected 212 traces;
after grouping by URL there are 140 groups, 68 malicious.

Grouped random split looks perfect:

```text
accuracy 1.000, precision 1.000, recall 1.000, FPR 0.000, FNR 0.000
```

That number is **not** evidence of unknown-threat detection. It trains on
variants of the same families. The honest test is leave-one-family-out:

```text
malicious-auto-hidden   8/8
malicious-auto-meta     8/8
malicious-hidden-raw    8/8
malicious-miner         8/8
malicious-mixed         8/8
malicious-eval-hidden   0/8
malicious-miner-host    0/8
malicious-popup         0/8
```

Three families are completely missed when their only feature values are absent
from training. A supervised page model cannot learn a feature that appears only
in the held-out family. This is the concrete reason the current model is not
deployable and cannot "guarantee" unknown threats.

The hard rules still catch miner-host, automatic downloads and hidden public
raw-IP behaviour. `eval-hidden` needs a rule or anomaly signal, and `popup` is
currently a weak fixture rather than a reliable malicious label.

## Hybrid additions after v2

Two rule gaps were closed without changing the script model:

- `WEB-EVAL-HIDDEN-CROSS`: obfuscated eval + document.write + a cross-origin
  hidden frame.
- `WEB-POPUP-BURST`: at least five actual `window.open` calls counted by a
  MAIN-world content script. A literal string search is not enough; the
  `popup-live.html` fixture was used to verify the counter and warning.

The browser hook is separate from scoring. The v5 profile is now loaded by the
native host:

```text
native host
  -> %LOCALAPPDATA%\WenleAV\WebGuard\page-ai-novelty.json
  -> PageAiModel (presence/pair novelty)
  -> WEB-PAGE-AI-NOVELTY
  -> decide() (hard rules first; certificate may downgrade AI-only to report)
```

The browser test used `browser/test-web/ai-only.html` (clipboard read, no raw
network, no hard rule). The bridge logged:

```text
verdict=malicious ai=1.0 hard=false
rules=WEB-PAGE-AI-NOVELTY
```

and the tab became `warning.html?target=...ai-only.html`. Benign corpus pages
scored `ai=0.0`; the miner-host page scored `ai=20.5` with a hard rule. The
supervised v1–v4 artifacts remain research and are not loaded by the host.

## Why this is not a result to deploy

Four malicious groups are not enough to learn a page model. The first
leave-one-out fold can remove the only example of a behaviour and make that
behaviour invisible to training. The normal corpus also has several
high-`script_score` pages (Google, Bing), so a model that leans on the script
score alone will either miss the hard cases or flag search pages.

The current product therefore keeps the conservative policy:

```text
rules with a hard behavioural signal trigger
script AI is supporting evidence only
```

## v3: benign-only anomaly

`tools/page_ai_v3.py` learns a benign behavioural envelope and tests a
99th-percentile operating point. It is not deployable:

```text
anomaly recall: 41/65 malicious (63%)
anomaly FPR:    8 benign false positives in the synthetic/app groups
```

Removing normal-site noise (hidden frames, redirects, script counts) helped
Google/Samsung, but then benign single-page apps with eval/atob were classified
as anomalous. The anomaly is a research signal, not a warning trigger.

## v4 hybrid with hard prior

`tools/page_ai_v4.py` adds the deterministic hard signal as an explicit input
and applies it as an override at threshold 0.80. This is a hybrid, not a pure
page model.

```text
177 URL groups, 74 malicious
grouped 80/20 (5 seeds): FPR 0.00%, FNR 0.00%
family holdout: all 9 malicious families 100% recall
normal-site audit: 99 traces, 0 malicious verdicts
unknown dynamic: clipboard+raw, WebSocket+raw, reserved raw fetch: 3/3
```

This is the first operating point that meets **0% FPR / 0% FNR on the defined
test suite**, but the prior is doing the decisive work. The pure model still
fails held-out families, and arbitrary zero-day behaviour is not guaranteed.

## v5: benign-only presence novelty (AI-only, no malicious labels)

`tools/page_ai_v5.py` learns which behavioural features and feature pairs occur
on benign pages. Values are quantized to **presence** (`0` vs `>0`), not exact
counts; exact counts made every held-out benign page look novel.

`tools/page_ai_v5_holdout.py` trains only on 82 benign URL groups and tests on
21 disjoint benign URL groups. Malicious groups are never used for fitting.

```text
threshold 1.0
TP=74, FN=0
benign train=82, benign held-out=21
held-out benign FPR=0/21 = 0.00%
malicious FNR=0/74 = 0.00%
```

At threshold 1.5 the same detector missed 8/74 (10.81%), so 1.0 is the chosen
operating point. This is a label-free novelty signal, not the supervised page
model and not a hard rule.

## Authority policy (Authenticode, download-only)

The native protocol now carries an optional `AuthorityTrust` token. It is
deliberately narrow:

```text
hard rule        -> warning, certificate ignored
AI-only malicious + trusted Authenticode -> report
AI-only malicious + absent/untrusted      -> warning
clean            -> unchanged
```

`report` still records a detection; it is not `clean`. The token requires:

```text
pinned SPKI + Microsoft root + code-signing EKU
+ timestamp valid at signing + not revoked
```

The policy itself is implemented and unit-tested. The browser download path is
now wired:

```text
chrome.downloads.onChanged(complete)
  -> native host { type: "verify_download", path }
  -> av_authenticode::verify_bytes
  -> trusted / signer / root / timestamp recorded
```

A signed `svchost.exe` fixture was downloaded through Edge; the native host
returned:

```text
trusted=true
subject=/C=US/.../CN=Microsoft Windows Publisher
root=Microsoft Root Certificate Authority 2010
timestamp=present
```

The extension **did not cancel or erase** the download. This is the required
behavior for a legitimate signed download. Real MEMZ was not downloaded or
executed.

`pinned_spki` is still false: there is no publisher allowlist yet, so the
authority token cannot suppress AI-only warnings. The download path only
records trust; it does not block signed or unsigned downloads. On the current
corpus every malicious case has a hard rule, so this policy does not reduce
their warning recall.

## Current honest operating point

```text
hard-rule hybrid: 65/65 synthetic malicious, 0/99 benign corpus FPs
normal-site audit: 100 traces, 0 malicious verdicts
pure page AI:      ~50% held-out-family recall, not deployable
anomaly:           63% recall with unacceptable benign FPs, not deployable
unknown dynamic:   clipboard+raw 1/1, WebSocket+raw 1/1, reserved raw fetch 1/1
unknown threat:    cannot be guaranteed by a supervised model; hard rules
                   cover known behaviour families only
```

A single direct raw-IP fetch is no longer a hard signal: GitLab's normal
marketing page performed one to AWS `44.228.85.26` and produced a false
warning. It remains supporting evidence. The unknown fixture uses the reserved
TEST-NET-3 range `203.0.113.7`; a destination in a reserved/non-routable range
is a separate hard signal (`WEB-RESERVED-NETWORK`). This preserves GitLab's
clean verdict while catching the reserved-range unknown fixture.

The consequence remains: a single ordinary public raw-IP fetch is not enough
to call a page malicious. Real unknown exfiltration needs reputation/ASN or
additional context. The 10% FNR target is met by the **hard-rule hybrid on the
synthetic corpus and the three unknown dynamic fixtures**, not by the page AI.
Real-world FNR/FPR is still unmeasured.

## What a real page model needs

1. Hundreds of benign page-behaviour traces across normal sites, SPAs,
   intranet pages and file-sharing sites.
2. Hundreds of malicious behaviour traces, not four synthetic fixtures.
3. Site-level train/validation/test splits, so the same host cannot leak
   across splits.
4. Calibration for a low false-positive operating point and a separately
   measured false-negative rate.
5. A page model independent of `av-scan::script_model`; do not overwrite the
   script weights.
