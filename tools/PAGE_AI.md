# Page-behaviour AI prototype

Status: **prototype only; not integrated and not production-calibrated.**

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

## Leave-one-URL-out result

| Model | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Logistic regression | 0.789 | 0.500 | 0.250 | 0.333 |
| CART depth 3 | 0.526 | 0.000 | 0.000 | 0.000 |

Confusion matrix for logistic: `tp=1, tn=14, fp=1, fn=3`.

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
