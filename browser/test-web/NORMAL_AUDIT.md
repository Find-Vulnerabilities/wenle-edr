# Normal-site false-positive audit

Date: 2026-12-07  
Browser: Microsoft Edge with the Wenle Web Guard extension  
Native host: `crates/av-web` (rules + the unchanged `av-scan` script model)

## Corpus

Twelve ordinary sites, each allowed to settle and assessed at least twice:

- Google Search (`q=github`)
- GitHub
- Wikipedia (`Computer security`)
- Stack Overflow
- Microsoft
- Bing Search (`q=github`)
- YouTube
- Reddit
- Amazon
- Cloudflare
- Python.org
- MDN Web Docs

## Result

| Metric | Value |
| --- | ---: |
| Assessments | 27 |
| `malicious` verdicts | **0** |
| Script-AI score >= 0.7979 | 4 |
| Script-AI score >= 0.99 | 2 |

The four high-AI assessments were Google Search and Bing Search. Their script
model scores reached 0.99–0.9999 because the script model is trained on
malicious scripts, not on large first-party page bundles. With the hard-signal
gate, none of them produced a warning.

## Interpretation

`script AI = 1.0` is **not sufficient** for a page warning. The model answers
"does this JavaScript look like a malicious script", not "is this page
performing a malicious behaviour". Used alone it would have warned on 4 of 27
normal page loads.

This is also the case for a future page model: it would need page-level
behaviour traces and a benign/malicious page corpus, not the existing script
model's weights. The script model remains a supporting signal, unchanged.

## What the rules now require

- A hard behavioural signal for any warning:
  - miner runtime constructor or known miner host,
  - automatic navigation to an executable (hidden frame or meta refresh),
  - cross-origin hidden frame plus a public raw-IP connection.
- Ordinary `<a href="...exe">` links are not drive-bys.
- Private/loopback IPs are not raw-IP behaviour.
- Miner keywords in documentation without runtime/host evidence are weak
  support only.
- Hidden frames and high AI scores alone stay clean.

## Limits

This is a sample, not a low-false-positive proof. A larger corpus of ordinary
sites, single-page applications and intranet pages is still needed before
treating the current thresholds as calibrated.
