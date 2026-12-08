#!/usr/bin/env python3
"""Policy prototype: AI may convict, Authenticode may downgrade to report.

This script does not invent a certificate. `trusted_download` is an explicit
input that a future download path must fill from av-authenticode verification.
Hard rules are never downgraded or suppressed.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from page_ai import metrics
from page_ai_v2 import load
from page_ai_v3 import hard_signal
from page_ai_v5 import novelty_scores

OUT = Path(__file__).with_name("page-policy-v1.json")


def main() -> None:
    X, y, urls, families = load()
    benign = X[y == 0]
    novelty, _ = novelty_scores(X, benign)
    ai_malicious = novelty >= 1.0
    hard = hard_signal(X)

    # Policy simulation: only synthetic benign-download fixtures are treated as
    # Authenticode-verified downloads. This is an input to the policy, not a
    # claim that those pages were actually signed.
    trusted_download = np.array(
        ["benign-download" in family or "auto-hidden" in family for family in families]
    )

    warning = hard | (ai_malicious & ~trusted_download)
    report = ai_malicious & trusted_download & ~hard
    clean = ~warning & ~report

    # The report is not a malicious warning: it is counted separately.
    metrics_warning = metrics(y, warning)
    result = {
        "groups": len(urls),
        "malicious": int(y.sum()),
        "benign": int((y == 0).sum()),
        "policy": {
            "warning": int(warning.sum()),
            "report": int(report.sum()),
            "clean": int(clean.sum()),
        },
        "warning_metrics": metrics_warning,
        "ai_only_metrics": metrics(y, ai_malicious),
        "hard_metrics": metrics(y, hard),
        "trusted_download_fixtures": [
            url for url, trusted in zip(urls, trusted_download) if trusted
        ],
        "rule": "hard -> warning; AI -> warning unless trusted_download -> report; certificate never convicts",
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    print(f"policy={OUT}")


if __name__ == "__main__":
    main()
