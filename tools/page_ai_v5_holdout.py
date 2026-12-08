#!/usr/bin/env python3
"""Held-out-benign evaluation for the combination novelty detector."""

from __future__ import annotations

import json
import random
from pathlib import Path

import numpy as np

from page_ai import metrics
from page_ai_v2 import load
from page_ai_v5 import novelty_scores

OUT = Path(__file__).with_name("page-ai-novelty-v5-holdout.json")


def main() -> None:
    X, y, urls, families = load()
    benign_indices = [i for i, label in enumerate(y) if label == 0]
    rng = random.Random(13)
    rng.shuffle(benign_indices)
    cut = int(len(benign_indices) * 0.8)
    train_benign = np.array(sorted(benign_indices[:cut]))
    test_benign = np.array(sorted(benign_indices[cut:]))
    train_x = X[train_benign]

    scores, _ = novelty_scores(X, train_x)
    operating = {}
    for threshold in (1.0, 1.5, 2.0, 2.5, 3.0):
        pred = scores >= threshold
        result = metrics(y, pred)
        benign_test_fpr = float(pred[test_benign].mean())
        operating[str(threshold)] = {
            "threshold": threshold,
            "malicious": result,
            "heldout_benign_fpr": benign_test_fpr,
            "heldout_benign_n": len(test_benign),
        }

    chosen = operating["1.0"]
    artifact = {
        "kind": "benign-only-combination-novelty-holdout",
        "train_benign": len(train_benign),
        "test_benign": len(test_benign),
        "malicious": int(y.sum()),
        "chosen": chosen,
        "operating_points": operating,
        "note": "Benign train/test are URL-group disjoint; malicious rows are all unseen families.",
    }
    OUT.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(json.dumps({
        "train_benign": len(train_benign),
        "test_benign": len(test_benign),
        "malicious": int(y.sum()),
        "operating_points": operating,
    }, indent=2))
    print(f"model={OUT}")


if __name__ == "__main__":
    main()
