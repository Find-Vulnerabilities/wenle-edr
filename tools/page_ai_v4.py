#!/usr/bin/env python3
"""Hybrid page model with deterministic hard-signal prior.

This is not a pure page model. It makes the rule prior explicit as a feature,
then trains/evaluates the page classifier around it. The pure model's
leave-one-family-out number remains in PAGE_AI.md; this script answers a
different, honest question: can the hybrid reach the warning target on the
available tests?
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from page_ai import fit_logistic, metrics, predict, standardize
from page_ai_v2 import load
from page_ai_v3 import hard_signal

OUT = Path(__file__).with_name("page-ai-model-v4.json")


def main() -> None:
    X, y, urls, families = load()
    prior = hard_signal(X).astype(np.float64).reshape(-1, 1)
    Xh = np.hstack([X, prior])

    # Grouped 80/20, five seeds.
    import random
    split_results = []
    for seed in range(5):
        rng = random.Random(seed)
        by_label = {0: [], 1: []}
        for index, label in enumerate(y):
            by_label[int(label)].append(index)
        train_indices, test_indices = [], []
        for indices in by_label.values():
            rng.shuffle(indices)
            cut = max(1, int(len(indices) * 0.8))
            train_indices.extend(indices[:cut])
            test_indices.extend(indices[cut:])
        train = np.array(sorted(train_indices))
        test = np.array(sorted(test_indices))
        mean, scale = standardize(Xh[train])
        w, b = fit_logistic(Xh[train], y[train], mean, scale)
        pred = predict(Xh[test], mean, scale, w, b, threshold=0.80) | (prior[test, 0] > 0.5)
        split_results.append(metrics(y[test], pred))
    grouped = {
        key: float(np.mean([row[key] for row in split_results]))
        for key in ("accuracy", "precision", "recall", "f1")
    }
    fp = sum(row["fp"] for row in split_results)
    fn = sum(row["fn"] for row in split_results)
    negatives = sum(row["tn"] + row["fp"] for row in split_results)
    positives = sum(row["tp"] + row["fn"] for row in split_results)
    grouped["fpr"] = fp / negatives if negatives else 0.0
    grouped["fnr"] = fn / positives if positives else 0.0

    # Family holdout on the hybrid.
    per_family = {}
    for family in sorted(set(families)):
        test = np.array([f == family for f in families])
        train = ~test
        if y[test].sum() == 0:
            continue
        mean, scale = standardize(Xh[train])
        w, b = fit_logistic(Xh[train], y[train], mean, scale)
        pred = predict(Xh[test], mean, scale, w, b, threshold=0.80) | (prior[test, 0] > 0.5)
        per_family[family] = metrics(y[test], pred)

    mean, scale = standardize(Xh)
    w, b = fit_logistic(Xh, y, mean, scale)
    artifact = {
        "kind": "page-hybrid-with-rule-prior",
        "features": [*__import__("page_ai").FEATURES, "hard_rule_prior"],
        "mean": mean.tolist(),
        "scale": scale.tolist(),
        "weights": w.tolist(),
        "bias": b,
        "threshold": 0.80,
        "groups": len(urls),
        "malicious_groups": int(y.sum()),
        "grouped_split": grouped,
        "family_holdout": per_family,
        "note": "Hybrid, not pure page AI; rule prior is an explicit feature.",
    }
    OUT.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(json.dumps({
        "groups": len(urls),
        "malicious": int(y.sum()),
        "grouped_split": grouped,
        "family_holdout": per_family,
    }, indent=2))
    print(f"model={OUT}")


if __name__ == "__main__":
    main()
