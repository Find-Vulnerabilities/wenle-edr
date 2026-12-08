#!/usr/bin/env python3
"""Benign-only novelty detector for unseen page-behaviour combinations.

This is the AI signal that does not need malicious labels: it learns which
single feature values and which feature pairs occur on benign pages, then
scores unseen combinations. Rules and certificates are separate layers.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from page_ai import metrics
from page_ai_v2 import load

OUT = Path(__file__).with_name("page-ai-novelty-v5.json")


def value_key(value: float) -> int:
    # Presence, not exact count: normal sites vary in how many frames/scripts
    # they include. The behaviour is "observed vs not observed"; exact counts
    # made every held-out benign page look novel.
    return 1 if value > 0 else 0


def novelty_scores(X: np.ndarray, benign: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    n_features = X.shape[1]
    single_seen = [set() for _ in range(n_features)]
    pair_seen: dict[tuple[int, int], set[tuple[int, int]]] = {}
    for row in benign:
        keys = [value_key(value) for value in row]
        for index, key in enumerate(keys):
            single_seen[index].add(key)
        for left in range(n_features):
            for right in range(left + 1, n_features):
                pair_seen.setdefault((left, right), set()).add((keys[left], keys[right]))

    single = np.zeros(len(X), dtype=np.int32)
    pair = np.zeros(len(X), dtype=np.int32)
    for row_index, row in enumerate(X):
        keys = [value_key(value) for value in row]
        for index, key in enumerate(keys):
            if key not in single_seen[index]:
                single[row_index] += 1
        for left in range(n_features):
            for right in range(left + 1, n_features):
                if (keys[left], keys[right]) not in pair_seen[(left, right)]:
                    pair[row_index] += 1
    score = single.astype(np.float64) + 0.5 * pair.astype(np.float64)
    return score, np.stack([single, pair], axis=1)


def main() -> None:
    X, y, urls, families = load()
    benign = X[y == 0]
    score, raw = novelty_scores(X, benign)
    thresholds = {}
    for threshold in (1.0, 1.5, 2.0, 2.5, 3.0):
        pred = score >= threshold
        result = metrics(y, pred)
        per_family = {}
        for family in sorted(set(families)):
            mask = np.array([f == family for f in families])
            if not mask.any():
                continue
            per_family[family] = {
                "n": int(mask.sum()),
                "recall": float(pred[mask][y[mask] == 1].mean()) if y[mask].sum() else None,
                "fpr": float(pred[mask][y[mask] == 0].mean()) if (y[mask] == 0).sum() else None,
            }
        thresholds[str(threshold)] = {
            "metrics": result,
            "families": per_family,
        }
    chosen = thresholds["2.0"]
    artifact = {
        "kind": "benign-only-combination-novelty",
        "threshold": 2.0,
        "groups": len(urls),
        "malicious": int(y.sum()),
        "benign": int((y == 0).sum()),
        "chosen": chosen,
        "operating_points": thresholds,
        "note": "Novelty is label-free on benign pages; not a real-world guarantee.",
    }
    OUT.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(json.dumps({
        "groups": len(urls),
        "malicious": int(y.sum()),
        "benign": int((y == 0).sum()),
        "operating_points": {
            key: value["metrics"] for key, value in thresholds.items()
        },
        "chosen_families": chosen["families"],
    }, indent=2))
    print(f"model={OUT}")


if __name__ == "__main__":
    main()
