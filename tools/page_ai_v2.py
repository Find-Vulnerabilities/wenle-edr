#!/usr/bin/env python3
"""Page-model v2 over the generated family corpus.

Evaluation is grouped:
- leave-one-malicious-family-out (unknown-family recall),
- grouped random train/test over URL groups (normal FP and overall FNR).

The corpus is synthetic. These numbers validate the pipeline and the
held-out-family idea, not real-world page accuracy.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

import numpy as np

from page_ai import (
    FEATURES,
    fit_logistic,
    metrics,
    predict,
    standardize,
    tree_fit,
    tree_predict,
    vector,
)

ROOT = Path(__file__).resolve().parent.parent
LOG = Path(r"C:\Users\Public\wenle-webguard\bridge.log")
MANIFEST = ROOT / "browser" / "test-web" / "page-ai" / "corpus" / "manifest.json"
OUT = Path(__file__).with_name("page-ai-model-v2.json")
DATA = Path(__file__).with_name("page-ai-dataset-v2.jsonl")


def family_map() -> dict[str, str]:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return {row["path"]: row["family"] for row in manifest}


def family_for(url: str, families: dict[str, str]) -> str:
    name = url.rsplit("/", 1)[-1]
    if name in families:
        return families[name]
    if "page-ai" in url:
        return "local-fixture"
    return "normal-site"


def load() -> tuple[np.ndarray, np.ndarray, list[str], list[str]]:
    families = family_map()
    grouped: dict[str, list[list[float]]] = {}
    labels: dict[str, int] = {}
    group_family: dict[str, str] = {}
    for line in LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = row.get("url")
        if not url:
            continue
        grouped.setdefault(url, []).append(vector(row))
        name = url.rsplit("/", 1)[-1].lower()
        if "page-ai" in url:
            labels[url] = 0 if name.startswith("benign-") else 1
        elif name in {
            "popup-live.html",
            "malicious.html",
            "unknown-clipboard.html",
            "unknown-websocket.html",
            "unknown-fetch.html",
        }:
            labels[url] = 1
        else:
            labels[url] = 0
        group_family[url] = family_for(url, families)
    urls = sorted(grouped)
    X = np.array([np.median(np.array(grouped[url]), axis=0) for url in urls])
    y = np.array([labels[url] for url in urls])
    return X, y, urls, [group_family[url] for url in urls]


def fit_tree_with_depth(X: np.ndarray, y: np.ndarray, depth: int) -> dict:
    from page_ai import tree_build

    positive = max(float(y.sum()), 1.0)
    negative = max(float(len(y) - y.sum()), 1.0)
    weights = np.where(y > 0.5, negative / positive, 1.0)
    return tree_build(X, y, weights, 0, depth)


def main() -> None:
    X, y, urls, families = load()
    if len(set(y.tolist())) < 2:
        raise SystemExit("need both labels")

    # Per-URL dataset for inspection.
    rows = []
    for url, label, family, row in zip(urls, y, families, X.tolist()):
        rows.append({"url": url, "label": int(label), "family": family, **dict(zip(FEATURES, row))})
    DATA.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")

    malicious_families = sorted({family for family, label in zip(families, y) if label == 1})
    family_recall: dict[str, dict] = {}
    for family in malicious_families:
        test = np.array([f == family for f in families])
        train = ~test
        if y[train].sum() == 0 or y[test].sum() == 0:
            continue
        mean, scale = standardize(X[train])
        w, b = fit_logistic(X[train], y[train], mean, scale)
        pred = predict(X[test], mean, scale, w, b)
        family_recall[family] = metrics(y[test], pred)

    # Fixed grouped 80/20 split, stratified by label where possible. Run a
    # handful of seeds and report the mean, not a single lucky split.
    random.seed(7)
    split_results = []
    for seed in range(5):
        rng = random.Random(seed)
        by_label: dict[int, list[int]] = {0: [], 1: []}
        for index, label in enumerate(y):
            by_label[int(label)].append(index)
        train_indices = []
        test_indices = []
        for label, indices in by_label.items():
            rng.shuffle(indices)
            cut = max(1, int(len(indices) * 0.8))
            train_indices.extend(indices[:cut])
            test_indices.extend(indices[cut:])
        train = np.array(sorted(train_indices))
        test = np.array(sorted(test_indices))
        mean, scale = standardize(X[train])
        w, b = fit_logistic(X[train], y[train], mean, scale)
        pred = predict(X[test], mean, scale, w, b)
        split_results.append(metrics(y[test], pred))

    mean_metrics = {
        key: float(np.mean([result[key] for result in split_results]))
        for key in ("accuracy", "precision", "recall", "f1")
    }
    total_fp = sum(result["fp"] for result in split_results)
    total_fn = sum(result["fn"] for result in split_results)
    total_negative = sum(result["tn"] + result["fp"] for result in split_results)
    total_positive = sum(result["tp"] + result["fn"] for result in split_results)
    grouped = {
        **mean_metrics,
        "fpr": total_fp / total_negative if total_negative else 0.0,
        "fnr": total_fn / total_positive if total_positive else 0.0,
    }

    tree = fit_tree_with_depth(X, y, 4)
    artifact = {
        "kind": "page-behaviour-corpus-v2",
        "features": FEATURES,
        "tree": tree,
        "groups": len(urls),
        "malicious_groups": int(y.sum()),
        "normal_groups": int((y == 0).sum()),
        "family_holdout_recall": family_recall,
        "grouped_split": grouped,
        "note": "Synthetic family corpus; held-out-family and grouped-split metrics validate the pipeline, not real-world accuracy.",
    }
    OUT.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(json.dumps({
        "groups": len(urls),
        "malicious_groups": int(y.sum()),
        "families": {family: family_recall[family] for family in family_recall},
        "grouped_split": grouped,
    }, indent=2))
    print(f"model={OUT}")
    print(f"dataset={DATA}")


if __name__ == "__main__":
    main()
