#!/usr/bin/env python3
"""Train a small page-behaviour model from bridge.log traces.

This is a prototype only. The corpus is a handful of normal sites plus
synthetic local behaviour fixtures; the leave-one-URL-out numbers are a
pipeline check, not a real-world accuracy claim.

The model is deliberately separate from `av-scan::script_model`. The script
score is one input feature, not the page classifier.
"""

from __future__ import annotations

import json
import math
import statistics
from pathlib import Path

import numpy as np

LOG = Path(r"C:\Users\Public\wenle-webguard\bridge.log")
OUT = Path(__file__).with_name("page-ai-model.json")
DATA = Path(__file__).with_name("page-ai-dataset.jsonl")

FEATURES = [
    "scripts",
    "script_chars_log",
    "iframes",
    "hidden_iframes",
    "hidden_cross_origin",
    "eval_atob",
    "document_write_unescape",
    "raw_public_ip",
    "network_raw_ip",
    "network_reserved_ip",
    "websocket_connections",
    "clipboard_reads",
    "crypto_keywords",
    "miner_runtime",
    "miner_hosts",
    "auto_download",
    "downloads",
    "popups",
    "redirects",
    "script_score",
]


def label_for(url: str) -> int:
    if "/page-ai/" in url:
        name = url.rsplit("/", 1)[-1].lower()
        return 0 if name.startswith("benign-") else 1
    return 0


def vector(row: dict) -> list[float]:
    counts = row.get("counts") or {}
    return [
        float(counts.get("scripts", 0)),
        math.log1p(float(counts.get("script_chars", 0))),
        float(counts.get("iframes", 0)),
        float(counts.get("hidden_iframes", 0)),
        float(counts.get("hidden_cross_origin", 0)),
        float(counts.get("eval_atob", 0)),
        float(counts.get("document_write_unescape", 0)),
        float(counts.get("raw_ip", 0)),
        float(counts.get("network_raw_ip", 0)),
        float(counts.get("network_reserved_ip", 0)),
        float(counts.get("websocket_connections", 0)),
        float(counts.get("clipboard_reads", 0)),
        float(counts.get("crypto", 0)),
        1.0 if counts.get("miner_runtime") else 0.0,
        float(counts.get("miner_hosts", 0)),
        1.0 if counts.get("auto_download") else 0.0,
        float(counts.get("downloads", 0)),
        float(counts.get("popups", 0)),
        float(counts.get("redirects", 0)),
        float(row.get("script_score") or 0.0),
    ]


def load() -> tuple[np.ndarray, np.ndarray, list[str]]:
    groups: dict[str, list[list[float]]] = {}
    labels: dict[str, int] = {}
    if not LOG.exists():
        raise SystemExit(f"missing {LOG}")
    for line in LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = row.get("url")
        if not url:
            continue
        groups.setdefault(url, []).append(vector(row))
        labels[url] = label_for(url)
    # Collapse repeated observations for the same URL; a page that emits an
    # assessment before and after late scripts is still one page group.
    urls = sorted(groups)
    X = np.array([np.median(np.array(groups[url]), axis=0) for url in urls], dtype=np.float64)
    y = np.array([labels[url] for url in urls], dtype=np.float64)
    return X, y, urls


def standardize(train: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    mean = train.mean(axis=0)
    scale = train.std(axis=0)
    scale[scale < 1e-9] = 1.0
    return mean, scale


def fit_logistic(
    X: np.ndarray, y: np.ndarray, mean: np.ndarray, scale: np.ndarray
) -> tuple[np.ndarray, float]:
    Z = (X - mean) / scale
    w = np.zeros(Z.shape[1], dtype=np.float64)
    b = 0.0
    # Balance the tiny malicious set; the metric is recall-aware.
    positive = max(y.sum(), 1.0)
    negative = max(len(y) - y.sum(), 1.0)
    weights = np.where(y > 0.5, len(y) / (2.0 * positive), len(y) / (2.0 * negative))
    for _ in range(6000):
        logits = Z @ w + b
        pred = 1.0 / (1.0 + np.exp(-np.clip(logits, -40, 40)))
        error = (pred - y) * weights
        grad_w = Z.T @ error / len(y) + 1e-3 * w
        grad_b = float(error.mean())
        w -= 0.15 * grad_w
        b -= 0.15 * grad_b
    return w, b


def predict(
    X: np.ndarray,
    mean: np.ndarray,
    scale: np.ndarray,
    w: np.ndarray,
    b: float,
    threshold: float = 0.5,
) -> np.ndarray:
    return (1.0 / (1.0 + np.exp(-np.clip(((X - mean) / scale) @ w + b, -40, 40)))) >= threshold


def metrics(y: np.ndarray, pred: np.ndarray) -> dict:
    tp = int(((y == 1) & (pred == 1)).sum())
    tn = int(((y == 0) & (pred == 0)).sum())
    fp = int(((y == 0) & (pred == 1)).sum())
    fn = int(((y == 1) & (pred == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": (tp + tn) / len(y),
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def tree_build(
    X: np.ndarray, y: np.ndarray, weights: np.ndarray, depth: int = 0, max_depth: int = 3
) -> dict:
    positive = float(weights[y > 0.5].sum())
    total = float(weights.sum())
    probability = positive / total if total else 0.0
    if depth >= max_depth or len(y) < 4 or positive == 0.0 or positive == total:
        return {"leaf": True, "probability": probability, "positive": int(y.sum()), "count": len(y)}

    best = None
    for feature in range(X.shape[1]):
        values = np.unique(X[:, feature])
        if len(values) < 2:
            continue
        for threshold in (values[:-1] + values[1:]) / 2.0:
            left = X[:, feature] <= threshold
            right = ~left
            if left.sum() < 1 or right.sum() < 1:
                continue
            lw = float(weights[left].sum())
            rw = float(weights[right].sum())
            lp = float(weights[left & (y > 0.5)].sum()) / lw if lw else 0.0
            rp = float(weights[right & (y > 0.5)].sum()) / rw if rw else 0.0
            impurity = (lw / total) * 2 * lp * (1 - lp) + (rw / total) * 2 * rp * (1 - rp)
            if best is None or impurity < best[0]:
                best = (impurity, feature, threshold, left, right)
    if best is None:
        return {"leaf": True, "probability": probability, "positive": int(y.sum()), "count": len(y)}

    _, feature, threshold, left, right = best
    return {
        "leaf": False,
        "feature": int(feature),
        "threshold": float(threshold),
        "left": tree_build(X[left], y[left], weights[left], depth + 1, max_depth),
        "right": tree_build(X[right], y[right], weights[right], depth + 1, max_depth),
        "probability": probability,
        "positive": int(y.sum()),
        "count": len(y),
    }


def tree_predict(tree: dict, row: np.ndarray) -> int:
    node = tree
    while not node["leaf"]:
        node = node["left"] if row[node["feature"]] <= node["threshold"] else node["right"]
    return 1 if node["probability"] >= 0.5 else 0


def tree_fit(X: np.ndarray, y: np.ndarray) -> dict:
    positive = max(float(y.sum()), 1.0)
    negative = max(float(len(y) - y.sum()), 1.0)
    weights = np.where(y > 0.5, negative / positive, 1.0)
    return tree_build(X, y, weights)


def main() -> None:
    X, y, urls = load()
    if len(urls) < 4 or len(set(y.tolist())) < 2:
        raise SystemExit(f"not enough labelled groups: {len(urls)} URLs, {int(y.sum())} malicious")
    rows = [
        {"url": url, "label": int(label), **dict(zip(FEATURES, vector_row))}
        for url, label, vector_row in zip(urls, y, X.tolist())
    ]
    DATA.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")

    # Leave one URL group out. This prevents two snapshots of the same page
    # from appearing in both train and test.
    logistic_predictions = np.zeros_like(y)
    tree_predictions = np.zeros_like(y)
    for index in range(len(urls)):
        train = np.arange(len(urls)) != index
        mean, scale = standardize(X[train])
        w, b = fit_logistic(X[train], y[train], mean, scale)
        logistic_predictions[index] = predict(X[index : index + 1], mean, scale, w, b)[0]
        fold_tree = tree_fit(X[train], y[train])
        tree_predictions[index] = tree_predict(fold_tree, X[index])

    logistic_result = metrics(y, logistic_predictions)
    tree_result = metrics(y, tree_predictions)
    tree = tree_fit(X, y)
    artifact = {
        "kind": "page-behaviour-tree-prototype",
        "features": FEATURES,
        "tree": tree,
        "threshold": 0.5,
        "groups": len(urls),
        "malicious_groups": int(y.sum()),
        "leave_one_url_out": tree_result,
        "logistic_leave_one_url_out": logistic_result,
        "note": "Prototype only: corpus is normal sites plus synthetic behaviour fixtures; metrics are not a real-world claim.",
    }
    OUT.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(json.dumps({
        "groups": len(urls),
        "malicious_groups": int(y.sum()),
        "tree": tree_result,
        "logistic": logistic_result,
    }, indent=2))
    print(f"model={OUT}")
    print(f"dataset={DATA}")


if __name__ == "__main__":
    main()
