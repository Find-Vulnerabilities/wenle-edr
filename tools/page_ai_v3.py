#!/usr/bin/env python3
"""Benign-only page anomaly detector and hybrid evaluation.

The supervised page model learned only the families present in training and
failed on held-out families. This script learns only benign behaviour, then
measures how often each malicious family is unlike the benign envelope. It also
reports a hybrid that combines a benign anomaly with the deterministic hard
signals.

All numbers are for the synthetic family corpus; they are not a real-world
guarantee.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from page_ai import metrics
from page_ai_v2 import load

OUT = Path(__file__).with_name("page-ai-anomaly-v3.json")


def robust_scores(X: np.ndarray, benign: np.ndarray) -> np.ndarray:
    # Page size and script count are normal-site distributions; an anomaly
    # model dominated by them just flags Google and large SPAs. Only behavioural
    # columns participate.
    # hidden frames and redirects are normal on large sites (Samsung's
    # analytics frames, search redirects); only directly executable/mining/
    # auto-download/popup behaviour participates in novelty.
    behavioural = [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17]
    selected = benign[:, behavioural]
    median = np.median(selected, axis=0)
    mad = np.median(np.abs(selected - median), axis=0)
    scale = 1.4826 * mad
    scale[scale < 1e-6] = 1.0
    z = np.abs((X[:, behavioural] - median) / scale)
    # One unseen behavioural feature is enough; top three reduce noise.
    return np.sort(z, axis=1)[:, -3:].mean(axis=1)


def hard_signal(X: np.ndarray) -> np.ndarray:
    names = {
        "hidden_cross_origin": 4,
        "eval_atob": 5,
        "document_write_unescape": 6,
        "raw_public_ip": 7,
        "network_raw_ip": 8,
        "network_reserved_ip": 9,
        "websocket_connections": 10,
        "clipboard_reads": 11,
        "miner_runtime": 13,
        "miner_hosts": 14,
        "auto_download": 15,
        "popups": 17,
    }
    hx = X[:, names["hidden_cross_origin"]]
    raw = X[:, names["raw_public_ip"]]
    network = X[:, names["network_raw_ip"]]
    reserved = X[:, names["network_reserved_ip"]]
    websocket = X[:, names["websocket_connections"]]
    clipboard = X[:, names["clipboard_reads"]]
    eval_atob = X[:, names["eval_atob"]]
    document = X[:, names["document_write_unescape"]]
    miner = X[:, names["miner_runtime"]] > 0.5
    hosts = X[:, names["miner_hosts"]] > 0.5
    auto = X[:, names["auto_download"]] > 0.5
    popups = X[:, names["popups"]] >= 5
    return (
        miner
        | hosts
        | auto
        | (reserved > 0)
        | ((clipboard > 0) & (network > 0))
        | ((websocket > 0) & (network > 0))
        | ((hx > 0) & (raw > 0))
        | ((eval_atob > 0) & (document > 0) & (hx > 0))
        | popups
    )


def main() -> None:
    X, y, urls, families = load()
    benign = X[y == 0]
    scores = robust_scores(X, benign)
    benign_scores = scores[y == 0]

    operating = {}
    for percentile in (95, 99, 99.5):
        threshold = float(np.percentile(benign_scores, percentile))
        anomaly = scores >= threshold
        hybrid = anomaly | hard_signal(X)
        per_family = {}
        for family in sorted(set(families)):
            mask = np.array([f == family for f in families])
            if not mask.any():
                continue
            if y[mask].sum() > 0:
                per_family[family] = {
                    "n": int(mask.sum()),
                    "anomaly_recall": float(anomaly[mask].sum() / mask.sum()),
                    "hybrid_recall": float(hybrid[mask].sum() / mask.sum()),
                }
            else:
                per_family[family] = {
                    "n": int(mask.sum()),
                    "anomaly_fpr": float(anomaly[mask].sum() / mask.sum()),
                    "hybrid_fpr": float(hybrid[mask].sum() / mask.sum()),
                }
        operating[str(percentile)] = {
            "threshold": threshold,
            "anomaly": metrics(y, anomaly),
            "hybrid": metrics(y, hybrid),
            "families": per_family,
        }

    # Pick the 99th percentile as the operating point: ~1% benign FPR target.
    chosen = operating["99"]
    artifact = {
        "kind": "page-benign-anomaly-v3",
        "feature_count": int(X.shape[1]),
        "groups": len(urls),
        "malicious_groups": int(y.sum()),
        "chosen_percentile": 99,
        "threshold": chosen["threshold"],
        "anomaly": chosen["anomaly"],
        "hybrid": chosen["hybrid"],
        "operating_points": operating,
        "note": "Benign-only anomaly on synthetic family corpus; not a real-world guarantee.",
    }
    OUT.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(json.dumps({
        "groups": len(urls),
        "malicious": int(y.sum()),
        "chosen_threshold": chosen["threshold"],
        "anomaly": chosen["anomaly"],
        "hybrid": chosen["hybrid"],
        "per_family": chosen["families"],
    }, indent=2))
    print(f"model={OUT}")


if __name__ == "__main__":
    main()
