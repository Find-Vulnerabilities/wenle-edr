#!/usr/bin/env python3
"""Export the v5 presence-novelty profile for the Rust browser host.

The Rust side computes presence (0/1), not exact counts. The profile contains
the benign single/pair combinations; a page with a combination not present in
the profile is novel. No malicious labels are used.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from page_ai import FEATURES
from page_ai_v5 import value_key

DATA = Path(__file__).with_name("page-ai-dataset-v2.jsonl")
EXTRA = Path(__file__).with_name("page-ai-benign-extra.jsonl")
OUT = Path(__file__).with_name("page-ai-novelty-runtime.json")


def main() -> None:
    rows = [
        json.loads(line)
        for line in DATA.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if EXTRA.exists():
        rows.extend(
            json.loads(line)
            for line in EXTRA.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    benign = np.array(
        [[float(row[name]) for name in FEATURES] for row in rows if int(row["label"]) == 0]
    )
    # Presence of scripts/iframes/redirects is ordinary page variance. Novelty
    # is scored only for behaviour that can be evidence of exfiltration or
    # execution, so a login page's A/B layout cannot convict it by itself.
    risk_indices = [9, 13, 14, 15, 17]
    pair_indices = [4, 7, 8, 9, 10, 11, 13, 14, 15, 17]
    single_seen: list[list[int]] = [[] for _ in FEATURES]
    pair_seen: dict[tuple[int, int], list[int]] = {}
    for row in benign:
        keys = [value_key(value) for value in row]
        for index, key in enumerate(keys):
            if key not in single_seen[index]:
                single_seen[index].append(key)
        for left in pair_indices:
            for right in pair_indices:
                if left >= right:
                    continue
                pair_seen.setdefault((left, right), [])
                code = keys[left] * 2 + keys[right]
                if code not in pair_seen[(left, right)]:
                    pair_seen[(left, right)].append(code)

    pairs = [
        {"left": left, "right": right, "seen": sorted(seen)}
        for (left, right), seen in sorted(pair_seen.items())
    ]
    artifact = {
        "kind": "page-presence-novelty",
        "version": 1,
        "threshold": 1.0,
        "features": FEATURES,
        "risk_indices": risk_indices,
        "pair_indices": pair_indices,
        "single_seen": [sorted(values) for values in single_seen],
        "pairs": pairs,
        "groups": len(rows),
        "benign": len(benign),
        "note": "presence only; no malicious labels; threshold 1.0",
    }
    OUT.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(f"groups={len(rows)} benign={len(benign)} pairs={len(pairs)} model={OUT}")


if __name__ == "__main__":
    main()



