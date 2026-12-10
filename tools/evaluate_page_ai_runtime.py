import json
from pathlib import Path

import numpy as np

from page_ai import FEATURES
from page_ai_v5 import value_key

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "page-ai-dataset-v2.jsonl"
EXTRA = ROOT / "page-ai-benign-extra.jsonl"
MODEL = ROOT / "page-ai-novelty-runtime.json"


def load_model():
    return json.loads(MODEL.read_text(encoding="utf-8"))


def score(model, values):
    keys = [value_key(float(value)) for value in values]
    risk = set(model.get("risk_indices", []))
    single = sum(
        1
        for index, key in enumerate(keys)
        if (not risk or index in risk) and key not in model["single_seen"][index]
    )
    pair = 0
    for item in model["pairs"]:
        code = keys[item["left"]] * 2 + keys[item["right"]]
        if code not in item["seen"]:
            pair += 1
    high_risk = 1.0 if values[17] >= 5 else 0.0
    if values[5] > 0 and values[6] > 0 and values[4] > 0:
        high_risk += 1.0
    return single + 0.5 * pair + high_risk


def main():
    model = load_model()
    rows = [
        json.loads(line)
        for line in DATA.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    X = np.array([[float(row[name]) for name in FEATURES] for row in rows])
    y = np.array([int(row["label"]) for row in rows])
    scores = np.array([score(model, row) for row in X])
    pred = scores >= model["threshold"]
    tp = int(((y == 1) & pred).sum())
    fn = int(((y == 1) & ~pred).sum())
    fp = int(((y == 0) & pred).sum())
    tn = int(((y == 0) & ~pred).sum())
    print(
        f"groups={len(y)} benign={int((y == 0).sum())} malicious={int((y == 1).sum())}"
    )
    print(f"tp={tp} fn={fn} fp={fp} tn={tn}")
    print(f"fnr={fn / max(fn + tp, 1):.4f} fpr={fp / max(fp + tn, 1):.4f}")
    for index, row in enumerate(rows):
        if int(row["label"]) == 1 and not pred[index]:
            print(
                "miss",
                row.get("family"),
                f"score={scores[index]:.2f}",
                row.get("url"),
            )
    if EXTRA.exists():
        for line in EXTRA.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            values = [float(row[name]) for name in FEATURES]
            print(
                "extra",
                row.get("family"),
                "score=",
                score(model, values),
                "threshold=",
                model["threshold"],
            )


if __name__ == "__main__":
    main()
