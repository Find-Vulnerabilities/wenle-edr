import json
import math
from pathlib import Path

from page_ai import FEATURES  # noqa: E402

ROOT = Path(r"C:\Users\wensz\Downloads\wenle-av")
MODEL = json.loads((ROOT / "tools" / "page-ai-novelty-runtime.json").read_text(encoding="utf-8"))
LOG = Path(r"C:\Users\Public\wenle-webguard\bridge.log")
rows = []
for line in LOG.read_text(encoding="utf-8", errors="replace").splitlines():
    try:
        row = json.loads(line)
    except json.JSONDecodeError:
        continue
    if "accounts.google.com" in row.get("url", "") and row.get("ai_score") is not None:
        rows.append(row)
if not rows:
    raise SystemExit("no google row")
row = rows[-1]
counts = row["counts"]
values = [
    counts.get("scripts", 0),
    math.log1p(counts.get("script_chars", 0)),
    counts.get("iframes", 0),
    counts.get("hidden_iframes", 0),
    counts.get("hidden_cross_origin", 0),
    counts.get("eval_atob", 0),
    counts.get("document_write_unescape", 0),
    counts.get("raw_ip", 0),
    counts.get("network_raw_ip", 0),
    counts.get("network_reserved_ip", 0),
    counts.get("websocket_connections", 0),
    counts.get("clipboard_reads", 0),
    counts.get("crypto", 0),
    1 if counts.get("miner_runtime") else 0,
    counts.get("miner_hosts", 0),
    1 if counts.get("auto_download") else 0,
    counts.get("downloads", 0),
    counts.get("popups", 0),
    counts.get("redirects", 0),
    row.get("script_score") or 0,
]
keys = [1 if value > 0 else 0 for value in values]
single = []
for index, key in enumerate(keys):
    if index in set(MODEL["risk_indices"]) and key not in MODEL["single_seen"][index]:
        single.append(index)
pairs = []
for item in MODEL["pairs"]:
    code = keys[item["left"]] * 2 + keys[item["right"]]
    if code not in item["seen"]:
        pairs.append((item["left"], item["right"]))
semantic = []
if values[17] >= 5:
    semantic.append("popup>=5")
if values[5] > 0 and values[6] > 0 and values[4] > 0:
    semantic.append("eval+doc+hidden_cross")
print("url", row["url"])
print("ai_score", row.get("ai_score"), "verdict", row.get("verdict"))
print("features", dict(zip(FEATURES, values)))
print("risk_indices", MODEL.get("risk_indices"))
print("single_novel", single)
print("pair_novel", pairs)
print("semantic", semantic)

