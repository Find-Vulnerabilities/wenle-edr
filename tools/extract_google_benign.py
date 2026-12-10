import json
import math
from pathlib import Path

LOG = Path(r"C:\Users\Public\wenle-webguard\bridge.log")
OUT = Path(r"C:\Users\wensz\Downloads\wenle-av\tools\page-ai-benign-extra.jsonl")

rows = []
for line in LOG.read_text(encoding="utf-8", errors="replace").splitlines():
    try:
        row = json.loads(line)
    except json.JSONDecodeError:
        continue
    if "accounts.google.com" not in row.get("url", ""):
        continue
    counts = row.get("counts", {})
    if counts.get("eval_atob", 0) > 0 or counts.get("hidden_iframes", 0) > 0:
        rows.append(row)

print("matched", len(rows))
for row in rows[-5:]:
    counts = row.get("counts", {})
    print(row.get("url"), {key: counts.get(key) for key in (
        "scripts", "script_chars", "iframes", "hidden_iframes",
        "hidden_cross_origin", "eval_atob", "document_write_unescape",
        "crypto", "raw_ip",
    )})
if not rows:
    raise SystemExit("no featureful google row")

existing = []
if OUT.exists():
    existing = [
        json.loads(line)
        for line in OUT.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

def signature(record):
    return tuple(record[name] for name in (
        "scripts", "script_chars_log", "iframes", "hidden_iframes",
        "hidden_cross_origin", "eval_atob", "document_write_unescape",
        "raw_public_ip", "network_raw_ip", "network_reserved_ip",
        "websocket_connections", "clipboard_reads", "crypto_keywords",
        "miner_runtime", "miner_hosts", "auto_download", "downloads",
        "popups", "redirects", "script_score",
    ))

seen = {signature(record) for record in existing}
for row in rows:
    counts = row["counts"]
    record = {
        "url": row["url"],
        "label": 0,
        "family": "benign-login-google",
        "scripts": counts.get("scripts", 0),
        "script_chars_log": math.log1p(counts.get("script_chars", 0)),
        "iframes": counts.get("iframes", 0),
        "hidden_iframes": counts.get("hidden_iframes", 0),
        "hidden_cross_origin": counts.get("hidden_cross_origin", 0),
        "eval_atob": counts.get("eval_atob", 0),
        "document_write_unescape": counts.get("document_write_unescape", 0),
        "raw_public_ip": counts.get("raw_ip", 0),
        "network_raw_ip": counts.get("network_raw_ip", 0),
        "network_reserved_ip": counts.get("network_reserved_ip", 0),
        "websocket_connections": counts.get("websocket_connections", 0),
        "clipboard_reads": counts.get("clipboard_reads", 0),
        "crypto_keywords": counts.get("crypto", 0),
        "miner_runtime": 1 if counts.get("miner_runtime") else 0,
        "miner_hosts": counts.get("miner_hosts", 0),
        "auto_download": 1 if counts.get("auto_download") else 0,
        "downloads": counts.get("downloads", 0),
        "popups": counts.get("popups", 0),
        "redirects": counts.get("redirects", 0),
        "script_score": row.get("script_score") or 0,
    }
    if signature(record) in seen:
        continue
    seen.add(signature(record))
    existing.append(record)

OUT.write_text(
    "\n".join(json.dumps(record) for record in existing) + "\n",
    encoding="utf-8",
)
print("wrote", OUT, "rows", len(existing))
print(json.dumps(existing, indent=2))
