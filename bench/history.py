"""Per-epoch score history from Anjoman's public explorer API (free), and calibration against it.

The live /leaderboard/miners score is ONE judgment per miner per epoch (one hidden Evaluation Pool
question), so a single epoch is a very noisy target. This pulls every scored epoch, keeps only scores
made by the GENERIC adapter (adapter_hash 2d70a848…), and compares multi-epoch means with our offline
GENERIC means.

    python bench/history.py fetch  --intent ACADEMIC_SEARCH_GENERAL [--intent ...]
    python bench/history.py compare            # uses results/calib_scored.json (+ reality_scored.json)
"""
from __future__ import annotations

import argparse
import json
import math
import os
import statistics as st
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "history")
API = "https://anjoman.ai/api/explorer/scores"
GENERIC = "2d70a84881dd80bc1346969c7b3b96c0c21d450e47828ef71de281f9728cb8c8"
UA = {"User-Agent": "Mozilla/5.0 (touchstone-bench)"}


def fetch(intent):
    rows, off = [], 0
    while True:
        url = f"{API}?intent={intent}&limit=500&offset={off}"
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            d = json.loads(r.read())
        rows += d["scores"]
        off += len(d["scores"])
        if not d["scores"] or off >= d.get("total", 0):
            break
        time.sleep(0.5)
    os.makedirs(OUT, exist_ok=True)
    json.dump({"intent": intent, "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "scores": rows},
              open(os.path.join(OUT, f"{intent}.json"), "w"))
    return rows


def generic_means(intent):
    p = os.path.join(OUT, f"{intent}.json")
    if not os.path.exists(p):
        return {}
    by = {}
    for r in json.load(open(p))["scores"]:
        if r.get("adapter_hash") != GENERIC or r.get("failure_reason"):
            continue
        by.setdefault(r["miner_slug"], []).append(r["score"])
    return {m: {"n_epochs": len(v), "mean": st.mean(v), "sd": st.pstdev(v)} for m, v in by.items()}


def cmd_fetch(a):
    for i in a.intent:
        rows = fetch(i)
        g = sum(r.get("adapter_hash") == GENERIC for r in rows)
        f = sum(bool(r.get("failure_reason")) for r in rows)
        print(f"{i}: {len(rows)} scores, {g} by GENERIC, {f} failures")


def cmd_compare(a):
    sig = lambda z: 1 / (1 + math.exp(-z))
    ours = {}
    for fn in ("calib_scored.json", "reality_scored.json"):
        p = os.path.join(ROOT, "results", fn)
        if os.path.exists(p):
            for r in json.load(open(p)):
                if r.get("logits"):
                    ours.setdefault((r["intent"], r["miner"]), []).append(sig(r["logits"]["params+json"]))
    rows = []
    for (intent, miner), v in sorted(ours.items()):
        h = generic_means(intent).get(miner)
        if not h:
            continue
        rows.append({"intent": intent, "miner": miner, "ours": round(st.mean(v), 4), "n_ours": len(v),
                     "history_mean": round(h["mean"], 4), "history_sd": round(h["sd"], 4), "n_epochs": h["n_epochs"]})
    if not rows:
        print("no overlap; run fetch first"); return
    err = [abs(r["ours"] - r["history_mean"]) for r in rows]
    from calibrate import spearman  # noqa: E402
    rep = {"n_miners": len(rows), "mae": round(st.mean(err), 4),
           "within_0.05": sum(e <= 0.05 for e in err), "within_0.02": sum(e <= 0.02 for e in err),
           "spearman": round(spearman([r["ours"] for r in rows], [r["history_mean"] for r in rows]), 3), "miners": rows}
    json.dump(rep, open(os.path.join(ROOT, "results", "calibration_vs_history.json"), "w"), indent=1)
    for r in rows:
        print(f"{r['intent'][:26]:26s} {r['miner'][:26]:26s} ours={r['ours']:.3f} (n={r['n_ours']})  "
              f"history={r['history_mean']:.3f}±{r['history_sd']:.3f} (n={r['n_epochs']})  d={r['ours'] - r['history_mean']:+.3f}")
    print(f"\nMAE={rep['mae']}  within 0.05: {rep['within_0.05']}/{rep['n_miners']}  within 0.02: {rep['within_0.02']}  spearman={rep['spearman']}")


def main():
    sys.path.insert(0, os.path.join(ROOT, "bench"))
    p = argparse.ArgumentParser(); s = p.add_subparsers(dest="cmd", required=True)
    f = s.add_parser("fetch"); f.add_argument("--intent", action="append", required=True)
    s.add_parser("compare")
    a = p.parse_args()
    {"fetch": cmd_fetch, "compare": cmd_compare}[a.cmd](a)


if __name__ == "__main__":
    main()
