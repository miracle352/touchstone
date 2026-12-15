"""Hourly validator watch: run the incident report over bench/validator_watchlist.txt and keep what it saw.

Public beacon nodes only keep the last few epochs, so history has to be collected as it happens. Each run appends
one line to results/validator_watch/runs.jsonl and rebuilds two summaries:

  results/validator_watch/summary.json   per validator: checks, incidents, last verdict; repeat offenders first
  site/data/validator_watch.json         the same, served at https://touchstone-main.vercel.app/data/validator_watch.json

A validator with incidents in two or more runs is listed as a repeat offender: the ones a staking desk should
move stake away from before the next outage, not after.

Run: python3 bench/validator_watch.py
"""
from __future__ import annotations

import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "site", "api", "_touchstone"))
import validators as v  # noqa: E402

LIST = os.path.join(ROOT, "bench", "validator_watchlist.txt")
OUT = os.path.join(ROOT, "results", "validator_watch")
RUNS = os.path.join(OUT, "runs.jsonl")
SUMMARY = os.path.join(OUT, "summary.json")
SITE = os.path.join(ROOT, "site", "data", "validator_watch.json")


def watchlist() -> list[int]:
    txt = "\n".join(l for l in open(LIST) if not l.lstrip().startswith("#"))
    return sorted({int(x) for x in re.findall(r"\b\d{1,9}\b", txt)})


def run_once(report=None) -> dict:
    rep = report or v.report
    ids = watchlist()
    rows, eth, cost, epochs, skipped = [], 0.0, 0.0, [], 0
    for k in range(0, len(ids), v.MAX_VALIDATORS):
        batch = ids[k:k + v.MAX_VALIDATORS]
        r = None
        for attempt in range(3):  # public beacon nodes time out now and then
            try:
                r = rep(batch)
                break
            except (OSError, ValueError, KeyError) as e:
                print(f"batch {k // v.MAX_VALIDATORS} attempt {attempt + 1} failed: {e}", file=sys.stderr)
                time.sleep(10)
        if r is None:
            skipped += len(batch)
            continue
        rows += r["validators"]
        eth += r["eth_on_validators_with_incidents"]
        cost += r["estimated_cost_per_day_if_incidents_continue_eth"]
        epochs.append(r["checked_epoch"])
    if not rows:
        raise SystemExit("beacon API unreachable for every batch; nothing recorded")
    counts = {}
    for x in rows:
        counts[x["verdict"]] = counts.get(x["verdict"], 0) + 1
    return {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "checked_epoch": min(epochs),
            "validators": len(rows), "skipped": skipped, "counts": counts, "eth_on_validators_with_incidents": eth,
            "estimated_cost_per_day_eth": round(cost, 6),
            "incidents": [{"validator_index": x["validator_index"], "verdict": x["verdict"], "why": x["why"],
                           "effective_balance_eth": x.get("effective_balance_eth")}
                          for x in rows if x["verdict"] in v.INCIDENT | {"DEGRADED", "UNKNOWN", "NOT FOUND"}],
            "verdicts": {str(x["validator_index"]): x["verdict"] for x in rows}}


def summarise(runs: list[dict]) -> dict:
    per = {}
    for run in runs:
        for idx, verdict in run["verdicts"].items():
            p = per.setdefault(idx, {"validator_index": int(idx), "checks": 0, "incidents": 0, "degraded": 0,
                                     "last_verdict": None, "last_seen": None, "incident_runs": []})
            p["checks"] += 1
            p["last_verdict"], p["last_seen"] = verdict, run["ts"]
            if verdict in ("MISSED", "OFFLINE", "SLASHED"):
                p["incidents"] += 1
                p["incident_runs"].append(run["ts"])
            elif verdict == "DEGRADED":
                p["degraded"] += 1
    active = [p for p in per.values() if p["last_verdict"] not in ("NOT ACTIVE", "NOT FOUND")]
    repeat = sorted([p for p in active if p["incidents"] >= 2], key=lambda p: (-p["incidents"], p["validator_index"]))
    once = sorted([p for p in active if p["incidents"] == 1], key=lambda p: p["validator_index"])
    checks = sum(p["checks"] for p in active)
    misses = sum(p["incidents"] for p in active)
    return {"updated": runs[-1]["ts"] if runs else None, "runs": len(runs),
            "first_run": runs[0]["ts"] if runs else None, "validators_watched": len(per),
            "active_validators": len(active), "validator_checks": checks, "incident_checks": misses,
            "uptime_pct": round(100 * (1 - misses / checks), 3) if checks else None,
            "latest": {k: runs[-1][k] for k in ("ts", "checked_epoch", "counts", "eth_on_validators_with_incidents",
                                                 "estimated_cost_per_day_eth", "incidents")} if runs else None,
            "repeat_offenders": repeat, "one_off_incidents": once,
            "method": ("Every hour: beacon-chain incident report (status, slashing, attestation rewards vs ideal, liveness) "
                       "for each watched validator. An incident is a missed attestation, offline or slashed. Repeat offender: "
                       "incidents in two or more runs. Source: public beacon API. Code: bench/validator_watch.py"),
            "watchlist": "https://github.com/miracle352/touchstone/blob/main/bench/validator_watchlist.txt"}


def main():
    os.makedirs(OUT, exist_ok=True)
    run = run_once()
    with open(RUNS, "a") as f:
        f.write(json.dumps(run) + "\n")
    runs = [json.loads(l) for l in open(RUNS) if l.strip()]
    s = summarise(runs)
    for path in (SUMMARY, SITE):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(s, f, indent=1)
    print(json.dumps({k: s[k] for k in ("runs", "active_validators", "uptime_pct")}),
          json.dumps(run["counts"]), f"{len(s['repeat_offenders'])} repeat offenders")


if __name__ == "__main__":
    main()
