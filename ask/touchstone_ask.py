"""Touchstone Ask: buy an answer from the miner that has actually been right, not just the one ranked first.

    python ask/touchstone_ask.py pick  --intent VULNERABILITY_TRIAGE_GENERAL
    python ask/touchstone_ask.py ask   --intent VULNERABILITY_TRIAGE_GENERAL --params '{"cve_id":"CVE-2024-3400"}' [--verify]
    python ask/touchstone_ask.py intents

How a miner is picked:
  * Evidence is Touchstone's own labelled answers (results/board/miners.json, built from paid answers checked
    against public sources).
  * Miners are ranked by the Wilson lower bound (95%) of their checked accuracy, so 8/8 beats 2/2 and a
    miner with no evidence never outranks one with good evidence. Ties go to more answers, then leaderboard rank.
  * If an intent has no Touchstone evidence, it falls back to the leaderboard's rank 1 and says so.
  * If the chosen miner fails (no charge on failure), the next one is tried, at most --max-tries miners.
Paying goes through bench/ask.py: per-call spend cap, the TELEGRAPH_BUDGET_USD total, and every ask logged with
its receipt in results/asks.jsonl. Each decision is also logged in results/touchstone_ask.jsonl.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bench"))
MINERS = os.path.join(ROOT, "results", "board", "miners.json")
LEADERBOARD = os.path.join(ROOT, "results", "leaderboard_snapshot.json")  # epoch 78, the benchmark's snapshot
LEADERBOARD_LATEST = os.path.join(ROOT, "results", "leaderboard_snapshot_dec1.json")  # the Dec 1 recheck (epoch 93)
# Intents first benchmarked later on 1 Dec (validators, Solana wallet balances) aren't in that file: use the fetch
# taken with their benchmark (epoch 95) for them.
LEADERBOARD_EXTRA = os.path.join(ROOT, "results", "leaderboard_snapshot_latest.json")
DECISIONS = os.path.join(ROOT, "results", "touchstone_ask.jsonl")

# Params each covered intent takes (from GET devnode/engine/v1/intents/<INTENT>).
PARAMS = {
    "VULNERABILITY_TRIAGE_GENERAL": {"cve_id": "CVE id, e.g. CVE-2024-3400"},
    "SANCTIONS_SCREENING_MATCH_GENERAL": {"name": "person or entity name"},
    "FACT_CHECK_GENERAL": {"claim": "one factual claim"},
    "ACADEMIC_SEARCH_GENERAL": {"query": "topic to search papers for"},
    "DNS_RECORD_LOOKUP_GENERAL": {"name": "domain", "record_type": "A|AAAA|MX|TXT|NS|CNAME|CAA|SOA|SRV|PTR"},
    "MACRO_ECONOMIC_INDICATOR_GENERAL": {"indicator": "e.g. unemployment rate", "country": "country name", "year": "year"},
    "ONCHAIN_TX_LOOKUP_GENERAL": {"tx_hash": "0x… transaction hash", "chain": "ethereum"},
    "WEATHER_FORECAST_VERIFY_GENERAL": {"location": "city", "date": "YYYY-MM-DD (past)"},
    "VALIDATOR_PERFORMANCE_VERIFY_GENERAL": {"validator_index": "Ethereum beacon-chain validator index"},
    "WALLET_BALANCE_CHECK_GENERAL": {"address": "wallet address", "chain": "solana (the chain Touchstone checks)", "token": "empty for SOL"},
}


def wilson_low(k, n, z=1.96):
    if n == 0:
        return 0.0
    p = k / n
    d = 1 + z * z / n
    return (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d


def load_evidence():
    rows = json.load(open(MINERS))["rows"]
    ev = {}
    for r in rows:
        ev.setdefault(r["intent_id"], []).append(r)
    return ev


def _active_rows(intent):
    """Active leaderboard rows for an intent from the newest snapshot that has any, and that snapshot's epoch."""
    for path in (LEADERBOARD_LATEST, LEADERBOARD_EXTRA, LEADERBOARD):
        if not os.path.exists(path):
            continue
        lb = json.load(open(path))
        rows = [r for r in lb["intents"].get(intent, []) if r.get("activation_status") == "active"]
        if rows:
            return rows, lb.get("epoch")
    return [], None


def rank1(intent):
    rows, _ = _active_rows(intent)
    r1 = [r["miner_slug"] for r in rows if r["rank"] == 1]
    return r1[0] if r1 else None


def leaderboard_ranks(intent):
    rows, epoch = _active_rows(intent)
    return {r["miner_slug"]: r["rank"] for r in rows}, epoch


def pick(intent):
    """Return the ranked candidate list plus what the leaderboard would have chosen."""
    r1 = rank1(intent)
    ranks, epoch = leaderboard_ranks(intent)
    ev = load_evidence().get(intent, [])
    if not ev:
        return {"intent": intent, "covered": False, "leaderboard_rank1": r1,
                "candidates": [{"miner": r1, "why": "no Touchstone evidence for this intent; leaderboard rank 1"}] if r1 else []}
    cands = []
    for r in ev:
        lo = wilson_low(r["correct"], r["answers"])
        cands.append({"miner": r["miner"], "checked": f"{r['correct']}/{r['answers']}", "accuracy_pct": r["accuracy_pct"],
                      "wilson_low": round(lo, 3), "leaderboard_rank": ranks.get(r["miner"]),
                      "_key": (-lo, -r["answers"], ranks.get(r["miner"]) or 999)})
    cands.sort(key=lambda c: c["_key"])
    for c in cands:
        c.pop("_key")
    r1row = next((c for c in cands if c["miner"] == r1), None)
    return {"intent": intent, "covered": True, "leaderboard_epoch": epoch, "leaderboard_rank1": r1,
            "leaderboard_rank1_checked": r1row["checked"] if r1row else None, "candidates": cands}


def verify(intent, params, answer):
    """Check a fresh answer against the same public source Touchstone labels with."""
    import reality
    f = reality.CHECKERS.get(intent)
    if not f:
        return None
    try:
        label, why = f(params, answer)
        return {"label": label, "why": why}
    except Exception as e:  # truth source unreachable etc.; never let a check break the purchase
        return {"label": "unchecked", "why": f"{type(e).__name__}: {e}"}


def ask(intent, params, max_tries=3, run_cap=0.05, do_verify=False, tag="touchstone-ask"):
    from ask import Asker, BudgetExceeded
    p = pick(intent)
    if not p["candidates"]:
        raise SystemExit(f"no miner known for {intent}")
    asker = Asker(run_cap=run_cap)
    tried = []
    out = None
    for c in p["candidates"][:max_tries]:
        try:
            rec = asker.ask(c["miner"], intent=intent, params=params, tag=tag)
        except BudgetExceeded as e:
            tried.append({"miner": c["miner"], "result": f"not asked: {e}"})
            break
        resp = rec["response"] if isinstance(rec["response"], dict) else {}
        if rec["http"] >= 400:
            tried.append({"miner": c["miner"], "result": f"http {rec['http']}, not billed"})
            continue
        res = resp.get("result") if isinstance(resp.get("result"), dict) else {}
        out = {"miner": c["miner"], "answer": res.get("result"), "cost_usd": rec["cost_usd"], "receipt": resp.get("receipt")}
        tried.append({"miner": c["miner"], "result": "answered"})
        break
    chosen = next((c for c in p["candidates"] if out and c["miner"] == out["miner"]), None)
    decision = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "intent": intent, "params": params,
        "picked": out["miner"] if out else None,
        "why": (f"best checked accuracy on this intent: {chosen['checked']} right (Wilson low {chosen['wilson_low']})"
                if chosen and p["covered"] else "leaderboard rank 1 (intent not covered by Touchstone)"),
        "leaderboard_would_pick": p["leaderboard_rank1"], "leaderboard_pick_checked": p.get("leaderboard_rank1_checked"),
        "tried": tried, "answer": out["answer"] if out else None, "cost_usd": out["cost_usd"] if out else 0.0,
        "receipt": out["receipt"] if out else None,
    }
    if do_verify and out:
        decision["verified"] = verify(intent, params, out["answer"])
    with open(DECISIONS, "a") as f:
        f.write(json.dumps(decision) + "\n")
    return decision


def intents():
    ev = load_evidence()
    return [{"intent": i, "params": PARAMS.get(i, {}), "miners_checked": len(ev.get(i, [])),
             "answers_checked": sum(r["answers"] for r in ev.get(i, []))} for i in sorted(PARAMS)]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = ap.add_subparsers(dest="cmd", required=True)
    a = s.add_parser("pick"); a.add_argument("--intent", required=True)
    b = s.add_parser("ask"); b.add_argument("--intent", required=True); b.add_argument("--params", required=True)
    b.add_argument("--max-tries", type=int, default=3); b.add_argument("--run-cap", type=float, default=0.05)
    b.add_argument("--verify", action="store_true")
    s.add_parser("intents")
    x = ap.parse_args()
    if x.cmd == "pick":
        print(json.dumps(pick(x.intent), indent=1))
    elif x.cmd == "ask":
        print(json.dumps(ask(x.intent, json.loads(x.params), x.max_tries, x.run_cap, x.verify), indent=1))
    else:
        print(json.dumps(intents(), indent=1))


if __name__ == "__main__":
    main()
