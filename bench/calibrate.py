"""Calibrate the offline GENERIC judge against the live /leaderboard/miners scores.

Step 1 (paid, capped):  python bench/calibrate.py buy  --run-cap 1.00
    For each of 5 GENERIC-served judgment Intents, ask the top-4 miners (by leaderboard score)
    two fresh inputs each. Every ask goes through bench/ask.py (caps + ledger). Answers are saved
    to results/calib_answers.jsonl.
Step 2 (free, offline): python bench/calibrate.py score --adapter adapter-GENERIC-2d70a84881dd.safetensors
    Scores every saved answer with judge/judge.py under several renderings / logit->score maps and
    compares per-miner means with the leaderboard snapshot (MAE, Spearman).

The node's exact question text (Evaluation Pool) and logit->[0,1] mapping are not public, so step 2
reports every variant tried instead of picking one silently.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bench"))
sys.path.insert(0, os.path.join(ROOT, "judge"))
ANS = os.path.join(ROOT, "results", "calib_answers.jsonl")
LB_SNAP = os.path.join(ROOT, "results", "leaderboard_snapshot.json")
LB_URL = "https://backend.telegraphprotocol.com/leaderboard/miners"

# intent -> list of (params, natural-language question)
PLAN = {
    "VULNERABILITY_TRIAGE_GENERAL": [
        ({"cve_id": "CVE-2021-44228"}, "Triage CVE-2021-44228: what is its CVSS base score?"),
        ({"cve_id": "CVE-2023-4966"}, "Triage CVE-2023-4966: what is its CVSS base score?"),
    ],
    "SANCTIONS_SCREENING_MATCH_GENERAL": [
        ({"name": "Viktor Bout"}, "Screen the name 'Viktor Bout' against sanctions lists. Is there a match?"),
        ({"name": "Lagos Sunrise Bakery Ltd"}, "Screen the name 'Lagos Sunrise Bakery Ltd' against sanctions lists. Is there a match?"),
    ],
    "WEATHER_FORECAST_GENERAL": [
        ({"location": "Lagos", "window_hours": 24}, "What is the weather forecast for Lagos for the next 24 hours?"),
        ({"location": "London", "window_hours": 48}, "What is the weather forecast for London for the next 48 hours?"),
    ],
    "ACADEMIC_SEARCH_GENERAL": [
        ({"query": "CRISPR base editing clinical trials"}, "Find peer-reviewed papers on CRISPR base editing clinical trials."),
        ({"query": "efficient attention for long-context transformers"}, "Find academic papers on efficient attention for long-context transformers."),
    ],
    "FACT_CHECK_GENERAL": [
        ({"claim": "The Eiffel Tower is located in Berlin."}, "Fact-check this claim: The Eiffel Tower is located in Berlin."),
        ({"claim": "Water boils at 100 degrees Celsius at sea level."}, "Fact-check this claim: Water boils at 100 degrees Celsius at sea level."),
    ],
}
MINERS_PER_INTENT = 4

# v2: more answers per miner on the two Intents with the widest leaderboard spread (n=2 -> n=6).
PLAN_V2 = {
    "ACADEMIC_SEARCH_GENERAL": [
        ({"query": "microplastics in human blood"}, "Find peer-reviewed papers on microplastics in human blood."),
        ({"query": "malaria vaccine R21 efficacy"}, "Find peer-reviewed papers on the efficacy of the R21 malaria vaccine."),
        ({"query": "perovskite solar cell stability"}, "Find academic papers on perovskite solar cell stability."),
        ({"query": "large language model hallucination detection"}, "Find academic papers on detecting hallucinations in large language models."),
    ],
    "SANCTIONS_SCREENING_MATCH_GENERAL": [
        ({"name": "Rosneft"}, "Screen the name 'Rosneft' against sanctions lists. Is there a match?"),
        ({"name": "Kim Jong Un"}, "Screen the name 'Kim Jong Un' against sanctions lists. Is there a match?"),
        ({"name": "Ibadan Garden Supplies Ltd"}, "Screen the name 'Ibadan Garden Supplies Ltd' against sanctions lists. Is there a match?"),
        ({"name": "Hezbollah"}, "Screen the name 'Hezbollah' against sanctions lists. Is there a match?"),
    ],
}
PLANS = {"v1": PLAN, "v2": PLAN_V2}


def leaderboard(refresh=False):
    if refresh or not os.path.exists(LB_SNAP):
        with urllib.request.urlopen(urllib.request.Request(LB_URL, headers={"User-Agent": "touchstone-bench/0.1", "Accept": "application/json"}), timeout=30) as r:
            d = json.loads(r.read())
        d["fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        json.dump(d, open(LB_SNAP, "w"), indent=1)
    return json.load(open(LB_SNAP))


def top_miners(lb, intent, n=MINERS_PER_INTENT):
    rows = [r for r in lb["intents"].get(intent, []) if r.get("activation_status") == "active"]
    return sorted(rows, key=lambda r: -r["score"])[:n]


def cmd_buy(a):
    from ask import Asker, BudgetExceeded
    plan = PLANS[a.plan]
    # v1 picked miners from the snapshot it saved; reuse that snapshot so later plans hit the same miners
    lb = leaderboard(refresh=(a.plan == "v1"))
    planned = [(i, m["miner_slug"], p, q) for i, inputs in plan.items() for m in top_miners(lb, i) for p, q in inputs]
    worst = len(planned) * 0.02
    print(f"[calib] epoch {lb['epoch']}: {len(planned)} asks planned, worst case ${worst:.2f}, run cap ${a.run_cap:.2f}")
    if a.dry:
        for x in planned: print("  ", x[0], x[1], json.dumps(x[2]))
        return
    done = set()
    if os.path.exists(ANS):
        for line in open(ANS):
            r = json.loads(line); done.add((r["intent"], r["miner"], json.dumps(r["params"], sort_keys=True)))
    asker = Asker(run_cap=a.run_cap)
    with open(ANS, "a") as out:
        for intent, miner, params, q in planned:
            if (intent, miner, json.dumps(params, sort_keys=True)) in done:
                continue
            try:
                rec = asker.ask(miner, intent=intent, params=params, tag=f"calib-{a.plan}")
            except BudgetExceeded as e:
                print("[calib] STOP:", e); break
            res = (rec["response"] or {}).get("result") if isinstance(rec["response"], dict) else None
            out.write(json.dumps({"intent": intent, "miner": miner, "params": params, "question": q,
                                  "http": rec["http"], "cost_usd": rec["cost_usd"],
                                  "receipt": (rec["response"] or {}).get("receipt") if isinstance(rec["response"], dict) else None,
                                  "answer": res.get("result") if isinstance(res, dict) else None,
                                  "field_status": res.get("field_status") if isinstance(res, dict) else None,
                                  "error": None if rec["http"] < 400 else rec["response"]}) + "\n")
            out.flush()
    print(f"[calib] run spent ${asker.spent_run:.4f}")


def spearman(x, y):
    def rank(v):
        o = sorted(range(len(v)), key=lambda i: v[i]); r = [0.0] * len(v)
        i = 0
        while i < len(o):
            j = i
            while j + 1 < len(o) and v[o[j + 1]] == v[o[i]]: j += 1
            for k in range(i, j + 1): r[o[k]] = (i + j) / 2
            i = j + 1
        return r
    rx, ry = rank(x), rank(y); n = len(x)
    mx, my = sum(rx) / n, sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    return num / den if den else float("nan")


def cmd_score(a):
    from judge import Judge
    lb = leaderboard()
    rows = [json.loads(l) for l in open(ANS)]
    j = Judge(a.adapter)
    sig = lambda z: 1 / (1 + math.exp(-z))
    renders = {
        "nlq+json": lambda r: (r["question"], json.dumps(r["answer"])),
        "nlq+json_indent": lambda r: (r["question"], json.dumps(r["answer"], indent=2)),
        "params+json": lambda r: (json.dumps(r["params"]), json.dumps(r["answer"])),
    }
    scored = []
    for r in rows:
        if r["answer"] is None:
            r["logits"] = None; scored.append(r); continue
        r["logits"] = {k: j.score(*f(r)) for k, f in renders.items()}
        scored.append(r)
    json.dump(scored, open(os.path.join(ROOT, "results", "calib_scored.json"), "w"), indent=1)

    lbs = {(i, r["miner_slug"]): r["score"] for i, v in lb["intents"].items() for r in v}
    report = {"epoch": lb["epoch"], "leaderboard_fetched_at": lb.get("fetched_at"), "n_answers": sum(1 for r in rows if r["answer"] is not None),
              "n_failed": sum(1 for r in rows if r["answer"] is None), "variants": {}}
    for rk in renders:
        for mk, mp in {"sigmoid": sig, "sigmoid_failed_as_0": sig}.items():
            per = {}
            for r in scored:
                if r["logits"] is None:
                    if mk == "sigmoid_failed_as_0": per.setdefault((r["intent"], r["miner"]), []).append(0.0)
                    continue
                per.setdefault((r["intent"], r["miner"]), []).append(mp(r["logits"][rk]))
            pairs = [(k, sum(v) / len(v), lbs.get(k)) for k, v in per.items() if lbs.get(k) is not None]
            if not pairs: continue
            ours = [p[1] for p in pairs]; theirs = [p[2] for p in pairs]
            errs = [abs(o - t) for o, t in zip(ours, theirs)]
            report["variants"][f"{rk}/{mk}"] = {
                "n_miners": len(pairs), "mae": round(sum(errs) / len(errs), 4), "max_err": round(max(errs), 4),
                "within_0.05": sum(e <= 0.05 for e in errs), "spearman": round(spearman(ours, theirs), 3),
                "per_miner": [{"intent": k[0], "miner": k[1], "ours": round(o, 4), "leaderboard": t} for k, o, t in pairs]}
    out = os.path.join(ROOT, "results", "calibration_GENERIC.json")
    json.dump(report, open(out, "w"), indent=1)
    for k, v in report["variants"].items():
        print(f"{k:34s} miners={v['n_miners']:2d} MAE={v['mae']:.4f} max={v['max_err']:.3f} "
              f"<=0.05: {v['within_0.05']}/{v['n_miners']} spearman={v['spearman']}")
    print("wrote", out)


def main():
    p = argparse.ArgumentParser(); s = p.add_subparsers(dest="cmd", required=True)
    b = s.add_parser("buy"); b.add_argument("--run-cap", type=float, default=1.00); b.add_argument("--dry", action="store_true")
    b.add_argument("--plan", choices=sorted(PLANS), default="v1")
    c = s.add_parser("score"); c.add_argument("--adapter", required=True)
    a = p.parse_args()
    {"buy": cmd_buy, "score": cmd_score}[a.cmd](a)


if __name__ == "__main__":
    main()
