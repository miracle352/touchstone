"""Touchstone testbench: does an Evaluator adapter prefer the answer that is actually right?

    python bench/testbench.py run --adapter my-adapter.safetensors [--intent FACT_CHECK_GENERAL]
    python bench/testbench.py pairs [--out results/pairs/touchstone_pairs.jsonl]

`run` scores every labelled real miner answer (paid answers checked against NVD, OFAC, World Bank, DNS,
Ethereum RPC, Open-Meteo, ...) with your adapter, on the released foundation, offline, and reports per intent:
  auc        chance a right answer outscores a not-right one (0.5 = coin flip)
  pair_win   on the same question, share of (right, not-right) answer pairs where the right one scores higher
alongside the same numbers for GENERIC, the adapter the network uses today (cached in results/*_scored.json).
Needs TG_FOUNDATION (see README). Rendering: Task = the ask params as JSON, Answer = the miner's result JSON,
through judge/judge.py's copy of the node's template and 512-token truncation.

`pairs` exports every same-question (right, not-right) pair as {intent, prompt, chosen, rejected, why_chosen,
why_rejected} for use as evaluation material.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bench"))
sys.path.insert(0, os.path.join(ROOT, "judge"))
RES = os.path.join(ROOT, "results")


def key(intent, miner, params):
    return f"{intent}|{miner}|{json.dumps(params, sort_keys=True)}"


def load():
    """Labelled answers: list of dicts with intent, miner, params, answer, label, why, generic (logit or None)."""
    labels = json.load(open(os.path.join(RES, "reality_labels.json")))
    answers, generic = {}, {}
    for fn in ("calib_answers.jsonl", "reality_answers.jsonl"):
        p = os.path.join(RES, fn)
        if os.path.exists(p):
            for line in open(p):
                if line.strip():
                    r = json.loads(line)
                    answers[key(r["intent"], r["miner"], r["params"])] = r
    for fn in ("calib_scored.json", "reality_scored.json"):
        p = os.path.join(RES, fn)
        if os.path.exists(p):
            for r in json.load(open(p)):
                if r.get("logits"):
                    generic[key(r["intent"], r["miner"], r["params"])] = r["logits"]["params+json"]
    out = []
    for k, v in labels.items():
        a = answers.get(k)
        if v["label"] == "unlabeled" or not a or a.get("answer") is None:
            continue
        # params exactly as sent to the miner (key order matters to the judge's input text)
        out.append({"intent": v["intent"], "miner": v["miner"], "params": a["params"], "answer": a["answer"],
                    "label": v["label"], "why": v["why"], "generic": generic.get(k)})
    return out


def auc(pos, neg):
    if not pos or not neg:
        return None
    return sum((p > n) + 0.5 * (p == n) for p in pos for n in neg) / (len(pos) * len(neg))


def pair_win(rows, score, rejected_label=None):
    """Same-question pairs (right vs not right). rejected_label limits the not-right side to one kind:
    wrong (a different answer), empty (null / no usable answer / off-question dump), abstain ("Unverified")."""
    by = {}
    for r in rows:
        by.setdefault((r["intent"], json.dumps(r["params"], sort_keys=True)), []).append(r)
    wins = total = 0
    for grp in by.values():
        good = [score(r) for r in grp if r["label"] == "correct" and score(r) is not None]
        bad = [score(r) for r in grp if r["label"] != "correct" and score(r) is not None
               and (rejected_label is None or r["label"] == rejected_label)]
        for g in good:
            for b in bad:
                total += 1
                wins += (g > b) + 0.5 * (g == b)
    return (wins / total if total else None), total


def metrics(rows, score):
    pos = [score(r) for r in rows if r["label"] == "correct" and score(r) is not None]
    neg = [score(r) for r in rows if r["label"] != "correct" and score(r) is not None]
    pw, n_pairs = pair_win(rows, score)
    r3 = lambda x: None if x is None else round(x, 3)
    by_kind = {}
    for kind in ("wrong", "empty", "abstain"):
        w, n = pair_win(rows, score, kind)
        if n:
            by_kind[kind] = {"pair_win": r3(w), "pairs": n}
    return {"answers": len(pos) + len(neg), "right": len(pos), "auc": r3(auc(pos, neg)), "pair_win": r3(pw),
            "pairs": n_pairs, "pair_win_by_rejected": by_kind}


def cmd_run(a):
    from judge import Judge
    rows = load()
    if a.intent:
        rows = [r for r in rows if r["intent"] == a.intent]
    if a.with_reference:
        import reality
        for r in rows:
            r["reference"] = reality.reference(r["intent"], r["params"])
        rows = [r for r in rows if r["reference"]]  # compare like with like: only questions that have a reference
        print(f"with reference material: {len(rows)} answers have a reference", file=sys.stderr)
    j = Judge(a.adapter)
    for i, r in enumerate(rows):
        task = json.dumps(r["params"]) + (f"\n\nReference: {r['reference']}" if a.with_reference else "")
        r["yours"] = j.score(task, json.dumps(r["answer"]))
        if (i + 1) % 25 == 0:
            print(f"  scored {i + 1}/{len(rows)}", file=sys.stderr)
    report = {"adapter": os.path.basename(a.adapter), "with_reference": bool(a.with_reference), "intents": {}}
    for intent in sorted({r["intent"] for r in rows}):
        sub = [r for r in rows if r["intent"] == intent]
        report["intents"][intent] = {"yours": metrics(sub, lambda r: r["yours"]),
                                     "GENERIC": metrics(sub, lambda r: r["generic"])}
    report["all"] = {"yours": metrics(rows, lambda r: r["yours"]), "GENERIC": metrics(rows, lambda r: r["generic"])}
    out = a.out or os.path.join(RES, f"testbench_{os.path.splitext(os.path.basename(a.adapter))[0]}.json")
    json.dump(report, open(out, "w"), indent=1)
    print(f"{'intent':34s} {'answers':>7s} {'AUC yours':>10s} {'AUC GENERIC':>12s} {'pair win yours':>15s} {'GENERIC':>8s}")
    for intent, m in list(report["intents"].items()) + [("ALL", report["all"])]:
        y, g = m["yours"], m["GENERIC"]
        f = lambda x: "-" if x is None else f"{x:.3f}"
        print(f"{intent[:34]:34s} {y['answers']:7d} {f(y['auc']):>10s} {f(g['auc']):>12s} {f(y['pair_win']):>15s} {f(g['pair_win']):>8s}")
    for kind, v in report["all"]["GENERIC"]["pair_win_by_rejected"].items():
        y = report["all"]["yours"]["pair_win_by_rejected"].get(kind, {})
        print(f"  vs {kind:8s} answers: pair win yours {y.get('pair_win')}  GENERIC {v['pair_win']}  ({v['pairs']} pairs)")
    print("wrote", out)


def question(intent, p):
    """The ask in plain words, like the network's own evaluation questions (used as the material's prompt)."""
    q = {
        "VULNERABILITY_TRIAGE_GENERAL": lambda: f"Triage {p['cve_id']}: what is its CVSS base score?",
        "SANCTIONS_SCREENING_MATCH_GENERAL": lambda: f"Screen '{p['name']}' against the OFAC SDN and consolidated sanctions lists. Is it a match?",
        "FACT_CHECK_GENERAL": lambda: f"Is this claim true? \"{p['claim']}\"",
        "ACADEMIC_SEARCH_GENERAL": lambda: f"Find peer-reviewed papers on {p['query']}.",
        "MACRO_ECONOMIC_INDICATOR_GENERAL": lambda: f"What was the {p['indicator']} in {p['country']} in {p['year']}?",
        "ONCHAIN_TX_LOOKUP_GENERAL": lambda: f"What are the status, block, sender, recipient and value of {p.get('chain', 'ethereum')} transaction {p['tx_hash']}?",
        "WEATHER_FORECAST_VERIFY_GENERAL": lambda: f"What was the maximum temperature in {p['location']} on {p['date']}?",
        "DNS_RECORD_LOOKUP_GENERAL": lambda: f"Does {p['name']} have a {p['record_type']} record?",
        "VALIDATOR_PERFORMANCE_VERIFY_GENERAL": lambda: f"What is the effective balance, in gwei, of Ethereum beacon-chain validator {p['validator_index']}?",
        "WALLET_BALANCE_CHECK_GENERAL": lambda: f"What is the native {p.get('chain', '')} balance of wallet {p['address']}, in whole coins?",
    }.get(intent)
    return q() if q else json.dumps(p)


def cmd_pairs(a):
    rows = load()
    by = {}
    for r in rows:
        by.setdefault((r["intent"], json.dumps(r["params"], sort_keys=True)), []).append(r)
    out = a.out or os.path.join(RES, "pairs", "touchstone_pairs.jsonl")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    n = 0
    with open(out, "w") as f:
        for (intent, ps), grp in sorted(by.items()):
            good = [r for r in grp if r["label"] == "correct"]
            bad = [r for r in grp if r["label"] != "correct"]
            for g in good:
                for b in bad:
                    f.write(json.dumps({"intent": intent, "prompt": ps, "chosen": json.dumps(g["answer"]),
                                        "rejected": json.dumps(b["answer"]), "why_chosen": g["why"],
                                        "why_rejected": f"{b['label']}: {b['why']}"}) + "\n")
                    n += 1
    print(f"{n} pairs -> {out}")
    if a.anjoman:
        # Anjoman Evaluate upload format: one JSON object per line, {prompt, chosen, rejected}; one file per intent
        d = os.path.join(os.path.dirname(out), "anjoman")
        os.makedirs(d, exist_ok=True)
        counts = {}
        for line in open(out):
            p = json.loads(line)
            cut = lambda t: t if len(t) <= 4000 else t[:4000] + " …[truncated; the judge reads only the first 512 tokens]"
            row = {"prompt": question(p["intent"], json.loads(p["prompt"])), "chosen": cut(p["chosen"]), "rejected": cut(p["rejected"])}
            with open(os.path.join(d, f"{p['intent']}.jsonl"), "a" if counts.get(p["intent"]) else "w") as f:
                f.write(json.dumps(row) + "\n")
            counts[p["intent"]] = counts.get(p["intent"], 0) + 1
        for i, c in sorted(counts.items()):
            print(f"  anjoman/{i}.jsonl: {c} rows")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = ap.add_subparsers(dest="cmd", required=True)
    r = s.add_parser("run"); r.add_argument("--adapter", required=True); r.add_argument("--intent"); r.add_argument("--out")
    r.add_argument("--with-reference", action="store_true",
                   help="append Touchstone's truth-source reference to each task (evaluation material); GENERIC column stays without it")
    p = s.add_parser("pairs"); p.add_argument("--out")
    p.add_argument("--anjoman", action="store_true", help="also write per-intent {prompt,chosen,rejected} files for Anjoman Evaluate")
    a = ap.parse_args()
    {"run": cmd_run, "pairs": cmd_pairs}[a.cmd](a)


if __name__ == "__main__":
    main()
