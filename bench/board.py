"""Build the Touchstone Board's data files from committed results (free, offline).

    python bench/board.py        # writes results/board/{intents,miners,calibration,evidence,run}.json

Each file is {"rows": [...], "meta": [...]}; meta carries this script's own text so every number on the
Board can be traced to the code and the results files it was computed from.

Verdict per Intent (rank 1 = the miner the network routes to):
  Holds   rank-1 accuracy within 0.10 of the most accurate miner we checked
  Broken  rank-1 accuracy below 0.50
  Shaky   anything in between
GENERIC AUC is shown only when there are at least 3 answers that were not correct.
"""
from __future__ import annotations

import json
import os
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results")
OUT = os.path.join(RES, "board")

TRUTH = {
    "ACADEMIC_SEARCH_GENERAL": "Returned papers are on topic and exist in OpenAlex or Crossref",
    "DNS_RECORD_LOOKUP_GENERAL": "DNS-over-HTTPS (dns.google), checked right after each ask",
    "FACT_CHECK_GENERAL": "Claims with a settled answer (e.g. capital of Nigeria is Abuja)",
    "MACRO_ECONOMIC_INDICATOR_GENERAL": "World Bank unemployment, ILO-modelled or national, within 0.5 pp",
    "ONCHAIN_TX_LOOKUP_GENERAL": "Ethereum mainnet RPC (transaction + receipt)",
    "SANCTIONS_SCREENING_MATCH_GENERAL": "OFAC SDN, alias and consolidated lists",
    "VULNERABILITY_TRIAGE_GENERAL": "NVD CVSS v3 base score (NVD or the CNA's)",
    "WEATHER_FORECAST_VERIFY_GENERAL": "Open-Meteo historical archive, max temperature within 2 °C",
    "VALIDATOR_PERFORMANCE_VERIFY_GENERAL": "Ethereum beacon chain, finalized state (public beacon API), exact gwei",
    "WALLET_BALANCE_CHECK_GENERAL": "Solana mainnet RPC, readings taken just before and after each ask",
}


def short(intent):
    return intent.replace("_GENERAL", "").replace("_", " ").title().replace("Dns", "DNS").replace("Onchain", "On-chain").replace("Tx", "TX")


def pct(x):
    return None if x is None else round(100 * x, 1)


def r3(x):
    return None if x is None else round(float(x), 3)


def verdict(r1, best):
    if r1 is None:
        return "Not checked"
    if r1 >= best - 0.10:
        return "Holds"
    if r1 < 0.50:
        return "Broken"
    return "Shaky"


def main():
    code = open(os.path.abspath(__file__)).read()
    meta = [{"label": "board.py", "value": code, "type": "code", "lang": "python"},
            {"label": "Inputs", "value": "results/reality_v1.json, results/reality_labels.json, results/calibration_vs_history.json, results/asks.jsonl, results/history/*.json"}]
    rep = json.load(open(os.path.join(RES, "reality_v1.json")))
    labels = json.load(open(os.path.join(RES, "reality_labels.json")))
    calib = json.load(open(os.path.join(RES, "calibration_vs_history.json")))
    hist = {}
    for fn in os.listdir(os.path.join(RES, "history")):
        i = fn[:-5]
        by = {}
        for r in json.load(open(os.path.join(RES, "history", fn)))["scores"]:
            if r.get("adapter_hash", "").startswith("2d70a848") and not r.get("failure_reason"):
                by.setdefault(r["miner_slug"], []).append(r["score"])
        hist[i] = {m: sum(v) / len(v) for m, v in by.items()}

    intents, miners = [], []
    for intent, r in sorted(rep["intents"].items()):
        n_not = r["n_not_correct"]
        intents.append({
            "intent": short(intent), "intent_id": intent, "answers": r["n_answers"],
            "rank1_miner": r["rank1_miner"], "rank1_accuracy_pct": pct(r["rank1_accuracy"]), "rank1_answers": r["rank1_n"],
            "best_accuracy_pct": pct(r["best_accuracy"]), "most_accurate": ", ".join(r["most_accurate"]),
            "generic_auc": round(r["generic_auc_correct_vs_not"], 2) if n_not >= 3 and r["generic_auc_correct_vs_not"] is not None else None,
            "not_correct": n_not,
            "verdict": verdict(r["rank1_accuracy"], r["best_accuracy"]), "checked_against": TRUTH.get(intent, "")})
        for t in r["miners"]:
            miners.append({"intent": short(intent), "intent_id": intent, "miner": t["miner"],
                           "leaderboard_rank": t["leaderboard_rank"], "leaderboard_score": r3(t["leaderboard_score"]),
                           "history_mean": r3(hist.get(intent, {}).get(t["miner"])),
                           "answers": t["n"], "correct": t["correct"], "wrong": t["wrong"], "abstain": t["abstain"],
                           "empty": t["empty"], "accuracy_pct": pct(t["accuracy"]), "generic_mean": r3(t["generic_mean"])})

    calibration = [{"intent": short(m["intent"]), "miner": m["miner"], "offline": r3(m["ours"]), "network": r3(m["history_mean"]),
                    "network_sd": r3(m["history_sd"]), "offline_answers": m["n_ours"], "epochs": m["n_epochs"],
                    "diff": r3(m["ours"] - m["history_mean"])} for m in calib["miners"]]

    evidence = []
    for k, v in sorted(labels.items()):
        if v["label"] == "unlabeled":
            continue
        p = v["params"]
        inp = p.get("cve_id") or p.get("name") or p.get("claim") or p.get("query") or (
            f"{p['country']} {p['year']}" if "country" in p else None) or (
            f"{p['tx_hash'][:12]}…" if "tx_hash" in p else None) or (
            f"{p['location']} {p['date']}" if "date" in p else None) or json.dumps(p)
        if "record_type" in p:
            inp = f"{p['name']} {p['record_type']}"
        evidence.append({"intent": short(v["intent"]), "miner": v["miner"], "input": inp, "label": v["label"],
                         "why": v["why"][:220]})

    asks = [json.loads(l) for l in open(os.path.join(RES, "asks.jsonl")) if l.strip()]
    paid = [a for a in asks if a.get("http", 0) < 400]
    lb = json.load(open(os.path.join(RES, "leaderboard_snapshot.json")))
    run = [{"paid_answers": len(paid), "free_failures": len(asks) - len(paid),
            "spent_usd": round(sum(float(a.get("cost_usd") or 0) for a in asks), 2), "budget_usd": 5.0,
            "labelled_answers": len(evidence), "intents": len(intents),
            "leaderboard_epoch": lb["epoch"], "leaderboard_fetched_at": lb.get("fetched_at"),
            "calibration_mae": r3(calib["mae"]), "calibration_within_005": calib["within_0.05"],
            "calibration_miners": calib["n_miners"], "calibration_spearman": calib["spearman"],
            "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}]

    os.makedirs(OUT, exist_ok=True)
    for name, rows in (("intents", intents), ("miners", miners), ("calibration", calibration),
                       ("evidence", evidence), ("run", run)):
        json.dump({"rows": rows, "meta": meta}, open(os.path.join(OUT, f"{name}.json"), "w"), indent=1)
        print(f"{name}: {len(rows)} rows")


if __name__ == "__main__":
    main()
