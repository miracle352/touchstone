"""Build site/index.html from site/template.html and the Board data in results/board/.

    python bench/board.py && python site/build.py

Only the fields the page shows are embedded. Every figure on the site comes from these files.
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B = os.path.join(ROOT, "results", "board")


def rows(name):
    return json.load(open(os.path.join(B, f"{name}.json")))["rows"]


data = {
    "run": rows("run"),
    "intents": rows("intents"),
    "calibration": [{k: r[k] for k in ("offline", "network", "diff")} for r in rows("calibration")],
}
miners = rows("miners")
v = [m for m in miners if m["intent_id"] == "VULNERABILITY_TRIAGE_GENERAL"]
best = max(v, key=lambda m: (m["accuracy_pct"], m["answers"], -(m["leaderboard_rank"] or 99)))
r1 = next(m for m in v if m["leaderboard_rank"] == 1)
data["vuln_pick"] = {"best_miner": best["miner"], "best_rank": best["leaderboard_rank"], "best_correct": best["correct"],
                     "best_n": best["answers"], "r1_correct": r1["correct"], "r1_n": r1["answers"]}
log = [json.loads(l) for l in open(os.path.join(ROOT, "results", "touchstone_ask.jsonl")) if l.strip()]
log = [d for d in log if d.get("picked")]
data["ask_log"] = [{"ts": d["ts"], "params": d["params"], "picked": d["picked"], "why": d["why"],
                    "leaderboard_would_pick": d["leaderboard_would_pick"], "leaderboard_pick_checked": d["leaderboard_pick_checked"],
                    "answer": d["answer"], "verified": d.get("verified"), "cost_usd": d["cost_usd"],
                    "receipt_hash": (d.get("receipt") or {}).get("receipt_hash")} for d in log]
tpl = open(os.path.join(ROOT, "site", "template.html")).read()
blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
out = tpl.replace("/*__DATA__*/null", blob)
assert out != tpl, "placeholder not found"
open(os.path.join(ROOT, "site", "index.html"), "w").write(out)
print(f"site/index.html: {len(out)} bytes")
