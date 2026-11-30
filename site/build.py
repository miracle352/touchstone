"""Build site/index.html from site/template.html and the Board data in results/board/.

    python bench/board.py && python site/build.py

Only the fields the page shows are embedded. Every figure on the site comes from these files.
"""
import json
import sys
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

# ---- free read-only API: which miner has actually been right, per Intent (static JSON, no key, no cost)
sys.path.insert(0, os.path.join(ROOT, "ask"))
import touchstone_ask as _ts  # noqa: E402

api = os.path.join(ROOT, "site", "api")
os.makedirs(os.path.join(api, "pick"), exist_ok=True)
built = data.get("built") or __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime())
index = {"about": "Touchstone pick API. For each Intent: the miners Touchstone has checked against a public source, "
                  "ranked by the lower bound of their checked accuracy, next to the leaderboard's rank 1. "
                  "Free, read-only, static. Testnet evidence; small samples.",
         "built_utc": built, "source": "https://github.com/miracle352/touchstone",
         "usage": "GET /api/pick/<INTENT_ID>.json  (or /api/pick?intent=<INTENT_ID>)", "intents": []}
for it in _ts.intents():
    p = _ts.pick(it["intent"])
    for c in p.get("candidates", []):
        c.pop("_key", None)
    p["built_utc"] = built
    p["how_to_buy"] = ("Touchstone Ask buys from candidates[0] and checks the answer: python3 ask/touchstone_ask.py ask --intent "
                       + it["intent"] + " --params '<json>' --verify  (or the touchstone_ask MCP tool)")
    json.dump(p, open(os.path.join(api, "pick", it["intent"] + ".json"), "w"), indent=1)
    index["intents"].append({**it, "pick": (p.get("candidates") or [{}])[0].get("miner"),
                             "leaderboard_rank1": p.get("leaderboard_rank1"), "url": f"/api/pick/{it['intent']}.json"})
json.dump(index, open(os.path.join(api, "index.json"), "w"), indent=1)
print(f"site/api: {len(index['intents'])} intents")

# ---- Touchstone as a Provider: data the miner function bundles (site/api/_touchstone/) ----
def build_miner_data():
    import csv
    d = os.path.join(ROOT, "site", "api", "_touchstone")
    os.makedirs(d, exist_ok=True)
    miners = json.load(open(os.path.join(ROOT, "results", "board", "miners.json")))["rows"]
    keep = ("SANCTIONS_SCREENING_MATCH_GENERAL", "VULNERABILITY_TRIAGE_GENERAL")
    ev = {"source": "results/board/miners.json (Touchstone benchmark: paid answers checked against public sources)",
          "miners": [{k: m[k] for k in ("intent_id", "miner", "correct", "answers", "accuracy_pct", "leaderboard_rank")}
                     for m in miners if m["intent_id"] in keep]}
    json.dump(ev, open(os.path.join(d, "evidence.json"), "w"), indent=1)
    t = os.path.join(ROOT, "results", "truth")
    names = []
    for fn, col in (("ofac_sdn.csv", 1), ("ofac_cons.csv", 1), ("ofac_alt.csv", 3)):
        for row in csv.reader(open(os.path.join(t, fn), encoding="latin-1")):
            if len(row) > col and row[col].strip() and row[col].strip() != "-0-":
                names.append([row[0], row[col].strip()])
    json.dump({"snapshot": "2026-11-29", "source": "OFAC SDN.CSV, CONS_PRIM.CSV, ALT.CSV (sanctionslistservice.ofac.treas.gov)",
               "names": names}, open(os.path.join(d, "ofac_index.json"), "w"), separators=(",", ":"))
    print(f"miner data: {len(ev['miners'])} evidence rows, {len(names)} OFAC names")


build_miner_data()
