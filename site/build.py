"""Build site/index.html from site/template.html and the Board data in results/board/.

    python bench/board.py && python site/build.py

Only the fields the page shows are embedded. Every figure on the site comes from these files.
"""
import re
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

# Static JSON lives in site/data (Vercel treats site/api as functions and does not serve plain files there);
# vercel.json rewrites /api, /api/index.json, /api/pick?intent=X and /api/pick/X.json onto it.
api = os.path.join(ROOT, "site", "data")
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
print(f"site/data: {len(index['intents'])} intents")

# ---- Touchstone as a Provider: data the miner function bundles (site/api/_touchstone/) ----
def build_miner_data():
    import csv
    d = os.path.join(ROOT, "site", "api", "_touchstone")
    os.makedirs(d, exist_ok=True)
    miners = json.load(open(os.path.join(ROOT, "results", "board", "miners.json")))["rows"]
    keep = ("SANCTIONS_SCREENING_MATCH_GENERAL", "VULNERABILITY_TRIAGE_GENERAL", "VALIDATOR_PERFORMANCE_VERIFY_GENERAL")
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
    # OFAC lists crypto addresses on SDN entries ("Digital Currency Address - ETH 0x..."). SDN.CSV cuts remarks at
    # 1,000 characters, which drops addresses from the most-listed entries, so read them from SDN.XML (complete)
    # when it is present, and fall back to the CSV remarks otherwise.
    wallets, wre = [], re.compile(r"Digital Currency Address - ([A-Z0-9]+)\s+([A-Za-z0-9]+)")
    xml_path = os.path.join(t, "ofac_sdn.xml")
    if os.path.exists(xml_path):
        import xml.etree.ElementTree as ET
        ns = {"o": "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/XML"}
        for e in ET.parse(xml_path).getroot().findall("o:sdnEntry", ns):
            uid = e.findtext("o:uid", namespaces=ns)
            nm = ", ".join(x for x in (e.findtext("o:lastName", namespaces=ns), e.findtext("o:firstName", namespaces=ns)) if x)
            for i in e.findall("o:idList/o:id", ns):
                typ = i.findtext("o:idType", namespaces=ns) or ""
                if typ.startswith("Digital Currency Address"):
                    wallets.append([uid, nm, typ.replace("Digital Currency Address - ", "").strip(),
                                    (i.findtext("o:idNumber", namespaces=ns) or "").strip()])
    for fn in ([] if wallets else ["ofac_sdn.csv"]) + ["ofac_cons.csv"]:
        for row in csv.reader(open(os.path.join(t, fn), encoding="latin-1")):
            for m in wre.finditer(" ".join(row)):
                wallets.append([row[0], row[1].strip(), m.group(1), m.group(2)])
    meta_path = os.path.join(t, "lists_meta.json")
    meta = json.load(open(meta_path)) if os.path.exists(meta_path) else {}
    snap = (meta.get("ofac_sdn.xml") or {}).get("published") or "2026-11-29"
    json.dump({"snapshot": snap, "source": "OFAC SDN.XML, SDN.CSV, CONS_PRIM.CSV, ALT.CSV (sanctionslistservice.ofac.treas.gov)",
               "names": names, "wallets": wallets}, open(os.path.join(d, "ofac_index.json"), "w"), separators=(",", ":"))
    print(f"miner data: {len(ev['miners'])} evidence rows, {len(names)} OFAC names, {len(wallets)} OFAC wallet addresses"
          f" (OFAC published {snap})")
    build_other_lists(t, d, meta)


def build_other_lists(t, d, meta):
    """UN, UK and EU sanctions lists -> site/api/_touchstone/lists_index.json: [list, entry id, name] rows."""
    import xml.etree.ElementTree as ET
    rows, lists = [], {}

    def add(lst, eid, name):
        name = " ".join((name or "").split())
        if name:
            rows.append([lst, eid, name])

    p = os.path.join(t, "un.xml")
    if os.path.exists(p):
        r = ET.parse(p).getroot()
        for ind in r.iter("INDIVIDUAL"):
            eid = ind.findtext("REFERENCE_NUMBER") or ind.findtext("DATAID")
            add("UN", eid, " ".join(ind.findtext(k) or "" for k in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")))
            for a in ind.iter("INDIVIDUAL_ALIAS"):
                add("UN", eid, a.findtext("ALIAS_NAME"))
        for ent in r.iter("ENTITY"):
            eid = ent.findtext("REFERENCE_NUMBER") or ent.findtext("DATAID")
            add("UN", eid, ent.findtext("FIRST_NAME"))
            for a in ent.iter("ENTITY_ALIAS"):
                add("UN", eid, a.findtext("ALIAS_NAME"))
    p = os.path.join(t, "uk.xml")
    if os.path.exists(p):
        for des in ET.parse(p).getroot().iter("Designation"):
            eid = des.findtext("UniqueID")
            for n in des.iter("Name"):
                add("UK", eid, " ".join(n.findtext(f"Name{i}") or "" for i in range(1, 7)))
    p = os.path.join(t, "eu.xml")
    if os.path.exists(p):
        ns = "{http://eu.europa.ec/fpi/fsd/export}"
        for ent in ET.parse(p).getroot().iter(ns + "sanctionEntity"):
            eid = ent.get("euReferenceNumber") or ent.get("logicalId")
            for a in ent.iter(ns + "nameAlias"):
                add("EU", eid, a.get("wholeName"))
    seen, out = set(), []
    for lst, eid, name in rows:
        k = (lst, eid, name.lower())
        if k not in seen:
            seen.add(k)
            out.append([lst, eid, name])
    for lst, fn, label, url in (("UN", "un.xml", "UN Security Council Consolidated List", "https://main.un.org/securitycouncil/en/content/un-sc-consolidated-list"),
                                ("UK", "uk.xml", "UK Sanctions List (FCDO)", "https://www.gov.uk/government/publications/the-uk-sanctions-list"),
                                ("EU", "eu.xml", "EU Financial Sanctions consolidated list", "https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions")):
        m = meta.get(fn) or {}
        lists[lst] = {"name": label, "published": m.get("published"), "fetched_at": m.get("fetched_at"),
                      "sha256": m.get("sha256"), "about": url,
                      "entries": len({e for l_, e, _ in out if l_ == lst}), "names": sum(1 for r in out if r[0] == lst)}
    json.dump({"lists": lists, "names": out}, open(os.path.join(d, "lists_index.json"), "w"), separators=(",", ":"))
    print("other lists: " + ", ".join(f"{k} {v['entries']} entries / {v['names']} names (published {v['published']})"
                                      for k, v in lists.items()))


build_miner_data()

# ---- recorded examples for the try-it box: rank 1's real answer next to the checked answer, same question
def _summ(intent, ans):
    if not isinstance(ans, dict):
        return "no answer" if ans is None else str(ans)[:160]  # rank 1 returning nothing is shown as such
    if intent == "VULNERABILITY_TRIAGE_GENERAL":
        if ans.get("cvss_base_score") is not None:
            return f"CVSS {ans['cvss_base_score']}"
        keys = [k for k in ans if ans.get(k) not in (None, "", [], {})][:4]
        return "no CVSS score" + (f" (returned {', '.join(keys)} instead)" if keys else "")
    m = ans.get("matched")
    first = (ans.get("matches") or [None])[0]
    s = {True: "match", False: "no match", None: "no verdict (matched: null)"}[m if m in (True, False) else None]
    return s + (f": {str(first)[:140]}" if first and m else "")


_labels = json.load(open(os.path.join(ROOT, "results", "reality_labels.json")))
_ev = json.load(open(os.path.join(ROOT, "site", "api", "_touchstone", "evidence.json")))
_asks = [json.loads(l) for l in open(os.path.join(ROOT, "results", "asks.jsonl")) if l.strip()]
_r1 = {m["intent_id"]: m["miner"] for m in _ev["miners"] if m.get("leaderboard_rank") == 1}
_best = {"SANCTIONS_SCREENING_MATCH_GENERAL": "cachet-sanctions", "VULNERABILITY_TRIAGE_GENERAL": "zk-cve-triage"}
_kind = {"SANCTIONS_SCREENING_MATCH_GENERAL": ("sanctions", "name"), "VULNERABILITY_TRIAGE_GENERAL": ("cve", "cve_id")}


def _rec(a, label):
    r = (a.get("response") or {})
    rec = r.get("receipt") or {}
    return {"miner": a["miner"], "answer": _summ(a["intent"], (r.get("result") or {}).get("result")),
            "label": label.get("label") if label else None, "why": label.get("why") if label else None,
            "receipt": rec.get("receipt_hash"), "cost_usd": a.get("cost_usd"), "at": a["ts"]}


items = {}
for a in _asks:
    it = a["intent"]
    if it not in _kind or a["miner"] not in (_r1.get(it), _best[it]):
        continue
    kind, field = _kind[it]
    q = str((a.get("params") or {}).get(field) or "")
    if not q:
        continue
    key = f"{kind}|{' '.join(__import__('re').findall(r'[a-z0-9-]+', q.lower()))}"
    lab = _labels.get(f"{it}|{a['miner']}|{json.dumps(a['params'])}")
    slot = "rank1" if a["miner"] == _r1.get(it) else "checked"
    if slot == "checked" and (not lab or lab.get("label") != "correct" or _rec(a, lab)["answer"] == "no answer"):
        continue
    items.setdefault(key, {"q": q})[slot] = _rec(a, lab)
items = {k: v for k, v in items.items() if "checked" in v and "rank1" in v}
_ex = {"built_utc": built, "note": "Recorded paid answers from results/asks.jsonl with labels from results/reality_labels.json",
       "items": items}
json.dump(_ex, open(os.path.join(ROOT, "site", "api", "_touchstone", "examples.json"), "w"), indent=1)
print(f"try-it examples: {len(items)}")

# The TypeScript client, served from the site so it can be imported by URL (Deno, browsers, bundlers)
import shutil as _sh
os.makedirs(os.path.join(ROOT, "site", "sdk"), exist_ok=True)
for _f in ("touchstone.js", "touchstone.d.ts", "touchstone.ts"):
    _sh.copyfile(os.path.join(ROOT, "sdk", _f), os.path.join(ROOT, "site", "sdk", _f))
print("sdk: copied to site/sdk")
