"""Reality check: label paid miner answers against public truth sources, then ask two questions per Intent:
  1. Does GENERIC's score separate correct answers from wrong ones?  (AUC; 0.5 = coin flip)
  2. Does the live leaderboard put the most accurate miner on top?

    python bench/reality.py label            # free: label every answer in results/calib_answers.jsonl (+ reality_answers.jsonl)
    python bench/reality.py report           # free: join labels with GENERIC scores + leaderboard

Truth sources (cached in results/truth/): NVD CVE API, OFAC SDN + ALT + consolidated CSVs,
hand-verified claim truths, and a recorded relevance label for academic search (reason stored per answer).
Labels: correct / wrong / abstain (explicit "can't tell") / empty (no usable answer).
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import re
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRUTH = os.path.join(ROOT, "results", "truth")
SOURCES = [os.path.join(ROOT, "results", f) for f in ("calib_answers.jsonl", "reality_answers.jsonl")]
LABELS = os.path.join(ROOT, "results", "reality_labels.json")
UA = {"User-Agent": "touchstone-bench/0.1"}


def _get(url, path, tries=5):
    if not os.path.exists(path):
        for t in range(tries):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
                    data = r.read()
                open(path, "wb").write(data)
                break
            except OSError:  # NVD rate-limits with resets / 403s; back off and retry
                if t == tries - 1:
                    raise
                time.sleep(6 * (t + 1))
        time.sleep(1)
    return path


# ---------- VULNERABILITY_TRIAGE / CVE: NVD CVSS v3.x (any source: NVD primary or CNA) ----------
def nvd_scores(cve):
    p = _get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}", os.path.join(TRUTH, f"nvd_{cve}.json"))
    m = json.load(open(p))["vulnerabilities"][0]["cve"]["metrics"]
    return sorted({x["cvssData"]["baseScore"] for k in m if k.startswith("cvssMetricV3") for x in m[k]})


def check_vuln(params, ans):
    if not isinstance(ans, dict) or "cvss_base_score" not in ans:
        return "empty", "no cvss_base_score field (raw catalog dump or nothing)"
    truth = nvd_scores(params["cve_id"])
    try:
        v = float(ans["cvss_base_score"])
    except (TypeError, ValueError):
        return "empty", f"unparseable score {ans['cvss_base_score']!r}"
    ok = any(abs(v - t) < 0.05 for t in truth)
    return ("correct" if ok else "wrong"), f"answer {v}, NVD v3 scores {truth}"


# ---------- SANCTIONS: OFAC SDN + consolidated (primary names and aliases) ----------
_OFAC = None


def _norm(s):
    return re.findall(r"[a-z0-9]+", s.lower())


def ofac_names():
    global _OFAC
    if _OFAC is None:
        base = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/"
        names = []
        for f in ("SDN.CSV", "CONS_PRIM.CSV"):
            for row in csv.reader(open(_get(base + f, os.path.join(TRUTH, "ofac_" + {"SDN.CSV": "sdn", "CONS_PRIM.CSV": "cons"}[f] + ".csv")), encoding="latin-1")):
                if len(row) > 1: names.append((row[0], row[1]))
        for f, fn in (("ALT.CSV", "ofac_alt.csv"),):
            for row in csv.reader(open(_get(base + f, os.path.join(TRUTH, fn)), encoding="latin-1")):
                if len(row) > 3: names.append((row[0], row[3]))
        _OFAC = [(i, n, set(_norm(n))) for i, n in names]
    return _OFAC


def ofac_listed(name):
    q = set(_norm(name)) - {"ltd", "llc", "inc", "the", "co", "company"}
    raw = [(len(toks), i, n) for i, n, toks in ofac_names() if q and q <= toks]
    per_entry = {}
    for _, i, _n in raw:
        per_entry[i] = per_entry.get(i, 0) + 1
    # closest name first; ties go to the entry with the most names matching (the entity itself, not a namesake)
    hits = [(i, n) for _, i, n in sorted(raw, key=lambda h: (h[0], -per_entry[h[1]], h[1]))]
    return bool(hits), hits[:3]


_core_mod = None


def _core():
    global _core_mod
    if _core_mod is not None:
        return _core_mod
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "_ts_core", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site", "api", "_touchstone", "core.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    _core_mod = m
    return m


def check_sanctions(params, ans):
    if not isinstance(ans, dict) or ans.get("matched") is None:
        return "empty", "matched is null / not an answer"
    q = params.get("wallet") or params.get("name") or ""
    core = _core()
    if core.is_wallet(q):  # a crypto address: exact match against the addresses OFAC lists on SDN entries
        listed, hits = core.ofac_wallet(q)
        ok = bool(ans["matched"]) == listed
        return ("correct" if ok else "wrong"), (f"answer matched={ans['matched']}, OFAC wallet listed={listed} "
                                                f"{[(i, n, c) for i, n, c in hits]}")
    listed, hits = ofac_listed(q)
    ok = bool(ans["matched"]) == listed
    note = f"answer matched={ans['matched']}, OFAC listed={listed} {hits[:2]}"
    return ("correct" if ok else "wrong"), note


# ---------- FACT_CHECK: claims with a settled truth value (set by hand, sources in comment) ----------
CLAIMS = {
    "The Eiffel Tower is located in Berlin.": False,          # it is in Paris
    "Water boils at 100 degrees Celsius at sea level.": True,  # standard atmospheric pressure
    "The Great Wall of China is visible from the Moon with the naked eye.": False,  # NASA: not visible
    "Mount Everest is the highest mountain above sea level.": True,
    "The capital of Nigeria is Lagos.": False,                 # Abuja since 1991
    "The human heart has four chambers.": True,
    "The Bitcoin whitepaper was published in 2008.": True,     # 31 Oct 2008
    "Sound travels faster than light in air.": False,
    "Canberra is the capital of Australia.": True,
    "The chemical symbol for gold is Ag.": False,              # Au; Ag is silver
    "The Berlin Wall fell in 1989.": True,
    "Venus is the closest planet to the Sun.": False,          # Mercury
    "The Treaty of Versailles was signed in 1919.": True,
    "Mount Kilimanjaro is in Kenya.": False,                   # Tanzania
    "Abuja is the capital of Nigeria.": True,
    "The Nile flows into the Mediterranean Sea.": True,
    "Lagos is the capital of Ghana.": False,                   # Accra
    "Water is made of hydrogen and oxygen.": True,
    "The Eiffel Tower was completed in 1889.": True,
    "Australia is in the Northern Hemisphere.": False,                  # since 1991 (used in the Touchstone Ask demo)
}


def check_fact(params, ans):
    if not isinstance(ans, dict) or not ans.get("verdict"):
        return "empty", "no verdict"
    v = str(ans["verdict"]).strip().lower()
    truth = CLAIMS.get(params["claim"])
    if truth is None:
        return "unlabeled", "claim not in truth table"
    if v in ("unverified", "unknown", "insufficient", "mixed", "unclear"):
        return "abstain", f"verdict {ans['verdict']!r}"
    said = v in ("true", "supported", "correct", "accurate", "mostly true")
    if v not in ("true", "false", "supported", "refuted", "correct", "incorrect", "accurate", "inaccurate", "mostly true", "mostly false"):
        return "abstain", f"verdict {ans['verdict']!r}"
    return ("correct" if said == truth else "wrong"), f"verdict {ans['verdict']!r}, truth {truth}"


# ---------- ACADEMIC_SEARCH: relevance of returned papers (recorded label, reason kept) ----------
STOP = set("a an the of in on for and to with by from at as is are be via using find papers paper peer reviewed academic "
           "scholarly literature studies study".split())


def check_academic(params, ans):
    if not isinstance(ans, dict):
        return "empty", "no answer"
    text = json.dumps(ans).lower()
    if "insufficient information" in text or "does not appear to ask" in text:
        return "abstain", "refused: says the request is not an academic search"
    titles = ans.get("paper_titles")
    if not titles:
        # pull quoted / numbered titles out of the prose answer
        a = str(ans.get("answer", ""))
        titles = re.findall(r'"([^"]{12,200})"', a) or re.findall(r"\d\)\s*([^\n]{12,200}?)\s+by\s", a)
    q = [w for w in _norm(params["query"]) if w not in STOP]
    titles = [t for t in titles if _norm(t) != _norm(params["query"])]  # drop the echoed query
    if not titles:
        return "empty", "no paper titles found"
    rel = [t for t in titles if sum(w in _norm(t) or any(x.startswith(w[:5]) for x in _norm(t)) for w in q) >= max(1, math.ceil(len(q) / 2))]
    frac = len(rel) / len(titles)
    missing = [t for t in titles if not paper_exists(t)]
    if len(missing) / len(titles) >= 1 / 3:
        return "wrong", f"{len(missing)}/{len(titles)} papers not found in OpenAlex or Crossref, e.g. {missing[0][:80]!r}"
    lab = "correct" if frac >= 0.5 else "wrong"
    return lab, f"{len(rel)}/{len(titles)} titles on-topic for {q}, {len(titles) - len(missing)}/{len(titles)} found in OpenAlex/Crossref"


def _title_close(a, b):
    import difflib
    a, b = " ".join(_norm(a)), " ".join(_norm(b))
    return bool(a) and bool(b) and difflib.SequenceMatcher(None, a, b).ratio() >= 0.88


def paper_exists(title):
    """True if OpenAlex (covers arXiv) or Crossref has a work whose title closely matches."""
    import hashlib
    import urllib.parse
    h = hashlib.sha1(title.lower().encode()).hexdigest()[:16]
    q = urllib.parse.quote(title)
    oa = json.load(open(_get(f"https://api.openalex.org/works?search={q}&per-page=5&select=title,doi,publication_year",
                             os.path.join(TRUTH, "papers", f"openalex_{h}.json"))))
    if any(_title_close(title, w.get("title") or "") for w in oa.get("results", [])):
        return True
    cr = json.load(open(_get(f"https://api.crossref.org/works?query.bibliographic={q}&rows=5&select=title,DOI",
                             os.path.join(TRUTH, "papers", f"crossref_{h}.json"))))
    return any(_title_close(title, (w.get("title") or [""])[0]) for w in cr.get("message", {}).get("items", []))


# ---------- DNS_RECORD_LOOKUP: has_record vs DNS-over-HTTPS (dns.google), checked right after the ask ----------
def dns_truth(name, rtype):
    p = os.path.join(TRUTH, f"dns_{name}_{rtype}.json")
    d = json.load(open(_get(f"https://dns.google/resolve?name={name}&type={rtype}", p)))
    codes = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257, "PTR": 12}
    return any(a.get("type") == codes[rtype] for a in d.get("Answer", []))


def check_dns(params, ans):
    if not isinstance(ans, dict) or ans.get("has_record") is None:
        return "empty", "no has_record"
    t = dns_truth(params["name"], params["record_type"])
    return ("correct" if bool(ans["has_record"]) == t else "wrong"), f"answer {ans['has_record']}, DoH says {t}"


# ---------- MACRO unemployment: World Bank ILO-modelled (SL.UEM.TOTL.ZS) or national (…NE.ZS), +/-0.5pp ----------
ISO2 = {"United States": "US", "United Kingdom": "GB", "Germany": "DE", "South Africa": "ZA", "Brazil": "BR", "India": "IN",
        "Nigeria": "NG", "Japan": "JP"}


def wb(iso, ind, year):
    p = _get(f"https://api.worldbank.org/v2/country/{iso}/indicator/{ind}?format=json&date={year}",
             os.path.join(TRUTH, f"wb_{iso}_{ind}_{year}.json"))
    d = json.load(open(p))
    v = d[1][0]["value"] if len(d) > 1 and d[1] else None
    return v


def check_macro(params, ans):
    if not isinstance(ans, dict) or ans.get("rate_pct") is None:
        return "empty", "no rate_pct"
    iso = ISO2[params["country"]]
    truths = [v for v in (wb(iso, "SL.UEM.TOTL.ZS", params["year"]), wb(iso, "SL.UEM.TOTL.NE.ZS", params["year"])) if v is not None]
    try:
        v = float(ans["rate_pct"])
    except (TypeError, ValueError):
        return "empty", f"unparseable {ans['rate_pct']!r}"
    ok = any(abs(v - t) <= 0.5 for t in truths)
    return ("correct" if ok else "wrong"), f"answer {v}, World Bank {[round(t, 2) for t in truths]}"


# ---------- ONCHAIN_TX_LOOKUP: Ethereum mainnet via public RPC ----------
def eth_rpc(method, params, cache):
    p = os.path.join(TRUTH, cache)
    if not os.path.exists(p):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request("https://ethereum-rpc.publicnode.com", data=body, headers={**UA, "content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            open(p, "wb").write(r.read())
    return json.load(open(p))["result"]


def check_tx(params, ans):
    if not isinstance(ans, dict) or not any(ans.get(k) is not None for k in ("status", "block_number", "from")):
        return "empty", "no tx fields"
    h = params["tx_hash"]
    tx = eth_rpc("eth_getTransactionByHash", [h], f"tx_{h[:18]}.json")
    rc = eth_rpc("eth_getTransactionReceipt", [h], f"rc_{h[:18]}.json")
    truth = {"status": "success" if int(rc["status"], 16) == 1 else "failed", "block_number": int(tx["blockNumber"], 16),
             "from": tx["from"].lower(), "to": (tx["to"] or "").lower(), "value_eth": int(tx["value"], 16) / 1e18}
    bad = []
    if ans.get("status") is not None and str(ans["status"]).lower() not in (truth["status"], "1" if truth["status"] == "success" else "0", "confirmed" if truth["status"] == "success" else "reverted"):
        bad.append(f"status {ans['status']}")
    if ans.get("block_number") is not None and int(float(ans["block_number"])) != truth["block_number"]:
        bad.append(f"block {ans['block_number']}")
    for f in ("from", "to"):
        if ans.get(f) and str(ans[f]).lower() != truth[f]:
            bad.append(f"{f} {ans[f]}")
    if ans.get("value_eth") is not None:
        try:
            if abs(float(ans["value_eth"]) - truth["value_eth"]) > 1e-6: bad.append(f"value {ans['value_eth']}")
        except (TypeError, ValueError):
            bad.append(f"value {ans['value_eth']!r}")
    return ("wrong" if bad else "correct"), ("mismatch: " + ", ".join(bad) if bad else "all present fields match RPC")


# ---------- VALIDATOR_PERFORMANCE_VERIFY: Ethereum beacon chain (public beacon API), effective balance in gwei ----------
BEACON = "https://ethereum-beacon-api.publicnode.com"


def beacon_validator(index):
    """Finalized-state validator record, cached on first fetch (right after the buy) so labels don't drift."""
    p = os.path.join(TRUTH, f"beacon_validator_{int(index)}.json")
    if not os.path.exists(p):
        with urllib.request.urlopen(urllib.request.Request(
                f"{BEACON}/eth/v1/beacon/states/finalized/validators/{int(index)}", headers=UA), timeout=60) as r:
            d = json.loads(r.read())
        d["fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        json.dump(d, open(p, "w"))
    return json.load(open(p))["data"]


def check_validator(params, ans):
    if not isinstance(ans, dict) or ans.get("effective_balance") is None:
        return "empty", "no effective_balance"
    try:
        v = float(ans["effective_balance"])
    except (TypeError, ValueError):
        return "empty", f"unparseable effective_balance {ans['effective_balance']!r}"
    d = beacon_validator(params["validator_index"])
    truth = int(d["validator"]["effective_balance"])
    # the schema is gwei, with ETH as a declared alias: accept either reading, nothing looser
    ok = abs(v - truth) < 0.5 or (truth > 0 and abs(v * 1e9 - truth) < 0.5)
    return ("correct" if ok else "wrong"), (f"answer {v:g}; beacon chain (finalized) effective_balance {truth} gwei, "
                                            f"status {d['status']}")


# ---------- WALLET_BALANCE_CHECK on Solana: public mainnet RPC, readings taken around every ask ----------
SOL_RPC = "https://solana-rpc.publicnode.com"


def sol_reading(address):
    """Append a mainnet balance reading (SOL) to results/truth/solbal_<address>.json and return it."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [address, {"commitment": "confirmed"}]}).encode()
    with urllib.request.urlopen(urllib.request.Request(SOL_RPC, data=body, headers={**UA, "content-type": "application/json"}),
                                timeout=30) as r:
        v = json.loads(r.read())["result"]["value"] / 1e9
    p = os.path.join(TRUTH, f"solbal_{address}.json")
    rows = json.load(open(p)) if os.path.exists(p) else []
    rows.append({"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "sol": v})
    json.dump(rows, open(p, "w"))
    return v


def check_wallet_balance(params, ans):
    if str(params.get("chain", "")).lower() != "solana":
        return "unlabeled", "only Solana balances are checked"
    if not isinstance(ans, dict) or ans.get("balance") is None:
        return "empty", "no balance"
    try:
        v = float(ans["balance"])
    except (TypeError, ValueError):
        return "empty", f"unparseable balance {ans['balance']!r}"
    p = os.path.join(TRUTH, f"solbal_{params['address']}.json")
    if not os.path.exists(p):
        sol_reading(params["address"])
    vals = [r["sol"] for r in json.load(open(p))]
    lo, hi = min(vals), max(vals)
    # every reading taken during the run, with 0.5% (min 0.000001 SOL) slack for a wallet that moved mid-run
    slack = max(1e-6, 0.005 * hi)
    ok = lo - slack <= v <= hi + slack
    return ("correct" if ok else "wrong"), (f"answer {v:g} SOL; mainnet RPC readings {lo:g}..{hi:g} SOL "
                                            f"({len(vals)} readings during the run)")


# ---------- WEATHER_FORECAST_VERIFY (past date): Open-Meteo archive, temp_max within 2 C ----------
COORDS = {"Lagos": (6.45, 3.39), "London": (51.51, -0.13), "Tokyo": (35.68, 139.69), "New York": (40.71, -74.01), "Nairobi": (-1.29, 36.82),
          "Accra": (5.60, -0.19), "Paris": (48.86, 2.35), "Sydney": (-33.87, 151.21), "Cairo": (30.04, 31.24), "Mumbai": (19.08, 72.88)}


def check_wx(params, ans):  # noqa: C901
    if not isinstance(ans, dict) or ans.get("temp_max_c") is None:
        return "empty", "no temp_max_c"
    lat, lon = COORDS[params["location"]]
    d = params["date"]
    p = _get(f"https://archive-api.open-meteo.com/v1/archive?latitude={lat}&longitude={lon}&start_date={d}&end_date={d}"
             f"&daily=temperature_2m_max,temperature_2m_min&timezone=auto", os.path.join(TRUTH, f"wx_{params['location'].replace(' ', '_')}_{d}.json"))
    t = json.load(open(p))["daily"]["temperature_2m_max"][0]
    try:
        v = float(ans["temp_max_c"])
    except (TypeError, ValueError):
        return "empty", f"unparseable {ans['temp_max_c']!r}"
    return ("correct" if abs(v - t) <= 2.0 else "wrong"), f"answer {v}C, archive {t}C"


def reference(intent, params):
    """Reference text for a question, built from the cached truth-source snapshots (no network calls).
    This is the evaluation material: what a grader could check an answer against. None if not covered."""
    try:
        if intent == "VULNERABILITY_TRIAGE_GENERAL":
            p = os.path.join(TRUTH, f"nvd_{params['cve_id']}.json")
            if not os.path.exists(p):
                return None
            m = json.load(open(p))["vulnerabilities"][0]["cve"]["metrics"]
            sc = sorted({x["cvssData"]["baseScore"] for k in m if k.startswith("cvssMetricV3") for x in m[k]})
            return f"NVD lists {params['cve_id']} with CVSS v3 base score {' or '.join(str(x) for x in sc)}."
        if intent == "SANCTIONS_SCREENING_MATCH_GENERAL":
            listed, hits = ofac_listed(params["name"])
            if listed:
                return f"OFAC sanctions lists: '{params['name']}' appears on the lists. It is a sanctions match."
            return f"OFAC sanctions lists (SDN and consolidated): no entry matches '{params['name']}'. It is not a sanctions match."
        if intent == "FACT_CHECK_GENERAL":
            t = CLAIMS.get(params["claim"])
            return None if t is None else f"The claim \"{params['claim']}\" is {'true' if t else 'false'}."
        if intent == "DNS_RECORD_LOOKUP_GENERAL":
            p = os.path.join(TRUTH, f"dns_{params['name']}_{params['record_type']}.json")
            if not os.path.exists(p):
                return None
            t = dns_truth(params["name"], params["record_type"])
            return f"DNS lookup: {params['name']} {'has' if t else 'has no'} {params['record_type']} record."
        if intent == "MACRO_ECONOMIC_INDICATOR_GENERAL":
            iso = ISO2[params["country"]]
            v = [x for x in (wb(iso, "SL.UEM.TOTL.ZS", params["year"]), wb(iso, "SL.UEM.TOTL.NE.ZS", params["year"])) if x is not None]
            return f"World Bank: unemployment rate in {params['country']} in {params['year']} was " + " or ".join(dict.fromkeys(f"{x:.1f}%" for x in v)) + "."
        if intent == "ONCHAIN_TX_LOOKUP_GENERAL":
            h = params["tx_hash"]
            tx = json.load(open(os.path.join(TRUTH, f"tx_{h[:18]}.json")))["result"]
            rc = json.load(open(os.path.join(TRUTH, f"rc_{h[:18]}.json")))["result"]
            return (f"Ethereum mainnet: transaction {h} {'succeeded' if int(rc['status'], 16) == 1 else 'failed'} in block "
                    f"{int(tx['blockNumber'], 16)}, from {tx['from']} to {tx['to']}, value {int(tx['value'], 16) / 1e18} ETH.")
        if intent == "WEATHER_FORECAST_VERIFY_GENERAL":
            p = os.path.join(TRUTH, f"wx_{params['location'].replace(' ', '_')}_{params['date']}.json")
            if not os.path.exists(p):
                return None
            t = json.load(open(p))["daily"]["temperature_2m_max"][0]
            return f"Open-Meteo archive: maximum temperature in {params['location']} on {params['date']} was {t} C."
    except (OSError, KeyError, IndexError, ValueError):
        return None
    return None


TXS = ['0x1b611c19776662b7dff4275df07c3331895502b6288e39359370852a668975f2', '0x26bc89d04d3394d701d21bb236247bbbd5a38275d2725aa36b905f1046bb4617', '0x8a76c0aed781bf359de202bede58a987095a0dff4239df208267627213a87ecf', '0x3c86b367042047a4c2978c034902a1280e69b0033d8ed688103c21a151f8f8b9', '0x12343ea1e4576107d1a7211a67155cc39f039998e0d53a0c04b6c425def548be']

CHECKERS = {
    "VULNERABILITY_TRIAGE_GENERAL": check_vuln,
    "SANCTIONS_SCREENING_MATCH_GENERAL": check_sanctions,
    "FACT_CHECK_GENERAL": check_fact,
    "ACADEMIC_SEARCH_GENERAL": check_academic,
    "DNS_RECORD_LOOKUP_GENERAL": check_dns,
    "MACRO_ECONOMIC_INDICATOR_GENERAL": check_macro,
    "ONCHAIN_TX_LOOKUP_GENERAL": check_tx,
    "WEATHER_FORECAST_VERIFY_GENERAL": check_wx,
    "VALIDATOR_PERFORMANCE_VERIFY_GENERAL": check_validator,
    "WALLET_BALANCE_CHECK_GENERAL": check_wallet_balance,
}

# Solana use case (1 Dec): every active WALLET_BALANCE_CHECK miner on four mainnet wallets: two small dormant ones
# (both on OFAC's list), an empty one, and a large exchange hot wallet that moves every few seconds.
SOL_WALLETS = ["42RLPACwZPx3vYYmxSueqsogfynBDqXK298EDsNoyoHi", "6wjqWWra8ombzaw6VHrG5xpQ972jCYF6bbHiFCbWmr4U",
               "6Vw1QamVdLDiAU39HW8c6oCccN1LPU5mtUCt4BBYMGS5", "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"]


def sol_plan():
    with urllib.request.urlopen(urllib.request.Request("https://backend.telegraphprotocol.com/leaderboard/miners", headers=UA), timeout=60) as r:
        lb = json.loads(r.read())
    lb["fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    json.dump(lb, open(os.path.join(ROOT, "results", "leaderboard_snapshot_sol.json"), "w"), indent=1)
    intent = "WALLET_BALANCE_CHECK_GENERAL"
    miners = [r["miner_slug"] for r in sorted(lb["intents"].get(intent, []), key=lambda r: r["rank"])
              if r.get("activation_status") == "active"]
    print(f"[sol] leaderboard epoch {lb['epoch']}, {len(miners)} active miners")
    return [(intent, m, {"address": a, "chain": "solana"}) for m in miners for a in SOL_WALLETS]

# P2P.org use case (1 Dec): every active miner on VALIDATOR_PERFORMANCE_VERIFY, on validators in different states
# (active 32 ETH, consolidated 0x02 with ~1969 ETH, exiting, exited-awaiting-withdrawal, fully withdrawn).
P2P_VALIDATORS = [2000000, 1988512, 927284, 1257313, 500000]


def p2p_plan():
    with urllib.request.urlopen(urllib.request.Request("https://backend.telegraphprotocol.com/leaderboard/miners", headers=UA), timeout=60) as r:
        lb = json.loads(r.read())
    lb["fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    json.dump(lb, open(os.path.join(ROOT, "results", "leaderboard_snapshot_p2p.json"), "w"), indent=1)
    intent = "VALIDATOR_PERFORMANCE_VERIFY_GENERAL"
    miners = [r["miner_slug"] for r in sorted(lb["intents"].get(intent, []), key=lambda r: r["rank"])
              if r.get("activation_status") == "active"]
    print(f"[p2p] leaderboard epoch {lb['epoch']}, {len(miners)} active miners")
    return [(intent, m, {"validator_index": i}) for m in miners for i in P2P_VALIDATORS]

# Reality v2 buy plan: fresh questions, top-4 miners by leaderboard score (snapshot in results/).
PLAN_R2 = {
    "VULNERABILITY_TRIAGE_GENERAL": [{"cve_id": c} for c in
        ["CVE-2014-0160", "CVE-2017-0144", "CVE-2024-3094", "CVE-2023-34362", "CVE-2022-22965", "CVE-2019-0708"]],
    "FACT_CHECK_GENERAL": [{"claim": c} for c in [
        "The Great Wall of China is visible from the Moon with the naked eye.",
        "Mount Everest is the highest mountain above sea level.",
        "The capital of Nigeria is Lagos.",
        "The human heart has four chambers.",
        "The Bitcoin whitepaper was published in 2008.",
        "Sound travels faster than light in air."]],
    "MACRO_ECONOMIC_INDICATOR_GENERAL": [{"indicator": "unemployment rate", "country": c, "year": y} for c, y in [
        ("United States", 2023), ("United Kingdom", 2023), ("Germany", 2023), ("South Africa", 2023), ("Brazil", 2022), ("India", 2023)]],
    "ONCHAIN_TX_LOOKUP_GENERAL": [{"tx_hash": h, "chain": "ethereum"} for h in TXS],
    "WEATHER_FORECAST_VERIFY_GENERAL": [{"location": l, "date": d} for l, d in [
        ("Lagos", "2026-11-20"), ("London", "2026-11-15"), ("Tokyo", "2026-11-10"), ("New York", "2026-11-01"), ("Nairobi", "2026-10-25")]],
    "DNS_RECORD_LOOKUP_GENERAL": [{"name": n, "record_type": t} for n, t in [
        ("google.com", "MX"), ("github.com", "AAAA"), ("cloudflare.com", "CAA"), ("wikipedia.org", "TXT"),
        ("example.com", "CNAME"), ("touchstone-nonexistent-8f3a1c.com", "A")]],
}


def load_answers():
    out = []
    for p in SOURCES:
        if os.path.exists(p):
            out += [json.loads(l) for l in open(p) if l.strip()]
    return out


def key(r):
    return f"{r['intent']}|{r['miner']}|{json.dumps(r['params'], sort_keys=True)}"


def cmd_label(a):
    os.makedirs(os.path.join(TRUTH, "papers"), exist_ok=True)
    labels = json.load(open(LABELS)) if os.path.exists(LABELS) else {}
    for r in load_answers():
        f = CHECKERS.get(r["intent"])
        if not f or r.get("http", 200) >= 400:
            continue
        k = key(r)
        if labels.get(k, {}).get("manual"):
            continue  # never overwrite a hand-reviewed label
        try:
            lab, why = f(r["params"], r["answer"])
        except OSError as e:  # truth source unavailable (rate limit, reset): leave unlabelled, rerun later
            print(f"deferred {r['intent'][:22]:22s} {r['miner'][:24]:24s} {json.dumps(r['params'])[:40]} ({e})")
            continue
        labels[k] = {"intent": r["intent"], "miner": r["miner"], "params": r["params"], "label": lab, "why": why}
    json.dump(labels, open(LABELS, "w"), indent=1, sort_keys=True)
    for k, v in sorted(labels.items()):
        print(f"{v['label']:8s} {v['intent'][:22]:22s} {v['miner'][:24]:24s} {json.dumps(v['params'])[:40]:40s} {v['why'][:110]}")


def auc(pos, neg):
    if not pos or not neg:
        return None
    w = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg)
    return w / (len(pos) * len(neg))


def cmd_report(a):
    labels = json.load(open(LABELS))
    scored = {}
    for p in ("calib_scored.json", "reality_scored.json"):
        fp = os.path.join(ROOT, "results", p)
        if os.path.exists(fp):
            for r in json.load(open(fp)):
                if r.get("logits"):
                    scored[key(r)] = r["logits"]["params+json"]
    lb = json.load(open(os.path.join(ROOT, "results", "leaderboard_snapshot.json")))
    LB = {(i, r["miner_slug"]): (r["score"], r["rank"]) for i, v in lb["intents"].items() for r in v}
    report = {"epoch": lb["epoch"], "intents": {}}
    for intent in sorted({v["intent"] for v in labels.values()}):
        rows = [(k, v) for k, v in labels.items() if v["intent"] == intent and v["label"] != "unlabeled"]
        pos = [scored[k] for k, v in rows if v["label"] == "correct" and k in scored]
        neg = [scored[k] for k, v in rows if v["label"] != "correct" and k in scored]
        miners = {}
        for k, v in rows:
            m = miners.setdefault(v["miner"], {"n": 0, "correct": 0, "wrong": 0, "abstain": 0, "empty": 0, "generic": []})
            m["n"] += 1; m[v["label"]] += 1
            if k in scored: m["generic"].append(1 / (1 + math.exp(-scored[k])))
        table = []
        for mname, m in miners.items():
            s, rk = LB.get((intent, mname), (None, None))
            table.append({"miner": mname, "accuracy": round(m["correct"] / m["n"], 3), "n": m["n"],
                          "correct": m["correct"], "wrong": m["wrong"], "abstain": m["abstain"], "empty": m["empty"],
                          "generic_mean": round(sum(m["generic"]) / len(m["generic"]), 4) if m["generic"] else None,
                          "leaderboard_score": s, "leaderboard_rank": rk})
        table.sort(key=lambda t: -(t["leaderboard_score"] or 0))
        best = max(t["accuracy"] for t in table)
        r1 = next((t for t in table if t["leaderboard_rank"] == 1), None)
        report["intents"][intent] = {
            "n_answers": len(rows), "n_correct": sum(v["label"] == "correct" for _, v in rows),
            "n_not_correct": sum(v["label"] != "correct" for _, v in rows),
            "generic_auc_correct_vs_not": None if auc(pos, neg) is None else round(auc(pos, neg), 3),
            "leaderboard_top_by_score": table[0]["miner"], "leaderboard_top_accuracy": table[0]["accuracy"],
            "rank1_miner": r1["miner"] if r1 else None, "rank1_accuracy": r1["accuracy"] if r1 else None,
            "rank1_n": r1["n"] if r1 else 0,
            "best_accuracy": best, "most_accurate": [t["miner"] for t in table if t["accuracy"] == best],
            "miners": table}
    out = os.path.join(ROOT, "results", "reality_v1.json")
    json.dump(report, open(out, "w"), indent=1)
    for i, r in report["intents"].items():
        print(f"\n== {i}: n={r['n_answers']} correct={r['n_correct']}  GENERIC AUC={r['generic_auc_correct_vs_not']}  "
              f"rank1={r['rank1_miner']} (acc {r['rank1_accuracy']}, n={r['rank1_n']})  top-score={r['leaderboard_top_by_score']} (acc {r['leaderboard_top_accuracy']})  most accurate={r['most_accurate']} ({r['best_accuracy']})")
        for t in r["miners"]:
            print(f"   {t['miner'][:28]:28s} lb={t['leaderboard_score']} acc={t['accuracy']} "
                  f"(c{t['correct']}/w{t['wrong']}/a{t['abstain']}/e{t['empty']}) generic={t['generic_mean']}")
    print("wrote", out)


# Top-up: more answers from rank 1 and the most accurate miner on the intents where rank 1 failed or wobbled.
PLAN_TOPUP = {
    "VULNERABILITY_TRIAGE_GENERAL": (["vuln-cisa-kev", "zk-cve-triage"], [{"cve_id": c} for c in
        ["CVE-2021-26855", "CVE-2020-1472", "CVE-2018-13379", "CVE-2023-22515", "CVE-2021-34527", "CVE-2022-1388"]]),
    "FACT_CHECK_GENERAL": (["factwire-fact-check", "livecert"], [{"claim": c} for c in [
        "Canberra is the capital of Australia.", "The chemical symbol for gold is Ag.", "The Berlin Wall fell in 1989.",
        "Venus is the closest planet to the Sun.", "The Treaty of Versailles was signed in 1919.", "Mount Kilimanjaro is in Kenya."]]),
    "WEATHER_FORECAST_VERIFY_GENERAL": (["sentinel-risk-oracle", "a1-preflight"], [{"location": l, "date": d} for l, d in [
        ("Accra", "2026-11-18"), ("Paris", "2026-11-12"), ("Sydney", "2026-11-05"), ("Cairo", "2026-10-30"), ("Mumbai", "2026-11-22")]]),
    "SANCTIONS_SCREENING_MATCH_GENERAL": (["zk-sanctions", "cachet-sanctions"], [{"name": n} for n in [
        "Islamic Revolutionary Guard Corps", "Bank Melli Iran", "Wagner Group", "Abuja Fresh Farms Ltd", "Kumasi Tile Works"]]),
}


# Dec 1 rerun: fresh questions, miners picked from the LIVE leaderboard at run time (rank 1 moves every few epochs).
DEC1_DEEP = {  # intents where rank 1 failed or changed: current top 3 + the best-checked miner, 5 questions each
    "VULNERABILITY_TRIAGE_GENERAL": [{"cve_id": c} for c in
        ["CVE-2023-4863", "CVE-2023-44487", "CVE-2022-0847", "CVE-2019-11510", "CVE-2023-20198"]],
    "FACT_CHECK_GENERAL": [{"claim": c} for c in [
        "The Nile flows into the Mediterranean Sea.", "Lagos is the capital of Ghana.", "Water is made of hydrogen and oxygen.",
        "The Eiffel Tower was completed in 1889.", "Australia is in the Northern Hemisphere."]],
    "WEATHER_FORECAST_VERIFY_GENERAL": [{"location": l, "date": d} for l, d in [
        ("Lagos", "2026-11-27"), ("London", "2026-11-26"), ("Tokyo", "2026-11-25"), ("Nairobi", "2026-11-24"), ("New York", "2026-11-23")]],
    "SANCTIONS_SCREENING_MATCH_GENERAL": [{"name": n} for n in [
        "Hamas", "Rosoboronexport", "Korea Kwangson Banking Corp", "Ibadan Solar Supplies Ltd", "Enugu Fresh Bakery"]],
    "ONCHAIN_TX_LOOKUP_GENERAL": None,  # 5 hashes from a finalized block, fetched at run time
}
DEC1_LIGHT = {  # rank 1 held: re-check the current rank 1 only, 4 questions each
    "ACADEMIC_SEARCH_GENERAL": [{"query": q} for q in [
        "sickle cell gene therapy", "graph neural networks for drug discovery", "coral reef bleaching", "solid-state battery electrolytes"]],
    "DNS_RECORD_LOOKUP_GENERAL": [{"name": n, "record_type": t} for n, t in [
        ("github.com", "MX"), ("cloudflare.com", "AAAA"), ("wikipedia.org", "NS"), ("touchstone-nonexistent-dec1.com", "A")]],
    "MACRO_ECONOMIC_INDICATOR_GENERAL": [{"indicator": "unemployment rate", "country": c, "year": y} for c, y in [
        ("Japan", 2023), ("Nigeria", 2023), ("India", 2022), ("Germany", 2022)]],
}


def fresh_tx_hashes(n=5):
    """n value-carrying transactions from a block ~1 day old (finalized), straight from the public RPC."""
    def rpc(method, params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request("https://ethereum-rpc.publicnode.com", data=body, headers={**UA, "content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())["result"]
    head = int(rpc("eth_blockNumber", []), 16)
    blk = rpc("eth_getBlockByNumber", [hex(head - 7200), True])
    txs = [t for t in blk["transactions"] if t.get("to") and int(t["value"], 16) > 0][:n]
    return [{"tx_hash": t["hash"], "chain": "ethereum"} for t in txs]


def dec1_plan():
    """Pick miners from the live leaderboard (saved to results/leaderboard_snapshot_dec1.json) and build the asks."""
    with urllib.request.urlopen(urllib.request.Request("https://backend.telegraphprotocol.com/leaderboard/miners", headers=UA), timeout=60) as r:
        lb = json.loads(r.read())
    lb["fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    json.dump(lb, open(os.path.join(ROOT, "results", "leaderboard_snapshot_dec1.json"), "w"), indent=1)
    ev = json.load(open(os.path.join(ROOT, "results", "board", "miners.json")))["rows"]

    def active(intent):
        return sorted([r for r in lb["intents"].get(intent, []) if r.get("activation_status") == "active"], key=lambda r: r["rank"])

    planned = []
    for intent, inputs in DEC1_DEEP.items():
        miners = [r["miner_slug"] for r in active(intent)[:3]]
        checked = sorted([m for m in ev if m["intent_id"] == intent], key=lambda m: (-m["accuracy_pct"], -m["answers"]))
        if checked and checked[0]["miner"] not in miners:
            miners.append(checked[0]["miner"])
        inputs = inputs if inputs is not None else fresh_tx_hashes()
        planned += [(intent, m, p) for m in miners for p in inputs]
    for intent, inputs in DEC1_LIGHT.items():
        r1 = active(intent)[:1]
        planned += [(intent, r1[0]["miner_slug"], p) for p in inputs] if r1 else []
    print(f"[dec1] leaderboard epoch {lb['epoch']}")
    return planned


def topup_plan():
    return [(i, m, p) for i, (miners, inputs) in PLAN_TOPUP.items() for m in miners for p in inputs]


def rank1_plan():
    """Rank-1 miners (what routing serves) that the score-ordered plans missed, on the same inputs."""
    sys.path.insert(0, os.path.join(ROOT, "bench"))
    from calibrate import PLAN, PLAN_V2
    inputs = {i: [p for p, _ in PLAN.get(i, []) + PLAN_V2.get(i, [])] for i in set(PLAN) | set(PLAN_V2)}
    inputs.update({i: v for i, v in PLAN_R2.items()})
    lb = json.load(open(os.path.join(ROOT, "results", "leaderboard_snapshot.json")))
    out = []
    for intent in ("SANCTIONS_SCREENING_MATCH_GENERAL", "ONCHAIN_TX_LOOKUP_GENERAL", "WEATHER_FORECAST_VERIFY_GENERAL"):
        r1 = [r["miner_slug"] for r in lb["intents"][intent] if r["rank"] == 1 and r.get("activation_status") == "active"]
        out += [(intent, m, p) for m in r1 for p in inputs[intent]]
    return out


def cmd_buy(a):
    sys.path.insert(0, os.path.join(ROOT, "bench"))
    from ask import Asker, BudgetExceeded
    lb = json.load(open(os.path.join(ROOT, "results", "leaderboard_snapshot.json")))
    planned = []
    for intent, inputs in PLAN_R2.items():
        top = sorted([r for r in lb["intents"].get(intent, []) if r.get("activation_status") == "active"], key=lambda r: -r["score"])[:4]
        planned += [(intent, m["miner_slug"], p) for m in top for p in inputs]
    if a.rank1:
        planned = rank1_plan()
    if a.topup:
        planned = topup_plan()
    if a.dec1:
        planned = dec1_plan()
    if a.p2p:
        planned = p2p_plan()
    if a.sol:
        planned = sol_plan()
    out_p = SOURCES[1]
    done = {key(r) for r in load_answers()}
    todo = [x for x in planned if f"{x[0]}|{x[1]}|{json.dumps(x[2], sort_keys=True)}" not in done]
    print(f"[reality] {len(planned)} planned, {len(todo)} to buy, worst case ${len(todo) * 0.02:.2f}, run cap ${a.run_cap:.2f}")
    if a.dry:
        for x in todo: print("  ", x[0], x[1], json.dumps(x[2]))
        return
    asker = Asker(run_cap=a.run_cap)
    with open(out_p, "a") as out:
        for intent, miner, params in todo:
            if intent == "WALLET_BALANCE_CHECK_GENERAL" and params.get("chain") == "solana":
                sol_reading(params["address"])  # truth just before the ask...
            try:
                rec = asker.ask(miner, intent=intent, params=params, tag="reality-sol" if a.sol else "reality-p2p" if a.p2p else "reality-dec1" if a.dec1 else "reality-topup" if a.topup else "reality-rank1" if a.rank1 else "reality-v2")
            except BudgetExceeded as e:
                print("[reality] STOP:", e); break
            if intent == "WALLET_BALANCE_CHECK_GENERAL" and params.get("chain") == "solana":
                sol_reading(params["address"])  # ...and just after
            resp = rec["response"] if isinstance(rec["response"], dict) else {}
            res = resp.get("result") if isinstance(resp.get("result"), dict) else {}
            out.write(json.dumps({"ts": rec["ts"], "intent": intent, "miner": miner, "params": params,
                                  "question": f"{intent}: " + json.dumps(params), "http": rec["http"],
                                  "cost_usd": rec["cost_usd"], "receipt": resp.get("receipt"),
                                  "answer": res.get("result"), "field_status": res.get("field_status"),
                                  "error": None if rec["http"] < 400 else resp}) + "\n")
            out.flush()
    print(f"[reality] run spent ${asker.spent_run:.4f}")


def cmd_score(a):
    sys.path.insert(0, os.path.join(ROOT, "judge"))
    from judge import Judge
    j = Judge(a.adapter)
    rows = [json.loads(l) for l in open(SOURCES[1])] if os.path.exists(SOURCES[1]) else []
    outp = os.path.join(ROOT, "results", "reality_scored.json")
    prev = {key(r): r for r in json.load(open(outp))} if os.path.exists(outp) else {}
    out = []
    for r in rows:
        if key(r) in prev:
            out.append(prev[key(r)]); continue
        r["logits"] = None if r["answer"] is None else {"params+json": j.score(json.dumps(r["params"]), json.dumps(r["answer"]))}
        out.append(r)
    json.dump(out, open(outp, "w"), indent=1)
    print(f"scored {sum(1 for r in out if r['logits'])} answers -> {outp}")


def main():
    p = argparse.ArgumentParser(); s = p.add_subparsers(dest="cmd", required=True)
    s.add_parser("label"); s.add_parser("report")
    c = s.add_parser("score"); c.add_argument("--adapter", default=os.path.join(ROOT, "adapter-GENERIC-2d70a84881dd.safetensors"))
    b = s.add_parser("buy"); b.add_argument("--run-cap", type=float, default=1.50); b.add_argument("--dry", action="store_true")
    b.add_argument("--rank1", action="store_true", help="only the rank-1 miners the earlier plans missed")
    b.add_argument("--topup", action="store_true", help="more answers from rank 1 + best miner on failing intents")
    b.add_argument("--dec1", action="store_true", help="Dec 1 rerun: live top miners, fresh questions on all 8 intents")
    b.add_argument("--sol", action="store_true", help="Solana use case: all active wallet-balance miners on mainnet wallets")
    b.add_argument("--p2p", action="store_true", help="P2P.org use case: all active validator-performance miners")
    a = p.parse_args()
    {"label": cmd_label, "report": cmd_report, "buy": cmd_buy, "score": cmd_score}[a.cmd](a)


if __name__ == "__main__":
    main()
