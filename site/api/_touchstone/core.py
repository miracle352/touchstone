"""Touchstone as a Telegraph Provider: a "checked answer" miner.

Disclosure: this miner is an aggregator run by the Touchstone team. It does not have its own data. For each
request it buys an answer from another Telegraph miner (the one with the best checked accuracy on that Intent in
Touchstone's benchmark, never itself), checks that answer against a public source, and returns it only if the
check passes. Anything it cannot check comes back marked unchecked, with null fields and the reason, never as a
guessed clean answer. The YAML points errors.status_path at touchstone.status, so an unchecked answer counts as a
failed call and the buyer is not charged.

Intents: SANCTIONS_SCREENING_MATCH_GENERAL (checked against the OFAC SDN, alias and consolidated lists, snapshot
in ofac_index.json) and VULNERABILITY_TRIAGE_GENERAL (checked live against the NVD CVE API).

Spend controls: answers are cached for 6 hours (same params -> no new purchase); a daily cap on upstream spend;
and a hard floor: no purchase if the account's escrow balance would drop below TOUCHSTONE_MIN_ESCROW_USD.
The cache and the daily counter live in the function instance's memory (best effort across cold starts); the
escrow floor is checked against the network on every purchase, so it holds regardless.
"""
from __future__ import annotations

import json
import unicodedata
import math
import os
import re
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OWN_SLUG = "touchstone-checked"
SANCTIONS = "SANCTIONS_SCREENING_MATCH_GENERAL"
VULN = "VULNERABILITY_TRIAGE_GENERAL"
VALIDATOR = "VALIDATOR_PERFORMANCE_VERIFY_GENERAL"
OWN_SLUGS = {"touchstone-checked", "touchstone-validators"}  # never buy from ourselves
BEACON = "https://ethereum-beacon-api.publicnode.com"
BACKEND = os.environ.get("TELEGRAPH_BASE", "https://backend.telegraphprotocol.com")
CACHE_TTL = 6 * 3600
WORST_CASE_ASK = 0.02
UA = {"User-Agent": "touchstone-checked-miner/0.1"}

_cache: dict = {}
_bal = None  # (read_at, effective_balance, instance_spend_at_read)
BAL_TTL = 120
_spend: dict = {}  # utc day -> usd spent upstream by this instance
_evidence = None
_ofac = None


def cfg(name, default):
    return os.environ.get(name, default)


def daily_cap():
    return float(cfg("TOUCHSTONE_DAILY_CAP_USD", "0.50"))


def escrow_floor():
    return float(cfg("TOUCHSTONE_MIN_ESCROW_USD", "0.50"))


# ------------------------------------------------------------------ evidence + pick
def evidence():
    global _evidence
    if _evidence is None:
        _evidence = json.load(open(os.path.join(HERE, "evidence.json")))
    return _evidence


def wilson_low(k, n, z=1.96):
    if n == 0:
        return 0.0
    p = k / n
    d = 1 + z * z / n
    return (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d


def candidates(intent):
    """Miners ranked by the Wilson lower bound of checked accuracy. Never includes this miner."""
    rows = [r for r in evidence()["miners"] if r["intent_id"] == intent and r["miner"] not in OWN_SLUGS]
    rows.sort(key=lambda r: (-wilson_low(r["correct"], r["answers"]), -r["answers"], r["leaderboard_rank"] or 999))
    return [{"miner": r["miner"], "checked": f"{r['correct']}/{r['answers']}",
             "wilson_low": round(wilson_low(r["correct"], r["answers"]), 3)} for r in rows if r["correct"] > 0]


# ------------------------------------------------------------------ truth sources
_STOP = {"ltd", "llc", "inc", "the", "co", "company"}


def _norm(s):
    # Fold accents first so "Müller" and "Muller", "Hüseyin" and "Huseyin" compare equal.
    s = unicodedata.normalize("NFKD", s.replace("ß", "ss"))
    return re.findall(r"[a-z0-9]+", "".join(c for c in s if not unicodedata.combining(c)).lower())


def ofac():
    global _ofac
    if _ofac is None:
        idx = json.load(open(os.path.join(HERE, "ofac_index.json")))
        _ofac = {"snapshot": idx["snapshot"], "rows": [(i, n, set(_norm(n))) for i, n in idx["names"]],
                 "wallets": {_wkey(a): (i, n, c, a) for i, n, c, a in idx.get("wallets", [])}}
    return _ofac


_EVM = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ADDR = re.compile(r"^(0x[0-9a-fA-F]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{20,90}|T[1-9A-HJ-NP-Za-km-z]{33}"
                   r"|[1-9A-HJ-NP-Za-km-z]{32,44}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33}|4[0-9AB][1-9A-HJ-NP-Za-km-z]{93})$")


def _wkey(a):
    a = a.strip()
    return a.lower() if _EVM.match(a) else a  # EVM addresses are case-insensitive (checksum casing); base58 is not


def is_wallet(q):
    return bool(q) and bool(_ADDR.match(q.strip()))


def ofac_wallet(addr):
    """Exact match of a crypto address against the addresses OFAC publishes on SDN entries."""
    hit = ofac()["wallets"].get(_wkey(addr))
    return (True, [(hit[0], hit[1], hit[2])]) if hit else (False, [])


_lists = None
LIST_ORDER = ("OFAC", "UN", "UK", "EU")


def other_lists():
    """UN, UK and EU sanctions lists, built by site/build.py from the files bench/fetch_lists.py downloads."""
    global _lists
    if _lists is None:
        p = os.path.join(HERE, "lists_index.json")
        idx = json.load(open(p)) if os.path.exists(p) else {"lists": {}, "names": []}
        rows = {}
        for lst, eid, n in idx["names"]:
            t = set(_norm(n))
            if t:
                rows.setdefault(lst, []).append((eid, n, t))
        _lists = {"meta": idx["lists"], "rows": rows}
    return _lists


# Legal forms and particles carry no identity: "Visa Inc" is the word "visa", "Garantex Europe OU" is two words.
_FORMS = _STOP | {"plc", "sa", "ag", "ab", "nv", "bv", "gmbh", "pte", "ou", "jsc", "ojsc", "pjsc", "ooo", "ao", "oao",
                  "zao", "fze", "fzco", "fzc", "fz", "llp", "lp", "corp", "corporation", "limited", "srl", "spa", "sarl",
                  "de", "of", "and", "la", "le", "du", "der", "dmcc", "private", "pvt", "sdn", "bhd", "kft", "as", "sas"}
_ENTITY = _FORMS - {"de", "of", "and", "la", "le", "du", "der", "the"} | {
    "group", "holding", "holdings", "bank", "company", "trading", "industries", "international", "enterprise",
    "enterprises", "services", "shipping", "airlines", "airline", "petroleum", "oil", "gas", "energy", "capital",
    "investment", "investments", "partners", "technologies", "technology", "systems", "solutions", "logistics",
    "foundation", "institute", "university", "ministry", "corp", "incorporated", "exchange", "finance", "financial"}
_GENERIC = {"oil", "gas", "group", "holding", "holdings", "company", "trading", "industries", "international",
            "enterprise", "enterprises", "services", "shipping", "energy", "petroleum", "bank", "airlines", "airline",
            "investment", "investments", "capital", "finance", "financial", "exchange", "logistics", "technologies",
            "technology", "systems", "solutions", "partners", "plant", "factory", "corporation", "public", "joint",
            "stock", "open", "closed", "federal", "state", "unitary", "national", "general", "establishment"}
MATCH_RULE = ("every word of the query (minus legal forms such as Ltd, Inc, PLC) appears in one listed name, and the "
              "query covers more than half of that name's words or has at least three words; accents are ignored. "
              "If nothing matches and the query is not a company name, words are compared by their consonants "
              "(Mohammed = Muhammad, Yusuf = Yousef) and a hit is reported as a possible match.")


def _skeleton(t):
    """Consonant skeleton of a word, so common transliterations compare equal: mohammed/muhammad -> mhmd,
    yusuf/youssef -> ysf, aleksandr/alexander -> lksndr, khalid/khaled -> hld. Only used for words of 3+ letters."""
    t = t.replace("x", "ks").replace("kh", "h").replace("ch", "h").replace("ph", "f").replace("q", "k")
    if t[:2] in ("ye", "yu", "yo", "ya") and len(t) > 3:
        t = t[1:]
    t = re.sub(r"(.)\1+", r"\1", t)
    return t[0] + re.sub(r"[aeiouy]", "", t[1:]) if t[0] not in "aeiouy" else "a" + re.sub(r"[aeiouy]", "", t[1:])


def _covers(q, t):
    """The query must be most of the listed name, not one word of a longer one ("Apple" is not "Oriental Apple
    Company"). Generic business words do not count against it, so "Rosneft" still finds "PJSC Rosneft Oil Company"."""
    core_t = t - _FORMS - _GENERIC or t - _FORMS
    return len(q) >= 3 or len(q & core_t) * 2 > len(core_t)


def _match(q, rows):
    raw = [(len(t), i, n) for i, n, t in rows if q and q <= t and _covers(q, t)]
    return _rank(raw)


def _rank(raw):
    per = {}
    for _, i, _n in raw:
        per[i] = per.get(i, 0) + 1
    seen, hits = set(), []
    for _, i, n in sorted(raw, key=lambda h: (h[0], -per[h[1]], h[1])):
        if i not in seen:  # one line per listed entry, its closest name
            seen.add(i)
            hits.append((i, n))
    return hits


_spidx = {}


def _spelling_index(lst, rows):
    """word or consonant skeleton -> row numbers, built once per list on first use."""
    if lst not in _spidx:
        post = {}
        for r, (_i, _n, t) in enumerate(rows):
            for x in t:
                post.setdefault(x, set()).add(r)
                if len(x) >= 3:
                    post.setdefault("~" + _skeleton(x), set()).add(r)
        _spidx[lst] = post
    return _spidx[lst]


def _match_spelling(lst, q, rows):
    if len(q) < 2:
        return []
    post = _spelling_index(lst, rows)
    cand = None
    for w in sorted(q, key=len, reverse=True):
        c = set(post.get(w, ()))
        if len(w) >= 3:
            c |= post.get("~" + _skeleton(w), set())
        cand = c if cand is None else cand & c
        if not cand:
            return []
    raw = []
    for r in cand:
        i, n, t = rows[r]
        core_t = t - _FORMS - _GENERIC or t - _FORMS
        if len(t) >= len(q) and (len(q) >= 3 or len(q) * 2 > len(core_t)):
            raw.append((len(t), i, n))
    return _rank(raw)


def _all_rows():
    yield "OFAC", ofac()["rows"]
    for lst, rows in other_lists()["rows"].items():
        yield lst, rows


def screen_detail(name):
    """-> (found, how). found = {list: [(entry id, listed name), ...]}; how = "exact", "spelling" or None."""
    q = set(_norm(name)) - _FORMS
    out = {}
    for lst, rows in _all_rows():
        h = _match(q, rows)
        if h:
            out[lst] = h
    if out:
        return out, "exact"
    if set(_norm(name)) & _ENTITY:
        return {}, None  # transliteration is a people's-names problem: "Sony Group" must not become "Sun Group"
    for lst, rows in _all_rows():
        h = _match_spelling(lst, q, rows)
        if h:
            out[lst] = h
    return out, ("spelling" if out else None)


def screen(name):
    """The name against OFAC, UN, UK and EU (see MATCH_RULE). -> {list: [(entry id, listed name), ...]}"""
    return screen_detail(name)[0]


def lists_checked():
    """[{list, name, published}] for every list screen() reads, so each answer says what it checked and how fresh."""
    out = [{"list": "OFAC", "name": "OFAC SDN, aliases and consolidated (non-SDN) lists", "published": ofac()["snapshot"]}]
    for k in LIST_ORDER[1:]:
        m = other_lists()["meta"].get(k)
        if m:
            out.append({"list": k, "name": m["name"], "published": m["published"]})
    return out


def ofac_listed(name):
    """Same rule as Touchstone's benchmark: every word of the name (minus Ltd/Inc/...) appears in one listed name."""
    q = set(_norm(name)) - _STOP
    raw = [(len(t), i, n) for i, n, t in ofac()["rows"] if q and q <= t]
    per = {}
    for _, i, _n in raw:
        per[i] = per.get(i, 0) + 1
    hits = [(i, n) for _, i, n in sorted(raw, key=lambda h: (h[0], -per[h[1]], h[1]))]
    return bool(hits), hits[:3]


# Telegraph's node waits a limited time for a miner. Every request gets one overall deadline
# (TOUCHSTONE_DEADLINE_S, default 25 s) and each network call only gets what is left of it.
_deadline = None
_nvd_cache = {}
_nvd_version = {}  # CVE -> which CVSS version the cached scores are ("3.x", "4.0" or "2.0")
_nvd_primary = {}  # CVE -> NVD's own ("Primary") score in that version, else the first score listed


def time_left(default=60.0):
    return default if _deadline is None else _deadline - time.time()


def nvd_scores(cve_id):
    key = cve_id.upper()
    hit = _nvd_cache.get(key)
    if hit and time.time() - hit[0] < CACHE_TTL:
        return hit[1]
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    for attempt in range(3):
        left = time_left()
        if left < 2:
            break
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=min(20, left)) as r:
                d = json.loads(r.read())
            vulns = d.get("vulnerabilities") or []
            if not vulns:
                out = None
            else:
                m = vulns[0]["cve"].get("metrics", {})
                out, ver = None, None
                # v3 first (what the benchmark labels with). Many older CVEs only have v2 and many newer ones only
                # v4, so fall back to those rather than refusing to answer; the version is reported with the check.
                for prefix, label in (("cvssMetricV3", "3.x"), ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0")):
                    rows = [x for k in m if k.startswith(prefix) for x in m[k]]
                    vals = sorted({x["cvssData"]["baseScore"] for x in rows})
                    if vals:
                        out, ver = vals, label
                        prim = [x["cvssData"]["baseScore"] for x in rows if x.get("type") == "Primary"]
                        _nvd_primary[key] = (prim or [rows[0]["cvssData"]["baseScore"]])[0]
                        break
                _nvd_version[key] = ver
            _nvd_cache[key] = (time.time(), out)
            return out
        except (OSError, ValueError, KeyError):
            if time_left() > 2 * (attempt + 1) + 2:
                time.sleep(2 * (attempt + 1))
    raise OSError("NVD unreachable")


def nvd_version(cve_id):
    return _nvd_version.get(cve_id.upper())


def prefetch_nvd(cve_id):
    """Start the NVD lookup in the background so it overlaps the upstream purchase (both take seconds)."""
    import threading

    def run():
        try:
            nvd_scores(cve_id)
        except OSError:
            pass
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def beacon_effective_balance(index):
    """(effective_balance_gwei, status) from the finalized beacon state."""
    url = f"{BEACON}/eth/v1/beacon/states/finalized/validators/{int(index)}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=max(2.0, min(10.0, time_left() - 2))) as r:
        d = json.loads(r.read())["data"]
    return int(d["validator"]["effective_balance"]), d["status"]


def check(intent, params, ans):
    """-> (label, why). label is correct / wrong / empty / unchecked."""
    if not isinstance(ans, dict):
        return "empty", "no answer"
    if intent == SANCTIONS:
        if ans.get("matched") is None:
            return "empty", "upstream gave no match verdict"
        q = params.get("wallet") or params.get("name") or ""
        if is_wallet(q):
            listed, hits = ofac_wallet(q)
            ok = bool(ans["matched"]) == listed
            return ("correct" if ok else "wrong"), (
                f"answer matched={ans['matched']}; OFAC wallet addresses (snapshot {ofac()['snapshot']}, "
                f"{len(ofac()['wallets'])} addresses): "
                f"{hits[0][2] + ' address of ' + hits[0][1] + ' (entry ' + hits[0][0] + ')' if listed else 'not listed'}")
        found = screen(q)
        # A "matched" answer is right if the name is on any of the four lists we hold. A "not matched" answer is
        # judged on OFAC alone, the list every upstream miner screens; if UN, UK or EU list the name anyway, the
        # answer we return says so (see shape), so the buyer is never told a listed name is clean.
        ok = bool(found) if ans["matched"] else "OFAC" not in found
        where = "; ".join(f"{k} {v[0][1]} (entry {v[0][0]})" for k, v in found.items()) or "no entry on OFAC, UN, UK or EU"
        return ("correct" if ok else "wrong"), f"answer matched={ans['matched']}; {where}"
    if intent == VULN:
        if ans.get("cvss_base_score") is None:
            return "empty", "upstream gave no CVSS base score"
        try:
            v = float(ans["cvss_base_score"])
        except (TypeError, ValueError):
            return "empty", f"unparseable score {ans['cvss_base_score']!r}"
        try:
            truth = nvd_scores(params["cve_id"])
        except OSError as e:
            return "unchecked", f"NVD unavailable ({e})"
        if not truth:
            return "unchecked", "NVD has no CVSS score for this CVE"
        ver = nvd_version(params["cve_id"])
        ok = any(abs(v - t) < 0.05 for t in truth)
        return ("correct" if ok else "wrong"), f"answer {v}; NVD CVSS {ver or 'v3'} {truth}"
    if intent == VALIDATOR:
        if ans.get("effective_balance") is None:
            return "empty", "upstream gave no effective balance"
        try:
            v = float(ans["effective_balance"])
        except (TypeError, ValueError):
            return "empty", f"unparseable effective balance {ans['effective_balance']!r}"
        try:
            truth, st = beacon_effective_balance(params["validator_index"])
        except (OSError, ValueError, KeyError) as e:
            return "unchecked", f"beacon API unavailable ({type(e).__name__})"
        ok = abs(v - truth) < 0.5 or (truth > 0 and abs(v * 1e9 - truth) < 0.5)
        return ("correct" if ok else "wrong"), f"answer {v:g}; beacon chain (finalized) {truth} gwei, status {st}"
    return "unchecked", "intent not served"


# ------------------------------------------------------------------ paying upstream
def _req(method, path, body=None, timeout=60):
    key = os.environ["TELEGRAPH_API_KEY"].strip()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BACKEND + path, data=data, method=method, headers={
        **UA, "Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        txt = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(txt)
        except ValueError:
            return e.code, {"raw": txt[:500]}
    except (TimeoutError, urllib.error.URLError, OSError, ValueError) as e:
        # a slow or unreachable node is an upstream failure, not a crash: the caller moves on or refuses
        return 599, {"error": f"{type(e).__name__}: {str(e)[:120]}"}


def spend_check():
    """None if a purchase is allowed, else the reason it is not."""
    day = time.strftime("%Y-%m-%d", time.gmtime())
    if _spend.get(day, 0.0) + WORST_CASE_ASK > daily_cap() + 1e-9:
        return f"daily upstream spend cap ${daily_cap():.2f} reached"
    global _bal
    if _bal and time.time() - _bal[0] < BAL_TTL:
        eff = _bal[1] - _spend.get(day, 0.0) + _bal[2]  # cached reading minus what this instance spent since
    else:
        status, bal = _req("GET", "/engine/escrow/balance", timeout=max(3.0, min(10.0, time_left() - 10)))
        try:
            eff = float(bal.get("effectiveBalance"))
        except (TypeError, ValueError, AttributeError):
            return f"could not read escrow balance (http {status})"
        _bal = (time.time(), eff, _spend.get(day, 0.0))
    if eff - WORST_CASE_ASK < escrow_floor():
        return f"escrow floor ${escrow_floor():.2f} reached (balance ${eff:.2f})"
    return None


def _cost(resp):
    try:
        return int(resp["receipt"]["amount_uusdc"]) / 1e6
    except (KeyError, TypeError, ValueError):
        try:
            return float(resp["result"]["cost_usd"])
        except (KeyError, TypeError, ValueError):
            return WORST_CASE_ASK


def answer(intent, params, max_tries=3):
    """The miner's whole job: cached? -> pick -> buy -> check -> return only a checked answer."""
    ckey = f"{intent}|{json.dumps(params, sort_keys=True).lower()}"
    hit = _cache.get(ckey)
    ttl = 300 if intent == VALIDATOR else CACHE_TTL  # validator health changes every epoch
    if hit and time.time() - hit["at"] < ttl:
        out = json.loads(json.dumps(hit["out"]))
        out["touchstone"]["cached"] = True
        out["touchstone"]["cached_age_s"] = int(time.time() - hit["at"])
        return out

    global _deadline
    _deadline = time.time() + float(os.environ.get("TOUCHSTONE_DEADLINE_S", "25"))
    try:
        return _answer_fresh(intent, params, ckey, max_tries)
    finally:
        _deadline = None


def _nvd_direct(params, tried, why):
    """CVE answer straight from NVD, marked as such. Used when no upstream miner gave a checkable score in time."""
    cve = params["cve_id"]
    score = _nvd_primary.get(cve.upper())
    if score is None:
        return None
    return shape(VULN, params, {"cvss_base_score": score}, status="checked", block={
        "bought_from": None, "source": "nvd-direct", "picked_because": why,
        "checked_against": f"NVD CVE API (CVSS {nvd_version(cve)})", "check_label": "source",
        "check_detail": f"NVD CVSS {nvd_version(cve)} score {score}", "upstream_receipt": None,
        "upstream_cost_usd": 0.0, "tried": tried, "cached": False})


def _ofac_direct(params, tried, why):
    """Sanctions answer straight from the OFAC files we hold (names, aliases, crypto addresses), marked as such.
    Used when no upstream miner gave a checkable answer in time."""
    q = params.get("name") or ""
    try:
        if is_wallet(q):
            listed, hits = ofac_wallet(q)
            found = {"OFAC": [(h[0], h[1]) for h in hits]} if listed else {}
            against = f"OFAC SDN crypto addresses (published {ofac()['snapshot']})"
        else:
            found = screen(q)
            against = "; ".join(f"{c['list']} (published {c['published']})" for c in lists_checked())
    except Exception:  # noqa: BLE001
        return None
    names = [f"{n} | {k} entry {i}" for k, v in found.items() for i, n in v[:3]]
    ans = {"matched": bool(found), "matches": names, "lists": list(found), "match_score": 1.0 if found else 0.0}
    return shape(SANCTIONS, params, ans, status="checked", block={
        "bought_from": None, "source": "lists-direct", "picked_because": why,
        "checked_against": against, "check_label": "source",
        "check_detail": names[0] if names else "no entry on any list checked",
        "upstream_receipt": None, "upstream_cost_usd": 0.0, "tried": tried, "cached": False})


def sanctions_direct():
    """Sanctions screens answer from the official lists first (fast, no purchase). Set
    TOUCHSTONE_SANCTIONS_MODE=upstream to go back to buying from another miner and checking it."""
    return (os.environ.get("TOUCHSTONE_SANCTIONS_MODE") or "direct").strip().lower() != "upstream"


def validator_direct():
    """Validator questions answer from the beacon chain itself first (status, balances, attestation in the latest
    epoch, liveness). Set TOUCHSTONE_VALIDATOR_MODE=upstream to go back to buying and checking."""
    return (os.environ.get("TOUCHSTONE_VALIDATOR_MODE") or "direct").strip().lower() != "upstream"


def _beacon_direct(params, tried, why):
    try:
        import validators as vreport
        r = vreport.report([int(params["validator_index"])])
        row = r["validators"][0]
    except Exception:  # noqa: BLE001
        return None
    if row["verdict"] == "NOT FOUND":
        return None
    perf = {k: row.get(k) for k in ("verdict", "why", "status", "slashed", "balance_eth", "live_last_epoch",
                                     "attestation", "proposes_this_epoch_at_slot", "offline_cost_per_day_eth")}
    perf["checked_epoch"] = r["checked_epoch"]
    ans = {"effective_balance": int(round(row["effective_balance_eth"] * 1e9)), "performance": perf}
    return shape(VALIDATOR, params, ans, status="checked", block={
        "bought_from": None, "source": "beacon-direct", "picked_because": why,
        "checked_against": "Ethereum beacon chain (public beacon API): head state, attestation rewards, liveness",
        "check_label": "source", "check_detail": row["why"], "upstream_receipt": None, "upstream_cost_usd": 0.0,
        "tried": tried, "cached": False})


def _answer_fresh(intent, params, ckey, max_tries):
    tried, last_reason = [], "no candidate miner"
    if intent == VALIDATOR and validator_direct():
        out = _beacon_direct(params, tried, "answered from the beacon chain directly; no upstream purchase")
        if out:
            _cache[ckey] = {"at": time.time(), "out": out}
            return out
        last_reason = "beacon chain could not be read directly"  # fall through to the checked upstream path
    if intent == SANCTIONS and sanctions_direct():
        out = _ofac_direct(params, tried, "answered from the official sanctions lists directly; no upstream purchase")
        if out:
            _cache[ckey] = {"at": time.time(), "out": out}
            return out
        last_reason = "official lists could not be read"  # fall through to the checked upstream path
    nvd = None
    if intent == VULN and params.get("cve_id"):
        nvd = prefetch_nvd(params["cve_id"])
        nvd.join(max(0.0, min(8.0, time_left() - 14)))  # NVD usually answers in 1 to 3 s
        ver = nvd_version(params["cve_id"]) if not nvd.is_alive() else None
        if ver in ("4.0", "2.0"):
            # The upstream CVE miners we checked return nothing for CVEs NVD only scores in v2 or v4, so buying
            # would only spend money and time: answer from NVD directly and say so.
            out = _nvd_direct(params, tried, f"NVD scores this CVE in CVSS {ver} only; answered from NVD directly")
            if out:
                _cache[ckey] = {"at": time.time(), "out": out}
                return out
    for c in candidates(intent)[:max_tries]:
        if time_left() < 8:
            last_reason = f"out of time after {len(tried)} upstream tries"
            break
        stop = spend_check()
        if stop:
            last_reason = stop
            break
        t0 = time.time()
        status, resp = _req("POST", f"/engine/ask/{c['miner']}", {"intent": intent, "params": params},
                            timeout=max(3.0, min(10.0, time_left() - 6)))  # leave room for a second try
        resp = resp if isinstance(resp, dict) else {}
        if status >= 400:
            tried.append({"miner": c["miner"], "result": f"http {status}, not billed"})
            last_reason = f"upstream {c['miner']} failed (http {status})"
            continue
        day = time.strftime("%Y-%m-%d", time.gmtime())
        _spend[day] = _spend.get(day, 0.0) + _cost(resp)
        res = resp.get("result") if isinstance(resp.get("result"), dict) else {}
        ans = res.get("result")
        label, why = check(intent, params, ans)
        tried.append({"miner": c["miner"], "result": label, "latency_s": round(time.time() - t0, 1)})
        if label == "correct":
            out = shape(intent, params, ans, status="checked", block={
                "bought_from": c["miner"], "picked_because": f"best checked accuracy in Touchstone's benchmark: {c['checked']}",
                "checked_against": "OFAC, UN, UK and EU sanctions lists" if intent == SANCTIONS else
                "Ethereum beacon chain, finalized state (public beacon API)" if intent == VALIDATOR else
                f"NVD CVE API (CVSS {nvd_version(params.get('cve_id', '')) or 'v3'})",
                "check_label": label, "check_detail": why, "upstream_receipt": (resp.get("receipt") or {}).get("receipt_hash"),
                "upstream_cost_usd": _cost(resp), "tried": tried, "cached": False})
            _cache[ckey] = {"at": time.time(), "out": out}
            return out
        last_reason = f"{c['miner']}: {label} ({why})"
        if label == "unchecked":
            break  # the source is down; another purchase would not get checked either
    if intent == VULN and params.get("cve_id"):
        if nvd is not None and nvd.is_alive():
            nvd.join(max(0.0, time_left() - 1))
        out = _nvd_direct(params, tried, f"no upstream miner gave a checkable score ({last_reason}); answered from NVD directly")
        if out:
            _cache[ckey] = {"at": time.time(), "out": out}
            return out
    if intent == SANCTIONS:
        out = _ofac_direct(params, tried, f"no upstream miner gave a checkable answer ({last_reason}); answered from OFAC directly")
        if out:
            _cache[ckey] = {"at": time.time(), "out": out}
            return out
    return shape(intent, params, None, status="unchecked", block={
        "reason": last_reason, "tried": tried, "cached": False,
        "note": "No answer is returned unless it matched the public source."})


def shape(intent, params, ans, status, block):
    """The Intent's response format, plus the touchstone block."""
    block = {"status": status, "miner": "touchstone-validators" if intent == VALIDATOR else OWN_SLUG,
             "disclosure": DISCLOSURE, **block}
    if intent == SANCTIONS:
        a = ans or {}
        q = params.get("name") or ""
        if ans and q and not is_wallet(q) and block.get("source") != "lists-direct":
            try:
                found = screen(q)
            except Exception:  # noqa: BLE001
                found = {}
            extra = {k: v for k, v in found.items() if k != "OFAC"}
            if extra:  # the upstream screened OFAC; say what the other lists hold so a listed name never reads clean
                block = {**block, "also_listed": [f"{n} | {k} entry {i}" for k, v in extra.items() for i, n in v[:2]]}
        return {"name": params.get("name"), "matched": a.get("matched") if ans else None,
                "matches": a.get("matches") if ans else None, "lists": a.get("lists") if ans else None,
                "match_score": a.get("match_score") if ans else None, "touchstone": block}
    if intent == VALIDATOR:
        v = (ans or {}).get("effective_balance") if ans else None
        if v is not None and float(v) < 1e5 and float(v) > 0:
            v = float(v) * 1e9  # an upstream answer in ETH (the schema's alias): return gwei, the declared unit
        out = {"validator_index": params.get("validator_index"), "effective_balance": v, "touchstone": block}
        if ans and isinstance(ans.get("performance"), dict):
            out["performance"] = ans["performance"]
        return out
    return {"cvss_base_score": (ans or {}).get("cvss_base_score") if ans else None, "touchstone": block}


DISCLOSURE = ("Run by the Touchstone team. Sanctions screens are answered straight from the OFAC, UN, UK and EU lists "
              "(source lists-direct, each list's publication date included). Validator questions are answered from the beacon "
              "chain itself: status, slashing, balances, the latest attestation and liveness (beacon-direct). CVE scores are "
              "bought from another Telegraph miner, checked against NVD, and returned only if they match; for "
              "CVEs with no checkable upstream score it returns NVD's own score as nvd-direct. https://touchstone-main.vercel.app")


# ------------------------------------------------------------------ HTTP glue (shared by the route files)
def authorized(headers):
    """The network's key. TOUCHSTONE_MINER_KEY_2 is an optional second key, so a newly registered miner (e.g. the
    validator one) can get its own key without changing the one an existing registration already uses."""
    import hmac
    wants = [(os.environ.get(k) or "").strip() for k in ("TOUCHSTONE_MINER_KEY", "TOUCHSTONE_MINER_KEY_2")]
    got = (headers.get("X-Touchstone-Key") or "").strip()
    if got.lower().startswith("bearer "):
        got = got[7:].strip()
    return bool(got) and any(w and hmac.compare_digest(got, w) for w in wants)


def handle(handler, intent, required):
    """Run one POST request on a BaseHTTPRequestHandler."""
    def send(code, obj):
        body = json.dumps(obj).encode()
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    if not authorized(handler.headers):
        return send(401, {"error": "missing or wrong X-Touchstone-Key", "touchstone": {"status": "unauthorized"}})
    try:
        n = int(handler.headers.get("Content-Length") or 0)
        params = json.loads(handler.rfile.read(n) or b"{}")
    except ValueError:
        return send(400, {"error": "body must be JSON", "touchstone": {"status": "bad_request"}})
    if isinstance(params.get("params"), dict):  # also accept {"params": {...}}
        params = params["params"]
    missing = [k for k in required if not str(params.get(k) or "").strip()]
    if missing:
        return send(400, {"error": f"missing {', '.join(missing)}", "touchstone": {"status": "bad_request"}})
    params = {k: str(params[k]).strip() for k in required}
    if intent == VALIDATOR:
        try:
            params["validator_index"] = int(params["validator_index"])
            assert 0 <= params["validator_index"] <= 1_000_000_000
        except (ValueError, AssertionError):
            return send(400, {"error": "validator_index must be a whole number", "touchstone": {"status": "bad_request"}})
    if intent == VULN:
        params["cve_id"] = params["cve_id"].upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", params["cve_id"]):
            return send(400, {"error": "cve_id must look like CVE-2024-3400", "touchstone": {"status": "bad_request"}})
    if len(params.get("name", "")) > 200:
        return send(400, {"error": "name too long (max 200 characters)", "touchstone": {"status": "bad_request"}})
    return send(200, answer(intent, params))


def describe(handler, intent, example):
    body = json.dumps({"miner": "touchstone-validators" if intent == VALIDATOR else OWN_SLUG, "intent": intent, "method": "POST", "example_body": example,
                       "auth": "X-Touchstone-Key header (installed on Telegraph nodes)", "disclosure": DISCLOSURE,
                       "configured": {"miner_key": bool((os.environ.get("TOUCHSTONE_MINER_KEY") or "").strip()),
                                      "upstream_key": bool((os.environ.get("TELEGRAPH_API_KEY") or "").strip())}}).encode()
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)
