"""How often is Touchstone's name screening right? A labelled test set built from the official lists themselves.

    python bench/name_accuracy.py        # writes results/name_accuracy/{cases.json,report.json,report.md}

Labels never come from the matcher being tested:
  listed (should match)
    exact        a name as it appears on OFAC, UN, UK or EU (any name form: primary or alias)
    variant      the same name lower-cased, accents and punctuation stripped, words reordered, "Ltd" added
    spelling     the same name with one common transliteration swapped (Mohammed -> Muhammad, Yusuf -> Yousef, ...)
    short_name   a listed company's name without its generic words ("PJSC Rosneft Oil Company" -> "rosneft")
  clean (should not match)
    companies    100 large, well-known companies that are not sanctioned (hand-picked; see CLEAN below)
    near_miss    a listed entity's name with its most distinctive word replaced by a made-up word
                 (kept only if no list holds a name with exactly those words)
For "listed" cases we also check that the entry the matcher returns is the one the name was taken from.
Samples are drawn with a fixed seed, so the same lists give the same cases.
"""
import json
import os
import random
import re
import sys
import time
import unicodedata

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "site", "api", "_touchstone"))
import core  # noqa: E402

OUT = os.path.join(ROOT, "results", "name_accuracy")
N = 150  # per listed category; clean companies are a fixed list

# Large companies with no sanctions designation (checked by hand, Dec 2026). Not state-owned firms of sanctioned states.
CLEAN = """Apple Inc|Microsoft Corporation|Amazon.com Inc|Alphabet Inc|Meta Platforms Inc|Tesla Inc|Nvidia Corporation|
Shell plc|BP plc|Unilever plc|Nestle SA|Siemens AG|Volkswagen AG|Toyota Motor Corporation|Sony Group Corporation|
Samsung Electronics|HSBC Holdings plc|Barclays plc|Deutsche Bank AG|BNP Paribas|Banco Santander|ING Groep|Visa Inc|
Mastercard Incorporated|PayPal Holdings|Coinbase Global|Circle Internet Financial|Stripe Inc|Shopify Inc|Airbnb Inc|
Uber Technologies|Netflix Inc|Walmart Inc|The Coca-Cola Company|PepsiCo Inc|Procter & Gamble|Johnson & Johnson|
Pfizer Inc|Novartis AG|Roche Holding AG|AstraZeneca plc|GSK plc|Vodafone Group plc|Orange SA|Airbus SE|
The Boeing Company|A.P. Moller-Maersk|DHL Group|Nokia Oyj|Ericsson|SAP SE|Infosys Limited|Tata Consultancy Services|
Reliance Industries|Dangote Cement|MTN Group|Safaricom|Flutterwave|Paystack|Jumia Technologies|Standard Bank Group|
Ecobank Transnational|Access Bank plc|Zenith Bank plc|Guaranty Trust Holding Company|Nubank|MercadoLibre|Petrobras|
Vale SA|Commonwealth Bank of Australia|BHP Group|Rio Tinto|Toronto-Dominion Bank|Royal Bank of Canada|Allianz SE|
AXA SA|Zurich Insurance Group|UBS Group AG|Credit Agricole|Societe Generale|Intesa Sanpaolo|UniCredit|Nordea Bank|
Danske Bank|Adyen NV|Wise plc|Revolut Ltd|Monzo Bank|Klarna Bank|Chime Financial|Robinhood Markets|Kraken|
Ripple Labs|Consensys|Chainalysis Inc|Ledger SAS|Fireblocks|Anchorage Digital|P2P.org|Lido|Figment Inc""".replace("\n", "")
CLEAN = [c.strip() for c in CLEAN.split("|") if c.strip()]

# A second set, used only to check the rule after it was tuned on the first (fresh seed, companies not seen before).
HELDOUT_CLEAN = """Oracle Corporation|Intel Corporation|Cisco Systems|IBM|Salesforce Inc|Adobe Inc|Qualcomm|Broadcom Inc|
Texas Instruments|Dell Technologies|HP Inc|Lenovo Group|Philips|Heineken NV|Anheuser-Busch InBev|Diageo plc|
L'Oreal SA|LVMH|Hermes International|Kering SA|Adidas AG|Puma SE|Nike Inc|Starbucks Corporation|McDonald's Corporation|
Marriott International|Hilton Worldwide|Booking Holdings|Expedia Group|Lufthansa Group|Air France-KLM|Delta Air Lines|
Ryanair Holdings|Emirates Airline|Singapore Airlines|Qantas Airways|BASF SE|Bayer AG|Merck KGaA|Sanofi|Novo Nordisk|
Equinor ASA|TotalEnergies SE|Eni SpA|Repsol SA|Iberdrola SA|Enel SpA|National Grid plc|Tesco plc|Carrefour SA|
Ahold Delhaize|Aldi|IKEA|H&M Group|Inditex|Spotify Technology|Zoom Video Communications|Atlassian|Canva|Grab Holdings""".replace("\n", "")
HELDOUT_CLEAN = [c.strip() for c in HELDOUT_CLEAN.split("|") if c.strip()]

# Common transliteration groups in sanctions names. "spelling" cases swap one member for another.
SPELLING = [["mohammed", "muhammad", "mohamed", "mohammad", "muhammed", "mohamad"], ["abdul", "abdel"],
            ["yusuf", "yousef", "youssef", "yousif"], ["hussein", "husain", "hussain", "husayn"], ["ahmed", "ahmad"],
            ["osama", "usama"], ["qaida", "qaeda"], ["aleksandr", "alexander", "aleksander"],
            ["sergei", "sergey"], ["dmitry", "dmitri", "dmitriy"], ["yevgeny", "evgeny", "yevgeniy", "evgeniy"],
            ["yuri", "yury", "yuriy"], ["andrei", "andrey"], ["mikhail", "michail"], ["alexei", "aleksei", "alexey", "aleksey"],
            ["ali", "aly"], ["omar", "umar"], ["hassan", "hasan"], ["khalid", "khaled"], ["mahmoud", "mahmud"]]
_SP = {w: g for g in SPELLING for w in g}
ENTITY_WORDS = {"company", "bank", "group", "ltd", "llc", "limited", "corporation", "trading", "holding", "holdings",
                "jsc", "ooo", "ao", "pjsc", "co", "inc", "gmbh", "fze", "industries", "organization", "front"}


def fake_word(rng):
    c, v = "bdfghklmnprstvz", "aeiou"
    return "".join(rng.choice(c) + rng.choice(v) for _ in range(3)).capitalize() + rng.choice(["x", "n", "r", "l"])


def strip_accents(s):
    return "".join(ch for ch in unicodedata.normalize("NFKD", s) if not unicodedata.combining(ch))


def all_rows():
    rows = [("OFAC", i, n) for i, n, _ in core.ofac()["rows"]]
    for lst, rr in core.other_lists()["rows"].items():
        rows += [(lst, i, n) for i, n, _ in rr]
    return rows


def build_cases(seed=20261203, clean=None):
    rng = random.Random(seed)
    rows = [r for r in all_rows() if 2 <= len(core._norm(r[2])) <= 6 and r[2].isascii() or
            (2 <= len(core._norm(r[2])) <= 6 and not r[2].isascii() and core._norm(r[2]))]
    exact_names = {frozenset(core._norm(n)) for _, _, n in all_rows()}
    cases = []
    for lst, i, n in rng.sample(rows, N):
        cases.append({"cat": "exact", "q": n, "expect": True, "entry": [lst, i]})
    for lst, i, n in rng.sample(rows, N):
        w = re.split(r"[\s,\-]+", strip_accents(n).lower())
        w = [x for x in w if x]
        rng.shuffle(w)
        q = " ".join(w) + (" ltd" if rng.random() < 0.3 else "")
        cases.append({"cat": "variant", "q": q, "expect": True, "entry": [lst, i], "from": n})
    sp = [(l_, i, n) for l_, i, n in rows if any(t in _SP for t in core._norm(n))]
    for lst, i, n in rng.sample(sp, min(N, len(sp))):
        toks = core._norm(n)
        k = next(t for t in toks if t in _SP)
        alt = rng.choice([x for x in _SP[k] if x != k])
        cases.append({"cat": "spelling", "q": " ".join(alt if t == k else t for t in toks), "expect": True,
                      "entry": [lst, i], "from": n})
    generic = core._GENERIC | core._FORMS
    shortable = [r for r in rows if set(core._norm(r[2])) & core._GENERIC and
                 len([t for t in core._norm(r[2]) if t not in generic]) >= 1 and r[2].isascii()]
    for lst, i, n in rng.sample(shortable, min(N, len(shortable))):
        q = " ".join(t for t in core._norm(n) if t not in generic)
        cases.append({"cat": "short_name", "q": q, "expect": True, "entry": [lst, i], "from": n})
    for c in clean or CLEAN:
        cases.append({"cat": "companies", "q": c, "expect": False})
    ents = [r for r in rows if set(core._norm(r[2])) & ENTITY_WORDS and len(core._norm(r[2])) >= 2]
    made = 0
    for lst, i, n in rng.sample(ents, len(ents)):
        toks = core._norm(n)
        cand = [t for t in toks if t not in ENTITY_WORDS and not t.isdigit()]
        if not cand:
            continue
        k = max(cand, key=len)
        q = " ".join(fake_word(rng) if t == k else t for t in toks)
        if frozenset(core._norm(q)) in exact_names:
            continue
        cases.append({"cat": "near_miss", "q": q, "expect": False, "from": n})
        made += 1
        if made >= N:
            break
    return cases


def run(cases, screen):
    for c in cases:
        found = screen(c["q"])
        c["got"] = bool(found)
        c["ok"] = c["got"] == c["expect"]
        c.pop("right_entry", None)
        if c["expect"] and c["got"]:
            lst, i = c["entry"]
            c["right_entry"] = any(e == i for e, _ in found.get(lst, []))
        c["hit"] = next((f"{k} {v[0][1]}" for k, v in found.items()), None)
    return cases


def old_screen(name):
    """The rule Touchstone used until 3 Dec: OFAC only, no accent folding, no coverage check, no spelling pass."""
    q = set(re.findall(r"[a-z0-9]+", name.lower())) - core._STOP
    hits = [(i, n) for i, n, _ in core.ofac()["rows"] if q and q <= set(re.findall(r"[a-z0-9]+", n.lower()))]
    return {"OFAC": hits} if hits else {}


def summarise(cases):
    cats = {}
    for c in cases:
        s = cats.setdefault(c["cat"], {"cases": 0, "right": 0, "expect": c["expect"], "right_entry": 0})
        s["cases"] += 1
        s["right"] += c["ok"]
        s["right_entry"] += bool(c.get("right_entry"))
    pos = [c for c in cases if c["expect"]]
    neg = [c for c in cases if not c["expect"]]
    tp = sum(c["got"] for c in pos)
    fp = sum(c["got"] for c in neg)
    return {"by_category": cats, "recall": round(tp / len(pos), 3), "false_positive_rate": round(fp / len(neg), 3),
            "precision_on_this_set": round(tp / (tp + fp), 3) if tp + fp else None,
            "listed_cases": len(pos), "clean_cases": len(neg)}


def md(rep):
    lines = ["| Case type | Should | Cases | Right | Right entry |", "|---|---|---|---|---|"]
    for k, s in rep["by_category"].items():
        lines.append(f"| {k} | {'match' if s['expect'] else 'not match'} | {s['cases']} | "
                     f"{s['right']} ({100 * s['right'] / s['cases']:.0f}%) | "
                     f"{s['right_entry'] if s['expect'] else '-'} |")
    lines.append(f"\nRecall {100 * rep['recall']:.1f}% of {rep['listed_cases']} listed names; false positives on "
                 f"{100 * rep['false_positive_rate']:.1f}% of {rep['clean_cases']} clean names.")
    return "\n".join(lines)


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    cases = build_cases()
    t0 = time.time()
    run(cases, core.screen)
    rep = summarise(cases)
    rep["seconds_per_name"] = round((time.time() - t0) / len(cases), 4)
    rep["lists"] = core.lists_checked()
    rep["rule"] = getattr(core, "MATCH_RULE", "every query word appears in one listed name")
    json.dump(cases, open(os.path.join(OUT, "cases.json"), "w"), indent=1, ensure_ascii=False)
    json.dump(rep, open(os.path.join(OUT, "report.json"), "w"), indent=1)
    open(os.path.join(OUT, "report.md"), "w").write(md(rep) + "\n")
    print(md(rep))
    print("misses:", [c["q"] for c in cases if c["expect"] and not c["got"]][:12])
    print("false positives:", [(c["q"], c["hit"]) for c in cases if not c["expect"] and c["got"]][:25])
    # Before: the old rule on the same cases. Cases drawn from UN/UK/EU only count as misses for it, which is the point:
    # it could not see those lists.
    import copy
    before = run(copy.deepcopy(cases), old_screen)
    brep = summarise(before)
    json.dump(brep, open(os.path.join(OUT, "report_before.json"), "w"), indent=1)
    open(os.path.join(OUT, "report.md"), "a").write("\nSame cases, the rule used until 3 Dec (OFAC only, no spelling pass):\n\n"
                                                     + md(brep) + "\n")
    print("\nBEFORE\n" + md(brep))
    # Held-out check: the rule was tuned on the set above; this one was drawn after, with a new seed.
    held = build_cases(seed=7741, clean=HELDOUT_CLEAN)
    run(held, core.screen)
    hrep = summarise(held)
    json.dump(held, open(os.path.join(OUT, "cases_heldout.json"), "w"), indent=1, ensure_ascii=False)
    json.dump(hrep, open(os.path.join(OUT, "report_heldout.json"), "w"), indent=1)
    open(os.path.join(OUT, "report.md"), "a").write("\nHeld-out set (new seed, companies not used while tuning):\n\n"
                                                     + md(hrep) + "\n")
    print("\nHELD-OUT\n" + md(hrep))
    print("misses:", [(c["q"], c.get("from")) for c in held if c["expect"] and not c["got"]][:12])
    print("false positives:", [(c["q"], c["hit"]) for c in held if not c["expect"] and c["got"]][:25])
