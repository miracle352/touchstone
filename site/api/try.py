"""POST /api/try  {"kind": "sanctions" | "cve", "q": "Wagner Group" | "CVE-2024-3400"}

The public try-it box for Touchstone Checked. No key needed, so spending is fenced in three layers:

1. Recorded: if the question is one we already bought and checked (examples.json, built from the repo's logs), the
   recorded purchase is replayed: what the leaderboard's rank 1 said, and what Touchstone Checked returned, with
   receipts. Costs nothing.
2. Source: every answer also shows what the official source says (the OFAC snapshot shipped with the miner, or
   NVD live). Free.
3. Live: otherwise one fresh paid check through the same code the miner uses (core.answer: best-checked miner,
   checked against the source, 6 h cache, escrow floor). Capped separately for the public box:
   TOUCHSTONE_TRY_DAILY_CAP_USD (default $0.10, about 10 fresh checks a day) and 2 fresh checks per visitor per day.
   Set TOUCHSTONE_TRY_LIVE=0 to turn live checks off. The caps are per function instance (best effort); the escrow
   floor in core.spend_check() is read from the network on every purchase and always holds.

Testnet only. A fresh check here is paid from the Touchstone account; it is not a Telegraph sale of the miner.
"""
import json
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "_touchstone"))
import core  # noqa: E402

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_touchstone")
KINDS = {"sanctions": (core.SANCTIONS, "name"), "cve": (core.VULN, "cve_id")}
_examples = None
_try_spend: dict = {}
_per_ip: dict = {}


def examples():
    global _examples
    if _examples is None:
        try:
            _examples = json.load(open(os.path.join(HERE, "examples.json")))
        except OSError:
            _examples = {"items": {}}
    return _examples


def norm_key(kind, q):
    return f"{kind}|{' '.join(re.findall(r'[a-z0-9-]+', q.lower()))}"


def source_view(kind, q):
    """What the official source says. Free."""
    if kind == "sanctions" and core.is_wallet(q):
        listed, hits = core.ofac_wallet(q)
        return {"source": f"OFAC SDN digital currency addresses (snapshot {core.ofac()['snapshot']}, "
                          f"{len(core.ofac()['wallets'])} addresses)",
                "listed": listed, "entries": [{"entry": i, "name": n, "chain": c} for i, n, c in hits]}
    if kind == "sanctions":
        listed, hits = core.ofac_listed(q)
        return {"source": f"OFAC SDN, alias and consolidated lists (snapshot {core.ofac()['snapshot']})",
                "listed": listed, "entries": [{"entry": i, "name": n} for i, n in hits]}
    try:
        scores = core.nvd_scores(q)
    except OSError as e:
        return {"source": "NVD CVE API", "error": str(e)}
    ver = core.nvd_version(q) or "v3"
    return {"source": f"NVD CVE API (CVSS {ver} base score)", "scores": scores,
            "note": None if scores else "NVD has no CVSS score for this CVE"}


def live_allowed(ip):
    if os.environ.get("TOUCHSTONE_TRY_LIVE", "1") == "0":
        return "live checks are switched off right now"
    if not os.environ.get("TELEGRAPH_API_KEY"):
        return "live checks are not configured on this deployment"
    day = time.strftime("%Y-%m-%d", time.gmtime())
    cap = float(os.environ.get("TOUCHSTONE_TRY_DAILY_CAP_USD", "0.10"))
    if _try_spend.get(day, 0.0) + core.WORST_CASE_ASK > cap + 1e-9:
        return f"today's budget for the public box (${cap:.2f}) is used up; recorded examples still work"
    if _per_ip.get((day, ip), 0) >= 2:
        return "2 fresh checks per visitor per day; recorded examples still work"
    return None


def run(kind, q, ip="?"):
    intent, field = KINDS[kind]
    pick = core.candidates(intent)
    ev = core.evidence()
    r1 = next((m for m in ev["miners"] if m["intent_id"] == intent and m.get("leaderboard_rank") == 1), None)
    out = {"kind": kind, "q": q, "intent": intent,
           "rank1_when_checked": {"miner": r1["miner"], "checked": f"{r1['correct']}/{r1['answers']}"} if r1 else None,
           "touchstone_buys_from": pick[0] if pick else None}
    ex = examples()["items"].get(norm_key(kind, q))
    if ex:
        out.update(mode="recorded", **ex)
        out["source_now"] = source_view(kind, q) if kind == "sanctions" else None
        return out
    out["source_now"] = source_view(kind, q)
    stop = live_allowed(ip)
    if stop:
        out.update(mode="source-only", reason=stop)
        return out
    day = time.strftime("%Y-%m-%d", time.gmtime())
    try:
        res = core.answer(intent, {field: q})
    except Exception as e:  # the node or a source misbehaved: still show the official source, never a bare error
        out.update(mode="source-only", reason=f"Telegraph didn't answer in time ({type(e).__name__}); try again in a minute")
        return out
    blk = res.get("touchstone") or {}
    if not blk.get("cached"):
        _try_spend[day] = _try_spend.get(day, 0.0) + float(blk.get("upstream_cost_usd") or 0.0)
        _per_ip[(day, ip)] = _per_ip.get((day, ip), 0) + 1
    out.update(mode="live", checked=res)
    return out


class handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        self._send(200, {"what": "Try Touchstone Checked", "method": "POST",
                         "body": {"kind": "sanctions | cve", "q": "Wagner Group | CVE-2024-3400"},
                         "examples": sorted(examples()["items"])})

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
        except ValueError:
            return self._send(400, {"error": "body must be JSON"})
        kind = str(body.get("kind") or "").lower()
        q = str(body.get("q") or "").strip()
        if kind not in KINDS or not q:
            return self._send(400, {"error": "kind must be sanctions or cve, and q must not be empty"})
        if len(q) > 120:
            return self._send(400, {"error": "q too long (max 120 characters)"})
        if kind == "cve":
            q = q.upper()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", q):
                return self._send(400, {"error": "use a CVE id like CVE-2024-3400"})
        ip = (self.headers.get("X-Forwarded-For") or "?").split(",")[0].strip()
        try:
            return self._send(200, run(kind, q, ip))
        except Exception as e:  # never leak a stack trace or key
            return self._send(502, {"error": f"check failed: {type(e).__name__}"})
