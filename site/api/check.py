"""GET /api/check?kind=sanctions&q=Garantex%20Europe
   GET /api/check?kind=wallet&q=TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81
   GET /api/check?kind=validator&q=500000
   GET /api/check?kind=cve&q=CVE-2024-3400
   GET /api/check?kind=validators&q=12,854242,500000   (incident report for up to 100 validators)

Free, no key. Answers straight from the official source (OFAC, UN, UK and EU sanctions lists and the crypto
addresses OFAC publishes, the Ethereum beacon chain's finalized state, the NVD CVE API), and names the Telegraph
miner Touchstone's benchmark found right for that question, so an agent can buy a paid, checked answer from it.
Nothing is bought here, so it costs nothing to call. Built for agent platforms (Coze plugins, MCP, tool calling).
"""
import json
import os
import re
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "_touchstone"))
import core  # noqa: E402
import validators as vreport  # noqa: E402

PAID = {"sanctions": ("touchstone-checked", core.SANCTIONS), "wallet": ("touchstone-checked", core.SANCTIONS),
        "validator": ("touchstone-validators", "VALIDATOR_PERFORMANCE_VERIFY_GENERAL"),
        "cve": ("touchstone-cve", core.VULN),
        "validators": ("touchstone-validators", "VALIDATOR_PERFORMANCE_VERIFY_GENERAL")}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)


def check(kind, q):
    if kind in ("sanctions", "wallet"):
        if kind == "wallet" and not core.is_wallet(q):
            return 400, {"error": "q is not a recognised crypto address"}
        if core.is_wallet(q):
            listed, hits = core.ofac_wallet(q)
            src = f"OFAC SDN crypto addresses (snapshot {core.ofac()['snapshot']}, {len(core.ofac()['wallets'])} addresses)"
            ents = [{"entry": i, "name": n, "chain": c} for i, n, c in hits]
        else:
            found, how = core.screen_detail(q)
            listed = bool(found)
            checked = core.lists_checked()
            src = "; ".join(f"{c['name']} (published {c['published']})" for c in checked)
            ents = [{"list": k, "entry": i, "name": n} for k, v in found.items() for i, n in v[:3]]
        verdict = ("POSSIBLE MATCH" if not core.is_wallet(q) and listed and how == "spelling"
                   else "LISTED" if listed else "NOT LISTED")
        out = {"verdict": verdict, "listed": listed, "entries": ents, "source": src}
        if core.is_wallet(q):
            out["note"] = ("Exact address match (EVM addresses in any letter case). This does not trace funds: a wallet "
                           "that received money from a listed one is not flagged here.")
        else:
            out["listed_on"] = list(found)
            out["lists_checked"] = checked
            out["match"] = how
            out["note"] = ("Rule: " + core.MATCH_RULE + " A match means the name is on a list, not that it is the same "
                           "person or company: read the entry before acting. Measured accuracy: "
                           "https://github.com/miracle352/touchstone#name-matching-accuracy")
    elif kind == "validator":
        if not q.isdigit() or len(q) > 9:
            return 400, {"error": "q must be a validator index (a whole number)"}
        gwei, status = core.beacon_effective_balance(int(q))
        out = {"verdict": "FUNDED" if gwei >= 32_000_000_000 else ("EMPTY" if gwei == 0 else "UNDER 32 ETH"),
               "validator_index": int(q), "effective_balance_gwei": gwei, "effective_balance_eth": gwei / 1e9,
               "status": status, "source": "Ethereum beacon chain, finalized state (public beacon API)"}
    elif kind == "validators":
        parts = [p for p in re.split(r"[\s,;]+", q) if p]
        if not parts or not all(p.isdigit() and len(p) <= 9 for p in parts):
            return 400, {"error": "q must be validator indices separated by commas, e.g. 12,854242,500000"}
        if len(parts) > vreport.MAX_VALIDATORS:
            return 400, {"error": f"at most {vreport.MAX_VALIDATORS} validators per call"}
        out = vreport.report([int(p) for p in parts])
        out["verdict"] = out["decision"]
    elif kind == "cve":
        if not CVE_RE.match(q):
            return 400, {"error": "q must look like CVE-2024-3400"}
        scores = core.nvd_scores(q.upper())
        top = max(scores) if scores else None
        out = {"verdict": ("UNSCORED" if top is None else "CRITICAL" if top >= 9 else "HIGH" if top >= 7
                           else "MEDIUM" if top >= 4 else "LOW"),
               "cve_id": q.upper(), "cvss_base_score": top, "cvss_version": core.nvd_version(q),
               "source": "NVD CVE API (NIST)"}
    else:
        return 400, {"error": "kind must be sanctions, wallet, validator, validators or cve"}
    slug, intent = PAID[kind]
    out["paid_checked_answer"] = {"telegraph_miner": slug, "intent": intent, "price_usd": 0.02,
                                  "how": f"POST https://backend.telegraphprotocol.com/engine/ask/{slug}",
                                  "docs": "https://touchstone-main.vercel.app/use"}
    out["query"] = q
    out["checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return 200, out


class handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        kind = (qs.get("kind") or [""])[0].strip().lower()
        q = (qs.get("q") or [""])[0].strip()
        if not kind or not q:
            return self._send(200, {"what": "Touchstone Check: free official-source checks for agents",
                                    "use": "GET /api/check?kind=sanctions|wallet|validator|validators|cve&q=...",
                                    "examples": ["/api/check?kind=sanctions&q=Garantex%20Europe",
                                                 "/api/check?kind=wallet&q=TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81",
                                                 "/api/check?kind=validator&q=500000",
                                                 "/api/check?kind=validators&q=12,854242,500000",
                                                 "/api/check?kind=cve&q=CVE-2024-3400"],
                                    "openapi": "https://touchstone-main.vercel.app/openapi.json"})
        if len(q) > (1100 if kind == "validators" else 120):
            return self._send(400, {"error": "q too long"})
        core._deadline = time.time() + 20
        try:
            code, out = check(kind, q)
        except (OSError, ValueError, KeyError) as e:
            code, out = 503, {"error": f"official source unavailable right now ({type(e).__name__}); try again"}
        finally:
            core._deadline = None
        self._send(code, out)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.end_headers()
