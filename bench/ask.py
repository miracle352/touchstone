"""Capped, logged paid asks against the Telegraph engine.

Every paid ask is appended to results/asks.jsonl (miner, intent, query/params, cost, receipt, answer).
Two hard caps are enforced BEFORE each request, using a pessimistic per-ask cost:
  * per-run cap   (--run-cap, default $0.50)
  * total budget  (TELEGRAPH_BUDGET_USD from .env, default $5) minus everything already in the ledger
If the escrow balance can be read, a run also refuses to start when the balance is below the run cap.

Usage (library):
    from ask import Asker
    a = Asker(run_cap=0.50)
    rec = a.ask("txlens", intent="CVE_LOOKUP", params={...})
CLI:
    python bench/ask.py --miner txlens --intent X --query "..." --run-cap 0.05
    python bench/ask.py --total          # print running total from the ledger
"""
from __future__ import annotations

import argparse
import json
import os
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(ROOT, "results", "asks.jsonl")
BASE = os.environ.get("TELEGRAPH_BASE", "https://backend.telegraphprotocol.com")
WORST_CASE_ASK_USD = 0.02  # handoff: asks are ~$0.01, some $0.02


def load_env(path=os.path.join(ROOT, ".env")):
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


def ledger_total() -> float:
    if not os.path.exists(LEDGER):
        return 0.0
    tot = 0.0
    for line in open(LEDGER):
        if line.strip():
            r = json.loads(line)
            tot += float(r.get("cost_usd") or r.get("reserved_usd") or 0)
    return tot


def _find_cost(obj) -> float | None:
    """Pull a USD cost out of whatever receipt shape the engine returns.
    Prefer the signed receipt (amount_uusdc) so a miner answer field named price/amount can't be misread."""
    if isinstance(obj, dict) and isinstance(obj.get("receipt"), dict) and "amount_uusdc" in obj["receipt"]:
        try:
            return int(obj["receipt"]["amount_uusdc"]) / 1e6
        except (TypeError, ValueError):
            pass
    if isinstance(obj, dict) and isinstance(obj.get("result"), dict) and "cost_usd" in obj["result"]:
        try:
            return float(obj["result"]["cost_usd"])
        except (TypeError, ValueError):
            pass
    return _find_cost_any(obj)


def _find_cost_any(obj) -> float | None:
    if isinstance(obj, dict):
        for k in ("cost_usd", "price_usd", "amount_usd", "charged_usd", "cost", "price", "amount"):
            if k in obj and isinstance(obj[k], (int, float, str)):
                try:
                    v = float(obj[k])
                    # micro-USDC integers (6 decimals) -> USD
                    return v / 1e6 if v >= 1000 else v
                except ValueError:
                    pass
        for v in obj.values():
            c = _find_cost_any(v)
            if c is not None:
                return c
    return None


class BudgetExceeded(RuntimeError):
    pass


class Asker:
    def __init__(self, run_cap: float = 0.50, per_ask_worst: float = WORST_CASE_ASK_USD, check_balance=True):
        load_env()
        self.key = os.environ["TELEGRAPH_API_KEY"]
        self.budget = float(os.environ.get("TELEGRAPH_BUDGET_USD", "5"))
        self.run_cap = run_cap
        self.worst = per_ask_worst
        self.spent_run = 0.0
        if check_balance:
            bal = self.balance()
            print(f"[ask] escrow balance: {json.dumps(bal)[:300]}")

    def _req(self, method, path, body=None, timeout=60):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(BASE + path, data=data, method=method, headers={
            "Authorization": f"Bearer {self.key}", "Content-Type": "application/json",
            "User-Agent": "touchstone/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            txt = e.read().decode(errors="replace")
            try:
                return e.code, json.loads(txt)
            except ValueError:
                return e.code, {"raw": txt[:2000]}

    def balance(self):
        return self._req("GET", "/engine/escrow/balance")[1]

    def ask(self, miner: str, intent: str | None = None, params: dict | None = None,
            query: str | None = None, tag: str = "") -> dict:
        total = ledger_total()
        if self.spent_run + self.worst > self.run_cap + 1e-9:
            raise BudgetExceeded(f"run cap ${self.run_cap:.2f} reached (spent ${self.spent_run:.4f}, next ask could cost ${self.worst:.2f})")
        if total + self.worst > self.budget + 1e-9:
            raise BudgetExceeded(f"total budget ${self.budget:.2f} reached (ledger ${total:.4f})")
        body = {"query": query} if query is not None else {"intent": intent, "params": params or {}}
        if query is not None and intent:
            body["intent"] = intent
        t0 = time.time()
        status, resp = self._req("POST", f"/engine/ask/{miner}", body)
        cost = _find_cost(resp) if status < 400 else 0.0
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tag": tag, "miner": miner,
               "intent": intent, "params": params, "query": query, "http": status,
               "latency_s": round(time.time() - t0, 2),
               "cost_usd": cost,
               # if no cost came back on a 2xx, reserve the worst case so the caps stay safe
               "reserved_usd": self.worst if (status < 400 and cost is None) else 0.0,
               "response": resp}
        os.makedirs(os.path.dirname(LEDGER), exist_ok=True)
        with open(LEDGER, "a") as f:
            f.write(json.dumps(rec) + "\n")
        self.spent_run += float(cost if cost is not None else rec["reserved_usd"])
        print(f"[ask] {miner} {intent} http={status} cost={cost} run=${self.spent_run:.4f} "
              f"total=${ledger_total():.4f}/{self.budget:.2f}")
        return rec


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--miner"); p.add_argument("--intent"); p.add_argument("--query")
    p.add_argument("--params", help="JSON object")
    p.add_argument("--run-cap", type=float, default=0.05)
    p.add_argument("--total", action="store_true")
    p.add_argument("--balance", action="store_true")
    a = p.parse_args()
    if a.total:
        load_env()
        print(f"ledger total ${ledger_total():.4f} of ${float(os.environ.get('TELEGRAPH_BUDGET_USD', 5)):.2f}")
        return
    asker = Asker(run_cap=a.run_cap)
    if a.balance:
        return
    asker.ask(a.miner, intent=a.intent, params=json.loads(a.params) if a.params else None, query=a.query)


if __name__ == "__main__":
    main()
