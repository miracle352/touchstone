"""Touchstone Ask as an MCP server (stdio, JSON-RPC 2.0, no dependencies beyond the repo).

Add it to an MCP client, e.g. Claude Code:
    claude mcp add touchstone -- python3 /path/to/touchstone/ask/mcp_server.py
or Claude Desktop's config:
    {"mcpServers": {"touchstone": {"command": "python3", "args": ["/path/to/touchstone/ask/mcp_server.py"]}}}
Needs .env with TELEGRAPH_API_KEY and TELEGRAPH_BUDGET_USD in the repo root (see bench/ask.py).

Tools:
  touchstone_intents   which intents Touchstone has checked, and the params each takes
  touchstone_pick      ranked miners for an intent by checked accuracy, vs the leaderboard's rank 1 (free)
  touchstone_ask       buy an answer from the best-checked miner (capped spend, receipt returned)
  touchstone_guard_payout    screen a payee, then release or hold the payment (memo + receipt)
  touchstone_guard_cve_gate  allow or block a dependency update on its CVEs (memo + receipts)
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import touchstone_ask as ts  # noqa: E402

PROTOCOL = "2024-11-05"
TOOLS = [
    {"name": "touchstone_intents",
     "description": "List the Telegraph intents Touchstone has checked against public sources, with the params each intent takes and how much evidence exists.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "touchstone_pick",
     "description": "Free. Rank the miners for a Telegraph intent by how often their paid answers matched a public source, and show which miner the leaderboard would route to instead.",
     "inputSchema": {"type": "object", "properties": {"intent": {"type": "string", "description": "e.g. VULNERABILITY_TRIAGE_GENERAL"}},
                     "required": ["intent"]}},
    {"name": "touchstone_ask",
     "description": "Paid (test USDC, about $0.01). Buy an answer for a Telegraph intent from the miner with the best checked accuracy, falling back to the next one if it fails. Returns the answer, cost, receipt and why that miner was picked. Set verify to check the answer against the public source.",
     "inputSchema": {"type": "object", "properties": {
         "intent": {"type": "string"}, "params": {"type": "object", "description": "intent params, see touchstone_intents"},
         "verify": {"type": "boolean", "default": False},
         "max_usd": {"type": "number", "default": 0.05, "description": "spend cap for this call"}},
         "required": ["intent", "params"]}},
    {"name": "touchstone_guard_payout",
     "description": "Paid (about $0.01). Screen a payee for sanctions through the best-checked miner, check the answer against the OFAC lists, then RELEASE (payment instruction queued), HOLD (escalated) or REVIEW. Only a checked, clean screen releases. Writes a hash-chained memo with the receipt. Testnet: the instruction is simulated, no funds move.",
     "inputSchema": {"type": "object", "properties": {
         "payee": {"type": "string"}, "amount": {"type": "number"}, "to": {"type": "string", "description": "destination wallet"}},
         "required": ["payee", "amount"]}},
    {"name": "touchstone_guard_cve_gate",
     "description": "Paid (about $0.01 per CVE, at most 5). Buy CVE triage from the best-checked miner, check each score against NVD, and return ALLOW, BLOCK (a confirmed score at or above the threshold) or REVIEW (anything unconfirmed). Writes a hash-chained memo with receipts.",
     "inputSchema": {"type": "object", "properties": {
         "cves": {"type": "array", "items": {"type": "string"}}, "threshold": {"type": "number", "default": 7.0}},
         "required": ["cves"]}},
]


def call(name, args):
    # the paying client prints progress; keep stdout clean for JSON-RPC
    with contextlib.redirect_stdout(io.StringIO()):
        if name == "touchstone_intents":
            return ts.intents()
        if name == "touchstone_pick":
            return ts.pick(args["intent"])
        if name == "touchstone_ask":
            cap = min(float(args.get("max_usd", 0.05)), 0.10)
            return ts.ask(args["intent"], args["params"], run_cap=cap, do_verify=bool(args.get("verify")), tag="touchstone-ask-mcp")
        if name == "touchstone_guard_payout":
            import guard
            return guard.run_payout(args["payee"], float(args["amount"]), args.get("to"), run_cap=0.05)
        if name == "touchstone_guard_cve_gate":
            import guard
            return guard.run_cve_gate(list(args["cves"]), float(args.get("threshold", 7.0)), run_cap=0.10, max_cves=5)
    raise KeyError(name)


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"protocolVersion": PROTOCOL, "capabilities": {"tools": {}},
                "serverInfo": {"name": "touchstone", "version": "0.1.0"}}
    if m == "tools/list":
        return {"tools": TOOLS}
    if m == "tools/call":
        p = msg.get("params", {})
        try:
            data = call(p.get("name"), p.get("arguments") or {})
            return {"content": [{"type": "text", "text": json.dumps(data, indent=1)}]}
        except SystemExit as e:
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
        except Exception as e:
            return {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}], "isError": True}
    if m == "ping":
        return {}
    if mid is None:
        return None  # notification
    raise ValueError(f"method not found: {m}")


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            res = handle(msg)
            if msg.get("id") is None:
                continue
            out = {"jsonrpc": "2.0", "id": msg["id"], "result": res}
        except ValueError as e:
            out = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32601, "message": str(e)}}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
