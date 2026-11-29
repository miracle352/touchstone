"""Minimal MCP client: drives ask/mcp_server.py over stdio like an agent would."""
import json, subprocess, sys
p = subprocess.Popen([sys.executable, "ask/mcp_server.py"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd=(sys.argv[1] if len(sys.argv) > 1 else __import__("os").path.dirname(__import__("os").path.dirname(__import__("os").path.abspath(__file__)))))
def rpc(i, method, params=None):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params or {}}) + "\n"); p.stdin.flush()
    return json.loads(p.stdout.readline())
print("init:", rpc(1, "initialize")["result"]["serverInfo"])
print("tools:", [t["name"] for t in rpc(2, "tools/list")["result"]["tools"]])
pick = json.loads(rpc(3, "tools/call", {"name": "touchstone_pick", "arguments": {"intent": "FACT_CHECK_GENERAL"}})["result"]["content"][0]["text"])
print("pick: rank1 =", pick["leaderboard_rank1"], pick["leaderboard_rank1_checked"], "| top candidate =", pick["candidates"][0]["miner"], pick["candidates"][0]["checked"])
res = rpc(4, "tools/call", {"name": "touchstone_ask", "arguments": {"intent": "FACT_CHECK_GENERAL", "params": {"claim": "Abuja is the capital of Nigeria."}, "verify": True}})
d = json.loads(res["result"]["content"][0]["text"])
print(json.dumps({k: d[k] for k in ["picked", "why", "leaderboard_would_pick", "answer", "cost_usd", "verified"]}, indent=1)[:1500])
print("receipt_hash:", (d.get("receipt") or {}).get("receipt_hash"))
p.stdin.close(); p.wait()
