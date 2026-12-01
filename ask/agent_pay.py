"""An agent that pays invoices on Solana devnet, but only after Touchstone Guard clears each one.

    SOLANA_KEYPAIR=~/agent.json python ask/agent_pay.py examples/invoices.json

For every invoice the agent buys two sanctions screens through Touchstone (payee name, destination wallet),
each checked against OFAC before it counts. Both clear -> a real devnet transfer whose memo instruction carries
the screening digest. Anything listed or unchecked -> nothing is sent. Every decision is a hash-chained memo
in results/guard/. Prints one line per invoice and exits non-zero if any payment was held.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard  # noqa: E402


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(guard.ROOT, "examples", "invoices.json")
    if not os.environ.get("SOLANA_KEYPAIR"):
        raise SystemExit("set SOLANA_KEYPAIR to a devnet keypair file (JSON secret-key array) outside the repo")
    held = 0
    for inv in json.load(open(path)):
        m = guard.run_pay(inv["payee"], inv["wallet"], float(inv.get("sol", 0.01)), run_cap=0.10)
        oc = m.get("onchain") or {}
        print(f"{m['decision']:8} {inv['payee'][:28]:28} {inv['wallet'][:12]}…  "
              f"{oc.get('explorer') or m['action']}  (${m['total_cost_usd']:.2f}, memo {m['memo_hash'][:12]})")
        held += m["decision"] != "RELEASE"
    sys.exit(1 if held else 0)


if __name__ == "__main__":
    main()
