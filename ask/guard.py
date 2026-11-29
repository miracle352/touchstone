"""Touchstone Guard: an agent that buys intelligence through Touchstone Ask and then acts on it.

Two workflows, each one paid Telegraph ask per input, each ending in a decision, an action and a memo:

  payout    (Mission 01 Exchange) screen a payee before money moves.
            python ask/guard.py payout --payee "Wagner Group" --amount 250 --to 0xabc...
            -> RELEASE (payment instruction issued) | HOLD (payment held, escalated) | REVIEW (held for a human)

  cve-gate  (Mission 10 Model Economy) gate a dependency update on the CVEs it brings in.
            python ask/guard.py cve-gate --cve CVE-2024-3400 --cve CVE-2021-44228 --threshold 7.0
            python ask/guard.py cve-gate --from audit.json        # pip-audit / npm audit / osv-scanner output
            -> ALLOW (exit 0) | BLOCK (exit 1) | REVIEW (exit 2 with --fail-on-review, else 0 + warning)

Rules the guard keeps (from the mission brief: never label an unsupported result as safe):
  * Only an answer that was checked against the public source can RELEASE / ALLOW.
  * A null, unparseable or unchecked answer is never treated as clean: it goes to REVIEW.
  * If the paid answer disagrees with the public source, the guard says so and does not trust the answer.

Every run writes a memo (JSON + Markdown) to results/guard/, chained by hash to the previous memo so an edited
or deleted memo shows up (tamper-evident, not a signature). Memos carry the escrow receipts, cost and latency.

Testnet: asks are paid in test USDC on Telegraph's testnet. The payout action issues a payment instruction into a
local queue; it does not move funds. That is labelled in every memo.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ask"))
sys.path.insert(0, os.path.join(ROOT, "bench"))
import touchstone_ask as ts  # noqa: E402

GUARD_DIR = os.path.join(ROOT, "results", "guard")
MEMOS = os.path.join(GUARD_DIR, "memos.jsonl")
PAYOUTS = os.path.join(GUARD_DIR, "payouts.jsonl")
SANCTIONS = "SANCTIONS_SCREENING_MATCH_GENERAL"
VULN = "VULNERABILITY_TRIAGE_GENERAL"
NETWORK_NOTE = ("Telegraph testnet, paid in test USDC. The payout action writes a payment instruction to a local "
                "queue; no funds move.")


# ---------------------------------------------------------------- memo chain
def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def last_memo_hash(path=None) -> str:
    path = path or MEMOS
    if not os.path.exists(path):
        return "0" * 64
    last = None
    for line in open(path):
        if line.strip():
            last = json.loads(line)
    return last["memo_hash"] if last else "0" * 64


def seal(memo: dict, path=None) -> dict:
    """Chain the memo to the previous one and append it. memo_hash = sha256(canonical memo without memo_hash)."""
    path = path or MEMOS
    os.makedirs(os.path.dirname(path), exist_ok=True)
    memo = dict(memo, prev_memo_hash=last_memo_hash(path))
    memo["memo_hash"] = hashlib.sha256(_canon(memo).encode()).hexdigest()
    with open(path, "a") as f:
        f.write(_canon(memo) + "\n")
    return memo


def verify_chain(path=None) -> tuple[bool, str]:
    path = path or MEMOS
    prev = "0" * 64
    if not os.path.exists(path):
        return True, "no memos yet"
    for n, line in enumerate(l for l in open(path) if l.strip()):
        m = json.loads(line)
        h = m.pop("memo_hash")
        if m.get("prev_memo_hash") != prev:
            return False, f"memo {n} does not follow the previous memo"
        if hashlib.sha256(_canon(m).encode()).hexdigest() != h:
            return False, f"memo {n} was edited after it was written"
        prev = h
    return True, f"{n + 1} memos, chain intact"


def _evidence(d: dict) -> dict:
    """The parts of a Touchstone Ask decision a reviewer needs."""
    rh = d.get("receipt") or {}
    return {"intent": d.get("intent"), "params": d.get("params"), "miner": d.get("picked"), "why_this_miner": d.get("why"),
            "leaderboard_would_pick": d.get("leaderboard_would_pick"),
            "leaderboard_pick_checked": d.get("leaderboard_pick_checked"), "answer": d.get("answer"),
            "checked_against_source": d.get("verified"), "cost_usd": d.get("cost_usd", 0.0),
            "receipt_hash": rh.get("receipt_hash") if isinstance(rh, dict) else rh, "tried": d.get("tried")}


def _md(memo: dict) -> str:
    lines = [f"# Touchstone Guard memo: {memo['workflow']} → **{memo['decision']}**", "",
             f"- When: {memo['ts']}", f"- Subject: {memo['subject']}", f"- Action taken: {memo['action']}",
             f"- Why: {memo['reason']}", f"- Total cost: ${memo['total_cost_usd']:.2f} test USDC, "
             f"{memo['paid_asks']} paid ask(s), {memo['latency_s']} s", f"- Network: {memo['network']}", "",
             "## Evidence", ""]
    for e in memo["evidence"]:
        chk = e.get("checked_against_source") or {}
        lines += [f"- **{e['intent']}** {json.dumps(e['params'])}: miner `{e['miner']}` ({e['why_this_miner']}); "
                  f"leaderboard would pick `{e['leaderboard_would_pick']}` ({e['leaderboard_pick_checked']} checked)",
                  f"  - answer: `{json.dumps(e['answer'])[:300]}`",
                  f"  - checked against source: {chk.get('label', 'not checked')}: {chk.get('why', '')}",
                  f"  - cost ${e['cost_usd']:.2f}, receipt `{e['receipt_hash']}`"]
    lines += ["", f"memo_hash `{memo['memo_hash']}` · follows `{memo['prev_memo_hash']}`"]
    return "\n".join(lines) + "\n"


def write_md(memo: dict) -> str:
    os.makedirs(GUARD_DIR, exist_ok=True)
    p = os.path.join(GUARD_DIR, f"{memo['ts'].replace(':', '')}_{memo['workflow']}.md")
    open(p, "w").write(_md(memo))
    return p


# ---------------------------------------------------------------- payout
def decide_payout(d: dict) -> tuple[str, str]:
    """Decision from one sanctions screen. Only a checked, clean answer releases money."""
    ans = d.get("answer")
    chk = (d.get("verified") or {}).get("label")
    why = (d.get("verified") or {}).get("why", "")
    if not d.get("picked") or ans is None:
        return "REVIEW", "no miner returned an answer; payment held for a human"
    matched = ans.get("matched") if isinstance(ans, dict) else None
    if matched is None:
        return "REVIEW", "the screen came back without a match result; an empty screen is not a clean screen"
    if chk == "correct":
        return ("HOLD", f"payee matches a sanctions list ({why})") if matched else \
               ("RELEASE", f"no sanctions match, confirmed against the OFAC lists ({why})")
    if chk == "wrong":
        if not matched:
            return "HOLD", f"the miner said no match but the OFAC lists do list this name ({why}); held and flagged"
        return "REVIEW", f"the miner reported a match the OFAC lists don't show ({why}); a human decides"
    return "REVIEW", f"the answer could not be checked against the public lists ({why or 'no checker'})"


def run_payout(payee: str, amount: float, to: str | None, run_cap: float, asker=None) -> dict:
    t0 = time.time()
    d = (asker or ts.ask)(SANCTIONS, {"name": payee}, run_cap=run_cap, do_verify=True, tag="guard-payout")
    decision, reason = decide_payout(d)
    instruction = {"payee": payee, "to": to, "amount": amount, "token": "USDC (test)", "network": "Ethereum Sepolia",
                   "status": {"RELEASE": "released", "HOLD": "held-escalated", "REVIEW": "held-for-review"}[decision],
                   "simulated": True}
    os.makedirs(GUARD_DIR, exist_ok=True)
    with open(PAYOUTS, "a") as f:
        f.write(_canon(dict(instruction, ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))) + "\n")
    action = {"RELEASE": f"payment instruction for {amount} test USDC to {to or payee} released to the queue",
              "HOLD": "payment held and escalated to compliance",
              "REVIEW": "payment held until a human reviews the screen"}[decision]
    memo = seal({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "workflow": "payout", "subject": payee,
                 "decision": decision, "reason": reason, "action": action, "instruction": instruction,
                 "evidence": [_evidence(d)], "paid_asks": 1 if d.get("cost_usd") else 0,
                 "total_cost_usd": round(d.get("cost_usd") or 0.0, 4), "latency_s": round(time.time() - t0, 1),
                 "network": NETWORK_NOTE})
    memo["memo_md"] = write_md(memo)
    return memo


# ---------------------------------------------------------------- cve gate
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def cves_from_file(path: str) -> list[str]:
    """Pull CVE ids out of pip-audit / npm audit / osv-scanner JSON (or any text)."""
    return sorted({c.upper() for c in CVE_RE.findall(open(path, encoding="utf-8", errors="replace").read())})


def decide_cve(d: dict, threshold: float) -> tuple[str, str, float | None]:
    ans = d.get("answer")
    chk = (d.get("verified") or {}).get("label")
    why = (d.get("verified") or {}).get("why", "")
    score = None
    if isinstance(ans, dict):
        try:
            score = float(ans.get("cvss_base_score"))
        except (TypeError, ValueError):
            score = None
    if not d.get("picked") or score is None:
        return "REVIEW", "no usable CVSS score came back; not treated as safe", None
    if chk == "correct":
        return (("BLOCK", f"CVSS {score} ≥ {threshold}, matches NVD", score) if score >= threshold
                else ("ALLOW", f"CVSS {score} < {threshold}, matches NVD", score))
    if chk == "wrong":
        return "REVIEW", f"the paid score {score} disagrees with NVD ({why}); not trusted", score
    return "REVIEW", f"score {score} could not be checked against NVD ({why or 'no checker'})", score


def run_cve_gate(cves: list[str], threshold: float, run_cap: float, max_cves: int, asker=None) -> dict:
    t0 = time.time()
    cves = sorted({c.upper() for c in cves})
    skipped = cves[max_cves:]
    rows, ev = [], []
    for c in cves[:max_cves]:
        d = (asker or ts.ask)(VULN, {"cve_id": c}, run_cap=run_cap, do_verify=True, tag="guard-cve-gate")
        dec, why, score = decide_cve(d, threshold)
        rows.append({"cve": c, "decision": dec, "cvss": score, "why": why, "miner": d.get("picked")})
        ev.append(_evidence(d))
    for c in skipped:
        rows.append({"cve": c, "decision": "REVIEW", "cvss": None, "why": f"over --max-cves {max_cves}; not checked", "miner": None})
    decs = {r["decision"] for r in rows}
    overall = "BLOCK" if "BLOCK" in decs else ("REVIEW" if "REVIEW" in decs or not rows else "ALLOW")
    reason = {"BLOCK": "at least one CVE at or above the threshold, confirmed against NVD",
              "REVIEW": "at least one CVE could not be confirmed; a human decides",
              "ALLOW": "every CVE confirmed against NVD and below the threshold"}[overall]
    action = {"BLOCK": "dependency update blocked", "REVIEW": "dependency update held for review",
              "ALLOW": "dependency update allowed"}[overall]
    cost = round(sum(e["cost_usd"] or 0 for e in ev), 4)
    memo = seal({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "workflow": "cve-gate",
                 "subject": ", ".join(cves) or "(no CVEs)", "decision": overall, "reason": reason, "action": action,
                 "threshold": threshold, "per_cve": rows, "evidence": ev,
                 "paid_asks": sum(1 for e in ev if e["cost_usd"]), "total_cost_usd": cost,
                 "latency_s": round(time.time() - t0, 1), "network": NETWORK_NOTE})
    memo["memo_md"] = write_md(memo)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(_md(memo) + "\n| CVE | CVSS | decision | why |\n|---|---|---|---|\n" +
                    "".join(f"| {r['cve']} | {r['cvss']} | {r['decision']} | {r['why']} |\n" for r in rows))
    return memo


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = ap.add_subparsers(dest="cmd", required=True)
    p = s.add_parser("payout", help="screen a payee, then release or hold the payment")
    p.add_argument("--payee", required=True); p.add_argument("--amount", type=float, required=True)
    p.add_argument("--to", help="destination wallet (shown in the instruction)")
    p.add_argument("--run-cap", type=float, default=0.05)
    g = s.add_parser("cve-gate", help="allow or block a dependency update on its CVEs")
    g.add_argument("--cve", action="append", default=[]); g.add_argument("--from", dest="src")
    g.add_argument("--threshold", type=float, default=7.0); g.add_argument("--max-cves", type=int, default=5)
    g.add_argument("--run-cap", type=float, default=0.20); g.add_argument("--fail-on-review", action="store_true")
    s.add_parser("verify-memos", help="check the memo hash chain")
    a = ap.parse_args()
    if a.cmd == "verify-memos":
        ok, msg = verify_chain()
        print(msg)
        sys.exit(0 if ok else 1)
    if a.cmd == "payout":
        m = run_payout(a.payee, a.amount, a.to, a.run_cap)
        print(json.dumps({k: m[k] for k in ("decision", "reason", "action", "total_cost_usd", "latency_s", "memo_hash", "memo_md")}, indent=1))
        return
    cves = a.cve + (cves_from_file(a.src) if a.src else [])
    m = run_cve_gate(cves, a.threshold, a.run_cap, a.max_cves)
    print(json.dumps({k: m[k] for k in ("decision", "reason", "action", "per_cve", "total_cost_usd", "latency_s", "memo_hash", "memo_md")}, indent=1))
    sys.exit({"BLOCK": 1, "REVIEW": 2 if a.fail_on_review else 0, "ALLOW": 0}[m["decision"]])


if __name__ == "__main__":
    main()
