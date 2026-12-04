"""Touchstone Guard: an agent that buys intelligence through Touchstone Ask and then acts on it.

Two workflows, each one paid Telegraph ask per input, each ending in a decision, an action and a memo:

  payout    (Mission 01 Exchange) screen a payee before money moves.
            python ask/guard.py payout --payee "Wagner Group" --amount 250 --to 0xabc...
            -> RELEASE (payment instruction issued) | HOLD (payment held, escalated) | REVIEW (held for a human)

  pay       (Solana agentic payments) an agent pays an invoice on Solana devnet only after Touchstone clears
            both the payee's name and the destination wallet against OFAC. RELEASE sends a real devnet transfer
            whose on-chain memo carries the screening digest; HOLD and REVIEW send nothing.
            python ask/guard.py pay --payee "Northwind Analytics" --wallet <solana address> --sol 0.01

  wallets   (institutional counterparty / delegator screening) screen a batch of addresses on any chain
            against OFAC's published crypto addresses before a reward run or onboarding.
            python ask/guard.py wallets --from delegators.csv
            -> RELEASE (all clear) | HOLD (some listed) | REVIEW (some unchecked)

  validators (staking desk) before routing delegations or paying an operator, confirm each validator is funded
            (effective balance from the most accurate miner, checked on the beacon chain).
            python ask/guard.py validators --index 2000000 --index 500000 --min-eth 32
            -> ALLOW | HOLD (some under-funded) | REVIEW (some unchecked)

  incidents (staking desk / operator on-call) incident report for a validator set, straight from the beacon chain:
            slashed, exited, offline, missed attestations, ETH on the validators with a problem and what an offline
            day costs them. Free (no Telegraph purchase); the same report is what touchstone-validators sells.
            python ask/guard.py incidents --index 12 --index 854242 --index 500000
            python ask/guard.py incidents --from validators.txt
            -> ALLOW (all healthy) | HOLD (incidents: take them out of routing, page the operator) | REVIEW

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
sys.path.insert(0, os.path.join(ROOT, "site", "api", "_touchstone"))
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
    if memo.get("per_validator"):
        lines += ["", "## Validators", "", "| index | status | why |", "|---|---|---|"]
        lines += [f"| {r['validator_index']} | {r['status']} | {r['why']} |" for r in memo["per_validator"]]
    if memo.get("per_wallet"):
        lines += ["", "## Wallets", "", "| wallet | status | why |", "|---|---|---|"]
        lines += [f"| `{r['wallet']}` | {r['status']} | {r['why']} |" for r in memo["per_wallet"]]
    oc = memo.get("onchain")
    if oc:
        lines += ["", "## On chain", "",
                  f"- {oc.get('cluster', 'devnet')} transfer `{oc.get('signature')}` ({oc.get('lamports')} lamports "
                  f"{oc.get('from')} → {oc.get('to')}), slot {oc.get('slot')}",
                  f"- on-chain memo: `{oc.get('memo')}`", f"- {oc.get('explorer')}",
                  f"- read back from chain: {json.dumps(oc.get('confirmation'))}"] if oc.get("signature") else \
                 ["", "## On chain", "", f"- transfer failed: {oc.get('error')}"]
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


# ---------------------------------------------------------------- pay (Solana devnet)
SOL_NOTE = ("Telegraph testnet asks paid in test USDC. The transfer is a real Solana devnet transaction (devnet SOL "
            "has no value); its memo instruction carries the screening digest so the payment and this memo point "
            "at each other.")
PAY_SCRIPT = os.path.join(ROOT, "solana", "pay.js")


def combine(decisions: list[tuple[str, str, str]]) -> tuple[str, str]:
    """[(what, decision, reason)] -> one decision. Any HOLD holds; any REVIEW reviews; only all-RELEASE pays."""
    for want in ("HOLD", "REVIEW"):
        bad = [f"{what}: {why}" for what, dec, why in decisions if dec == want]
        if bad:
            return want, "; ".join(bad)
    return "RELEASE", "; ".join(f"{what}: {why}" for what, _, why in decisions)


def screen_digest(evidence: list[dict]) -> str:
    return hashlib.sha256(_canon(evidence).encode()).hexdigest()


def send_sol(to: str, sol: float, memo_text: str) -> dict:
    import subprocess
    try:
        r = subprocess.run(["node", PAY_SCRIPT, to, str(sol), memo_text], capture_output=True, text=True, timeout=90,
                           env=dict(os.environ))
        out = json.loads((r.stdout.strip().splitlines() or ["{}"])[-1])
    except (subprocess.TimeoutExpired, ValueError, OSError) as e:
        out = {"error": f"{type(e).__name__}: {e}"[:300]}
    out["memo"] = memo_text
    return out


def confirm_sol(signature: str, to: str, lamports: int, memo_text: str, rpc: str | None = None) -> dict:
    """Read the transaction back from the chain: finalized, no error, recipient credited, memo present."""
    import urllib.request
    rpc = rpc or os.environ.get("SOLANA_RPC", "https://api.devnet.solana.com")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getTransaction",
                       "params": [signature, {"encoding": "json", "commitment": "confirmed",
                                              "maxSupportedTransactionVersion": 0}]}).encode()
    for _ in range(10):
        try:
            with urllib.request.urlopen(urllib.request.Request(rpc, data=body, headers={"content-type": "application/json"}),
                                        timeout=20) as r:
                tx = json.loads(r.read()).get("result")
        except (OSError, ValueError):
            tx = None
        if tx:
            keys = tx["transaction"]["message"]["accountKeys"]
            meta = tx["meta"]
            i = keys.index(to) if to in keys else None
            credited = (meta["postBalances"][i] - meta["preBalances"][i]) if i is not None else None
            memo_ok = any(memo_text in l for l in meta.get("logMessages") or [])
            ok = meta.get("err") is None and credited == lamports and memo_ok
            return {"settled": ok, "slot": tx["slot"], "credited_lamports": credited, "memo_on_chain": memo_ok,
                    "error": meta.get("err")}
        time.sleep(3)
    return {"settled": False, "error": "transaction not found on chain"}


def run_pay(payee: str, wallet: str, sol: float, run_cap: float, asker=None, sender=None) -> dict:
    t0 = time.time()
    ask = asker or ts.ask
    d_name = ask(SANCTIONS, {"name": payee}, run_cap=run_cap, do_verify=True, tag="guard-pay")
    d_wallet = ask(SANCTIONS, {"name": wallet}, run_cap=run_cap, do_verify=True, tag="guard-pay")
    (n_dec, n_why), (w_dec, w_why) = decide_payout(d_name), decide_payout(d_wallet)
    decision, reason = combine([("payee name", n_dec, n_why), ("wallet", w_dec, w_why)])
    evidence = [_evidence(d_name), _evidence(d_wallet)]
    digest = screen_digest(evidence)
    onchain = None
    if decision == "RELEASE":
        memo_text = f"touchstone-guard RELEASE screen:{digest[:32]}"
        onchain = (sender or send_sol)(wallet, sol, memo_text)
        if onchain.get("signature") and sender is None:
            onchain["confirmation"] = confirm_sol(onchain["signature"], wallet, onchain.get("lamports"), memo_text)
        settled = (onchain.get("confirmation") or {}).get("settled")
        action = (f"paid {sol} devnet SOL to {wallet}" + ("; read back from chain: settled, memo present" if settled
                  else "; read back from chain: NOT confirmed, flagged" if sender is None else "")
                  if onchain.get("signature") else f"cleared to pay, but the devnet transfer failed: {onchain.get('error')}")
    else:
        action = {"HOLD": "payment not sent; escalated to compliance",
                  "REVIEW": "payment not sent; held until a human reviews the screens"}[decision]
    cost = sum((d.get("cost_usd") or 0.0) for d in (d_name, d_wallet))
    memo = seal({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "workflow": "pay",
                 "subject": f"{payee} / {wallet}", "decision": decision, "reason": reason, "action": action,
                 "instruction": {"payee": payee, "to": wallet, "amount": sol, "token": "SOL (devnet)",
                                 "network": "Solana devnet"},
                 "screen_digest": digest, "onchain": onchain, "evidence": evidence,
                 "paid_asks": sum(1 for d in (d_name, d_wallet) if d.get("cost_usd")),
                 "total_cost_usd": round(cost, 4), "latency_s": round(time.time() - t0, 1), "network": SOL_NOTE})
    memo["memo_md"] = write_md(memo)
    return memo


# ---------------------------------------------------------------- wallet batch (institutional counterparty screen)
def wallets_from_file(path: str) -> list[str]:
    """One address per line, or a CSV whose first column is the address. Lines starting with # are skipped."""
    out = []
    for line in open(path):
        a = line.split(",")[0].strip()
        if a and not a.startswith("#") and a.lower() not in ("wallet", "address") and a not in out:
            out.append(a)
    return out


def run_wallet_batch(wallets: list[str], run_cap: float, max_wallets: int, asker=None) -> dict:
    """Screen a batch of counterparty / delegator wallets (any chain) before a payout or onboarding run.
    Each wallet gets one paid, source-checked ask. CLEAR only when the checked answer says not listed."""
    t0 = time.time()
    ask = asker or ts.ask
    rows, evidence, cost = [], [], 0.0
    for i, w in enumerate(wallets):
        if i >= max_wallets:
            rows.append({"wallet": w, "status": "REVIEW", "why": f"over the per-run limit of {max_wallets}; not screened"})
            continue
        d = ask(SANCTIONS, {"name": w}, run_cap=run_cap, do_verify=True, tag="guard-wallets")
        dec, why = decide_payout(d)
        rows.append({"wallet": w, "status": {"RELEASE": "CLEAR", "HOLD": "LISTED", "REVIEW": "REVIEW"}[dec], "why": why,
                     "miner": d.get("picked"), "receipt": (d.get("receipt") or {}).get("receipt_hash")
                     if isinstance(d.get("receipt"), dict) else d.get("receipt")})
        evidence.append(_evidence(d))
        cost += d.get("cost_usd") or 0.0
    n = {k: sum(r["status"] == k for r in rows) for k in ("CLEAR", "LISTED", "REVIEW")}
    decision = "HOLD" if n["LISTED"] else "REVIEW" if n["REVIEW"] else "RELEASE"
    reason = (f"{n['CLEAR']} clear, {n['LISTED']} on OFAC's address list, {n['REVIEW']} need a human "
              f"(of {len(wallets)} wallets)")
    action = {"RELEASE": "batch cleared for payout",
              "HOLD": "listed wallets removed from the batch and escalated; the rest wait for compliance sign-off",
              "REVIEW": "batch held until a human reviews the unscreened or unchecked wallets"}[decision]
    memo = seal({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "workflow": "wallets",
                 "subject": f"{len(wallets)} wallets", "decision": decision, "reason": reason, "action": action,
                 "per_wallet": rows, "evidence": evidence, "paid_asks": sum(1 for e in evidence if e.get("cost_usd")),
                 "total_cost_usd": round(cost, 4), "latency_s": round(time.time() - t0, 1),
                 "network": "Telegraph testnet, paid in test USDC. Screening only; no funds move."})
    memo["memo_md"] = write_md(memo)
    return memo


# ---------------------------------------------------------------- validators (staking desk)
VALIDATOR = "VALIDATOR_PERFORMANCE_VERIFY_GENERAL"


def decide_validator(d: dict, min_gwei: int) -> tuple[str, str]:
    ans, chk = d.get("answer"), (d.get("verified") or {})
    if not d.get("picked") or not isinstance(ans, dict) or ans.get("effective_balance") is None:
        return "REVIEW", "no miner returned an effective balance; not treated as healthy"
    if chk.get("label") != "correct":
        return "REVIEW", f"the answer did not match the beacon chain ({chk.get('label')}: {chk.get('why', '')}); a human decides"
    v = float(ans["effective_balance"])
    v = v * 1e9 if v < 1e5 else v  # ETH alias
    if v >= min_gwei:
        return "ALLOW", f"effective balance {v / 1e9:g} ETH ≥ {min_gwei / 1e9:g} ETH, confirmed on the beacon chain ({chk['why']})"
    return "HOLD", f"effective balance {v / 1e9:g} ETH < {min_gwei / 1e9:g} ETH, confirmed on the beacon chain ({chk['why']})"


def run_validators(indices: list[int], min_eth: float, run_cap: float, asker=None) -> dict:
    """Before routing delegations or paying an operator's fee: is each validator actually funded? One checked ask each."""
    t0 = time.time()
    ask = asker or ts.ask
    rows, evidence, cost = [], [], 0.0
    for i in indices:
        d = ask(VALIDATOR, {"validator_index": int(i)}, run_cap=run_cap, do_verify=True, tag="guard-validators")
        dec, why = decide_validator(d, int(min_eth * 1e9))
        rows.append({"validator_index": int(i), "status": dec, "why": why, "miner": d.get("picked")})
        evidence.append(_evidence(d))
        cost += d.get("cost_usd") or 0.0
    n = {k: sum(r["status"] == k for r in rows) for k in ("ALLOW", "HOLD", "REVIEW")}
    decision = "HOLD" if n["HOLD"] else "REVIEW" if n["REVIEW"] else "ALLOW"
    memo = seal({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "workflow": "validators",
                 "subject": f"{len(indices)} validators, min {min_eth:g} ETH", "decision": decision,
                 "reason": f"{n['ALLOW']} funded, {n['HOLD']} under the minimum, {n['REVIEW']} unchecked",
                 "action": {"ALLOW": "all validators eligible for new delegations / fee payout",
                            "HOLD": "under-funded validators taken out of the routing set and flagged",
                            "REVIEW": "routing change held until a human reviews the unchecked validators"}[decision],
                 "per_validator": rows, "evidence": evidence,
                 "paid_asks": sum(1 for e in evidence if e.get("cost_usd")), "total_cost_usd": round(cost, 4),
                 "latency_s": round(time.time() - t0, 1),
                 "network": "Telegraph testnet, paid in test USDC. Reads Ethereum mainnet beacon data; no funds move."})
    memo["memo_md"] = write_md(memo)
    return memo


# ---------------------------------------------------------------- validator incidents
def indices_from_file(path: str) -> list[int]:
    txt = open(path).read()
    return [int(x) for x in re.findall(r"\b\d{1,9}\b", txt)]


def run_incidents(indices: list[int], report=None) -> dict:
    """Incident report for a validator set, sealed as a memo. Reads the beacon chain directly; nothing is bought."""
    import validators as vreport
    t0 = time.time()
    r = (report or vreport.report)(indices)
    rows = [{"validator_index": x["validator_index"], "status": x["verdict"], "why": x["why"]} for x in r["validators"]]
    act = {"ALLOW": "all validators healthy: keep routing delegations to them",
           "HOLD": "validators with incidents taken out of the routing set; operator paged with this memo",
           "REVIEW": "routing unchanged; a human looks at the degraded or unknown validators"}[r["decision"]]
    memo = seal({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "workflow": "incidents",
                 "subject": f"{len(rows)} validators, epoch {r['checked_epoch']}", "decision": r["decision"],
                 "reason": (f"{r['summary']}; {r['eth_on_validators_with_incidents']:g} ETH on validators with incidents; "
                            f"about {r['estimated_cost_per_day_if_incidents_continue_eth']:g} ETH a day if the offline or missing "
                            f"ones stay down"),
                 "action": act, "per_validator": rows, "evidence": [], "report": r,
                 "paid_asks": 0, "total_cost_usd": 0.0, "latency_s": round(time.time() - t0, 1),
                 "network": "Reads Ethereum mainnet beacon data through the public beacon API; nothing bought, no funds move."})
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
    q = s.add_parser("pay", help="screen payee name and wallet, then pay on Solana devnet or hold")
    q.add_argument("--payee", required=True); q.add_argument("--wallet", required=True)
    q.add_argument("--sol", type=float, default=0.01); q.add_argument("--run-cap", type=float, default=0.10)
    w = s.add_parser("wallets", help="screen a batch of wallets (any chain) before a payout or onboarding run")
    w.add_argument("--wallet", action="append", default=[]); w.add_argument("--from", dest="src")
    w.add_argument("--max-wallets", type=int, default=20); w.add_argument("--run-cap", type=float, default=0.25)
    v = s.add_parser("validators", help="check validators are funded before routing delegations or paying fees")
    v.add_argument("--index", type=int, action="append", required=True); v.add_argument("--min-eth", type=float, default=32)
    v.add_argument("--run-cap", type=float, default=0.25)
    n = s.add_parser("incidents", help="incident report for a validator set, straight from the beacon chain")
    n.add_argument("--index", type=int, action="append", default=[]); n.add_argument("--from", dest="src")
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
    if a.cmd == "validators":
        m = run_validators(a.index, a.min_eth, a.run_cap)
        print(json.dumps({k: m.get(k) for k in ("decision", "reason", "action", "per_validator", "total_cost_usd",
                                                "latency_s", "memo_hash", "memo_md")}, indent=1))
        sys.exit({"ALLOW": 0, "HOLD": 1, "REVIEW": 2}[m["decision"]])
    if a.cmd == "incidents":
        idx = a.index + (indices_from_file(a.src) if a.src else [])
        m = run_incidents(idx)
        print(json.dumps({k: m.get(k) for k in ("decision", "reason", "action", "per_validator", "latency_s",
                                                "memo_hash", "memo_md")}, indent=1))
        sys.exit({"ALLOW": 0, "HOLD": 1, "REVIEW": 2}[m["decision"]])
    if a.cmd == "wallets":
        ws = a.wallet + (wallets_from_file(a.src) if a.src else [])
        m = run_wallet_batch(ws, a.run_cap, a.max_wallets)
        print(json.dumps({k: m.get(k) for k in ("decision", "reason", "action", "per_wallet", "total_cost_usd",
                                                "latency_s", "memo_hash", "memo_md")}, indent=1))
        sys.exit({"RELEASE": 0, "HOLD": 1, "REVIEW": 2}[m["decision"]])
    if a.cmd == "pay":
        m = run_pay(a.payee, a.wallet, a.sol, a.run_cap)
        print(json.dumps({k: m.get(k) for k in ("decision", "reason", "action", "onchain", "total_cost_usd", "latency_s",
                                                "memo_hash", "memo_md")}, indent=1))
        sys.exit({"RELEASE": 0, "HOLD": 1, "REVIEW": 2}[m["decision"]])
    cves = a.cve + (cves_from_file(a.src) if a.src else [])
    m = run_cve_gate(cves, a.threshold, a.run_cap, a.max_cves)
    print(json.dumps({k: m[k] for k in ("decision", "reason", "action", "per_cve", "total_cost_usd", "latency_s", "memo_hash", "memo_md")}, indent=1))
    sys.exit({"BLOCK": 1, "REVIEW": 2 if a.fail_on_review else 0, "ALLOW": 0}[m["decision"]])


if __name__ == "__main__":
    main()
