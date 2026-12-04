"""Validator incident report, straight from the Ethereum beacon chain (public beacon API, no key).

For a set of validators (a staking desk's book, an operator's keys, a delegation shortlist) it answers:
is each one slashed, exited, offline, or missing attestations right now, how much ETH sits on the ones with a
problem, and what an offline day costs them. Everything is computed in code from four standard beacon-API calls:

  GET  /eth/v1/beacon/states/head/validators?id=...     status, slashed flag, balance, effective balance
  POST /eth/v1/beacon/rewards/attestations/{epoch}      what each validator earned for source/target/head in the
                                                        latest epoch the node still has, next to the ideal reward
  POST /eth/v1/validator/liveness/{epoch}               whether each validator was seen live in the last epoch
  GET  /eth/v1/validator/duties/proposer/{epoch}        whether one of them proposes a block this epoch

Public beacon nodes only keep the last few epochs, so this is a live snapshot, not a history. History comes from
running it on a schedule (see .github/workflows/validator-watch.yml) and keeping what it saw.

Cost of an offline day: per epoch a validator that misses its attestation loses the ideal source + target + head
reward and pays a penalty of about source + target. Both come from the epoch's own ideal-rewards table for that
validator's effective balance, times 225 epochs a day. It is an estimate (it ignores inactivity leaks and sync
committee duty) and is labelled as one.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

BEACON = os.environ.get("TOUCHSTONE_BEACON", "https://ethereum-beacon-api.publicnode.com")
UA = {"User-Agent": "touchstone-validators/0.2", "Content-Type": "application/json"}
EPOCHS_PER_DAY = 225
SLOTS_PER_EPOCH = 32
MAX_VALIDATORS = 100
GWEI = 1e9


def _get(path, body=None, timeout=12.0):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BEACON + path, data=data, headers=UA, method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def head_epoch():
    slot = int(_get("/eth/v1/beacon/headers/head")["data"]["header"]["message"]["slot"])
    return slot // SLOTS_PER_EPOCH, slot


def validator_states(indices):
    ids = ",".join(str(i) for i in indices)
    rows = _get(f"/eth/v1/beacon/states/head/validators?id={ids}")["data"]
    return {int(r["index"]): r for r in rows}


def attestation_rewards(indices, epoch_now):
    """Rewards for the newest epoch the node still holds state for: try a few recent epochs, newest first."""
    last_err = None
    for back in (2, 3, 1, 4):
        ep = epoch_now - back
        try:
            d = _get(f"/eth/v1/beacon/rewards/attestations/{ep}", [str(i) for i in indices])["data"]
            return ep, d
        except urllib.error.HTTPError as e:  # 404: state pruned or not built yet
            last_err = e
    raise OSError(f"no recent epoch with attestation rewards ({last_err})")


def liveness(indices, epoch):
    d = _get(f"/eth/v1/validator/liveness/{epoch}", [str(i) for i in indices])["data"]
    return {int(r["index"]): bool(r["is_live"]) for r in d}


def proposers(epoch):
    try:
        d = _get(f"/eth/v1/validator/duties/proposer/{epoch}")["data"]
    except (OSError, urllib.error.HTTPError, KeyError, ValueError):
        return {}
    return {int(r["validator_index"]): int(r["slot"]) for r in d}


def _ideal_for(ideal_rows, eff_gwei):
    """The ideal-rewards row for this effective balance (rows are per whole ETH of effective balance)."""
    best = None
    for r in ideal_rows:
        if int(r["effective_balance"]) == eff_gwei:
            return r
        if int(r["effective_balance"]) <= eff_gwei and (best is None or int(r["effective_balance"]) > int(best["effective_balance"])):
            best = r
    return best


def classify(state, att, live, ideal):
    """-> (verdict, why). Order matters: the worst thing that is true wins."""
    v, st = state["validator"], state["status"]
    if v.get("slashed"):
        return "SLASHED", f"slashed on the beacon chain (status {st})"
    if not st.startswith("active"):
        return "NOT ACTIVE", f"status {st}: not attesting, earns nothing"
    if st == "active_exiting":
        return "EXITING", "active but exiting: leaving the validator set"
    if att is None:
        return "UNKNOWN", "no attestation record for the checked epoch"
    src, tgt, head = int(att.get("source", 0)), int(att.get("target", 0)), int(att.get("head", 0))
    if src < 0 or tgt < 0:
        if live is False:
            return "OFFLINE", f"missed its attestation (source {src}, target {tgt} gwei) and was not seen live"
        return "MISSED", f"missed its attestation (source {src}, target {tgt} gwei) but was seen live: late or on a fork"
    if ideal and head < int(ideal.get("head", 0)) * 0.5:
        return "DEGRADED", f"attested, but the head vote earned {head} of {ideal.get('head')} gwei (wrong or late head)"
    return "HEALTHY", f"attested on time (source {src}, target {tgt}, head {head} gwei)"


SEVERITY = ["HEALTHY", "DEGRADED", "UNKNOWN", "EXITING", "MISSED", "OFFLINE", "NOT ACTIVE", "SLASHED"]
INCIDENT = {"MISSED", "OFFLINE", "SLASHED", "NOT ACTIVE", "EXITING"}


def report(indices, fetch=None):
    """The whole report for a list of validator indices. fetch lets tests replace the network."""
    f = fetch or {"head_epoch": head_epoch, "validator_states": validator_states,
                  "attestation_rewards": attestation_rewards, "liveness": liveness, "proposers": proposers}
    indices = sorted({int(i) for i in indices})[:MAX_VALIDATORS]
    t0 = time.time()
    ep_now, slot = f["head_epoch"]()
    states = f["validator_states"](indices)
    active = [i for i in indices if i in states and states[i]["status"].startswith("active")]
    ep, rw = f["attestation_rewards"](active, ep_now) if active else (ep_now - 2, {"ideal_rewards": [], "total_rewards": []})
    att = {int(r["validator_index"]): r for r in rw.get("total_rewards", [])}
    try:
        live = f["liveness"](active, ep_now - 1) if active else {}
    except (OSError, urllib.error.HTTPError, KeyError, ValueError):
        live = {}
    duties = f["proposers"](ep_now)
    rows, at_risk_gwei, cost_day_gwei = [], 0, 0
    for i in indices:
        s = states.get(i)
        if s is None:
            rows.append({"validator_index": i, "verdict": "NOT FOUND", "why": "no such validator on the beacon chain"})
            continue
        v = s["validator"]
        eff, bal = int(v["effective_balance"]), int(s["balance"])
        ideal = _ideal_for(rw.get("ideal_rewards", []), eff) if eff else None
        verdict, why = classify(s, att.get(i), live.get(i), ideal)
        day_cost = None
        if ideal:
            per_epoch = (int(ideal["source"]) + int(ideal["target"]) + int(ideal["head"])) + (int(ideal["source"]) + int(ideal["target"]))
            day_cost = per_epoch * EPOCHS_PER_DAY
        row = {"validator_index": i, "verdict": verdict, "why": why, "status": s["status"], "slashed": bool(v.get("slashed")),
               "balance_eth": round(bal / GWEI, 6), "effective_balance_eth": eff / GWEI,
               "live_last_epoch": live.get(i), "attestation": {k: int(att[i][k]) for k in ("source", "target", "head") if i in att and k in att[i]} or None,
               "proposes_this_epoch_at_slot": duties.get(i),
               "offline_cost_per_day_eth": round(day_cost / GWEI, 6) if day_cost else None}
        if verdict in INCIDENT:
            at_risk_gwei += eff
            if verdict in ("MISSED", "OFFLINE") and day_cost:
                cost_day_gwei += day_cost
        rows.append(row)
    counts = {}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    worst = max((r["verdict"] for r in rows if r["verdict"] in SEVERITY), key=SEVERITY.index, default="UNKNOWN")
    decision = "HOLD" if any(r["verdict"] in INCIDENT or r["verdict"] == "NOT FOUND" for r in rows) else \
        ("REVIEW" if any(r["verdict"] in ("UNKNOWN", "DEGRADED") for r in rows) else "ALLOW")
    return {
        "decision": decision,
        "summary": ", ".join(f"{n} {k.lower()}" for k, n in sorted(counts.items(), key=lambda kv: -SEVERITY.index(kv[0]) if kv[0] in SEVERITY else 0)),
        "worst": worst,
        "eth_on_validators_with_incidents": at_risk_gwei / GWEI,
        "estimated_cost_per_day_if_incidents_continue_eth": round(cost_day_gwei / GWEI, 6),
        "checked_epoch": ep, "head_epoch": ep_now, "head_slot": slot,
        "validators": rows,
        "method": ("Ethereum beacon chain via the public beacon API: head state (status, slashed, balances), "
                   f"attestation rewards for epoch {ep} (actual vs ideal), liveness for epoch {ep_now - 1}, proposer duties "
                   f"for epoch {ep_now}. Offline cost = (ideal reward + source/target penalty) x 225 epochs a day, an estimate."),
        "source": BEACON,
        "latency_s": round(time.time() - t0, 2),
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
