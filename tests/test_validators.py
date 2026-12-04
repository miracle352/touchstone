"""Offline tests for the validator incident report (site/api/_touchstone/validators.py) and the miner's
beacon-direct answer. No network: every beacon call is replaced with a fake.
Run: python3 tests/test_validators.py  (or pytest)
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "site", "api", "_touchstone"))
import core  # noqa: E402
import validators as v  # noqa: E402

IDEAL = [{"effective_balance": str(n * 10**9), "source": str(66 * n), "target": str(122 * n), "head": str(65 * n),
          "inactivity": "0"} for n in range(1, 33)]


def state(i, status="active_ongoing", eff=32, bal=32.01, slashed=False):
    return {"index": str(i), "status": status, "balance": str(int(bal * 1e9)),
            "validator": {"effective_balance": str(eff * 10**9), "slashed": slashed}}


def fake(states, att, live, duties=None):
    return {"head_epoch": lambda: (1000, 32000),
            "validator_states": lambda ids: {i: states[i] for i in ids if i in states},
            "attestation_rewards": lambda ids, ep: (ep - 2, {"ideal_rewards": IDEAL,
                                                             "total_rewards": [dict(att[i], validator_index=str(i)) for i in ids if i in att]}),
            "liveness": lambda ids, ep: {i: live.get(i, True) for i in ids},
            "proposers": lambda ep: duties or {}}


GOOD = {"source": 2112, "target": 3904, "head": 2080}
MISS = {"source": -2054, "target": -3815, "head": 0}


def test_healthy_set_is_allowed():
    r = v.report([1, 2], fetch=fake({1: state(1), 2: state(2)}, {1: GOOD, 2: GOOD}, {}))
    assert r["decision"] == "ALLOW" and all(x["verdict"] == "HEALTHY" for x in r["validators"])
    assert r["eth_on_validators_with_incidents"] == 0


def test_offline_missed_slashed_and_withdrawn_are_incidents_with_eth_at_risk():
    states = {1: state(1), 2: state(2, eff=31), 3: state(3), 4: state(4, slashed=True, status="active_slashed"),
              5: state(5, status="withdrawal_done", eff=0, bal=0)}
    att = {1: GOOD, 2: MISS, 3: MISS, 4: MISS}
    r = v.report([1, 2, 3, 4, 5], fetch=fake(states, att, {2: False, 3: True}))
    got = {x["validator_index"]: x["verdict"] for x in r["validators"]}
    assert got == {1: "HEALTHY", 2: "OFFLINE", 3: "MISSED", 4: "SLASHED", 5: "NOT ACTIVE"}
    assert r["decision"] == "HOLD" and r["worst"] == "SLASHED"
    assert r["eth_on_validators_with_incidents"] == 31 + 32 + 32  # offline + missed + slashed; withdrawn holds 0
    # cost per offline day: (ideal source+target+head) + (source+target) penalty, x 225 epochs
    n31 = (66 + 122 + 65 + 66 + 122) * 31 * 225 / 1e9
    n32 = (66 + 122 + 65 + 66 + 122) * 32 * 225 / 1e9
    assert abs(r["estimated_cost_per_day_if_incidents_continue_eth"] - (n31 + n32)) < 1e-6


def test_wrong_head_vote_is_degraded_review_not_hold():
    r = v.report([1], fetch=fake({1: state(1)}, {1: {"source": 2112, "target": 3904, "head": 0}}, {}))
    assert r["validators"][0]["verdict"] == "DEGRADED" and r["decision"] == "REVIEW"


def test_unknown_index_is_flagged_not_skipped():
    r = v.report([1, 99999999], fetch=fake({1: state(1)}, {1: GOOD}, {}))
    assert {x["validator_index"]: x["verdict"] for x in r["validators"]}[99999999] == "NOT FOUND"
    assert r["decision"] == "HOLD"


def test_miner_answers_from_the_beacon_chain_without_buying():
    real = v.report
    v.report = lambda ids, fetch=None: real(ids, fetch=fake({7: state(7, eff=31)}, {7: MISS}, {7: False}))
    os.environ["TOUCHSTONE_VALIDATOR_MODE"] = "direct"
    bought = []
    real_req = core._req
    core._req = lambda *a, **k: bought.append(a) or (500, {})
    core._cache.clear()
    try:
        out = core.answer(core.VALIDATOR, {"validator_index": 7})
    finally:
        v.report, core._req = real, real_req
        os.environ.pop("TOUCHSTONE_VALIDATOR_MODE", None)
    assert not bought
    assert out["effective_balance"] == 31 * 10**9 and out["touchstone"]["source"] == "beacon-direct"
    assert out["performance"]["verdict"] == "OFFLINE" and out["performance"]["live_last_epoch"] is False


if __name__ == "__main__":
    failed = 0
    for name, fn in [(k, f) for k, f in dict(globals()).items() if k.startswith("test_") and callable(f)]:
        try:
            fn()
            print(f"ok    {name}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"FAIL  {name}: {type(e).__name__}: {e}")
    print("\nall passed" if not failed else f"\n{failed} failed")
    sys.exit(1 if failed else 0)
