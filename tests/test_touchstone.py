"""Offline tests: no network, no API key, no spending. Run: python3 tests/test_touchstone.py  (or pytest)

Covers the failure cases a reviewer should be able to trigger: spend caps refusing before any request,
a miner failing (fallback to the next one, nothing billed), an intent Touchstone has no evidence for,
truth checkers labelling right / wrong / empty / abstain, the MCP protocol, and judge determinism.
"""
import io
import json
import os
import sys
import contextlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for d in ("bench", "ask", "judge"):
    sys.path.insert(0, os.path.join(ROOT, d))
os.environ.setdefault("TELEGRAPH_API_KEY", "test-key-not-real")

import ask as askmod  # noqa: E402  (bench/ask.py, the capped paying client)
import reality  # noqa: E402
import touchstone_ask as ts  # noqa: E402
import mcp_server  # noqa: E402


class NoNetwork(askmod.Asker):
    """Asker that must never reach the network."""
    def __init__(self, *a, **k):
        k["check_balance"] = False
        super().__init__(*a, **k)

    def _req(self, *a, **k):
        raise AssertionError("network call attempted")


def test_run_cap_refuses_before_any_request():
    a = NoNetwork(run_cap=0.01)  # below the $0.02 worst case of one ask
    try:
        a.ask("any-miner", intent="FACT_CHECK_GENERAL", params={"claim": "x"})
    except askmod.BudgetExceeded as e:
        assert "run cap" in str(e)
    else:
        raise AssertionError("expected BudgetExceeded")


def test_total_budget_refuses_before_any_request():
    old = os.environ.get("TELEGRAPH_BUDGET_USD")
    os.environ["TELEGRAPH_BUDGET_USD"] = "0.01"  # the ledger already holds more than this
    try:
        a = NoNetwork(run_cap=1.0)
        a.ask("any-miner", intent="FACT_CHECK_GENERAL", params={"claim": "x"})
    except askmod.BudgetExceeded as e:
        assert "total budget" in str(e)
    else:
        raise AssertionError("expected BudgetExceeded")
    finally:
        if old is None:
            os.environ.pop("TELEGRAPH_BUDGET_USD", None)
        else:
            os.environ["TELEGRAPH_BUDGET_USD"] = old


def test_wilson_prefers_more_evidence():
    assert ts.wilson_low(8, 8) > ts.wilson_low(2, 2)
    assert ts.wilson_low(0, 7) == 0.0
    assert 0 < ts.wilson_low(13, 14) < 1


def test_pick_skips_rank1_that_was_never_right():
    p = ts.pick("FACT_CHECK_GENERAL")  # rank 1 (factwire-fact-check) abstained on every question we checked
    assert p["covered"] and p["leaderboard_rank1"] == "factwire-fact-check"
    assert p["candidates"][0]["miner"] != "factwire-fact-check"
    assert p["candidates"][0]["accuracy_pct"] >= 90.0


def test_uncovered_intent_falls_back_to_rank1_and_says_so():
    p = ts.pick("WEATHER_FORECAST_GENERAL")  # on the leaderboard, never checked by Touchstone
    assert p["covered"] is False
    assert "no Touchstone evidence" in p["candidates"][0]["why"]


def test_ask_falls_back_when_first_miner_fails(tmp_log=os.path.join(ROOT, "results", ".test_decisions.jsonl")):
    calls = []

    class FakeAsker:
        def __init__(self, run_cap):
            pass

        def ask(self, miner, intent=None, params=None, tag=""):
            calls.append(miner)
            if len(calls) == 1:
                return {"http": 500, "response": {"error": "miner down"}, "cost_usd": 0.0}
            return {"http": 200, "cost_usd": 0.01,
                    "response": {"result": {"result": {"verdict": "True"}}, "receipt": {"receipt_hash": "0xtest"}}}

    real_asker, real_log = askmod.Asker, ts.DECISIONS
    askmod.Asker, ts.DECISIONS = FakeAsker, tmp_log
    try:
        d = ts.ask("FACT_CHECK_GENERAL", {"claim": "Abuja is the capital of Nigeria."}, max_tries=3)
    finally:
        askmod.Asker, ts.DECISIONS = real_asker, real_log
        if os.path.exists(tmp_log):
            os.remove(tmp_log)
    assert len(calls) == 2 and d["picked"] == calls[1]
    assert d["tried"][0]["result"].startswith("http 500") and "not billed" in d["tried"][0]["result"]
    assert d["leaderboard_would_pick"] == "factwire-fact-check" and d["picked"] != "factwire-fact-check"


def test_checkers_label_right_wrong_empty_abstain():
    cve = {"cve_id": "CVE-2021-44228"}  # Log4Shell, NVD v3 10.0 (cached in results/truth)
    assert reality.check_vuln(cve, {"cvss_base_score": 10})[0] == "correct"
    assert reality.check_vuln(cve, {"cvss_base_score": 5.0})[0] == "wrong"
    assert reality.check_vuln(cve, {"packages": ["a raw catalog dump"]})[0] == "empty"
    assert reality.check_sanctions({"name": "Viktor Bout"}, {"matched": True})[0] == "correct"
    assert reality.check_sanctions({"name": "Viktor Bout"}, {"matched": False})[0] == "wrong"
    assert reality.check_sanctions({"name": "Kumasi Tile Works"}, {"matched": False})[0] == "correct"
    assert reality.check_sanctions({"name": "Viktor Bout"}, {"matched": None})[0] == "empty"
    claim = {"claim": "The capital of Nigeria is Lagos."}
    assert reality.check_fact(claim, {"verdict": "False"})[0] == "correct"
    assert reality.check_fact(claim, {"verdict": "True"})[0] == "wrong"
    assert reality.check_fact(claim, {"verdict": "Unverified"})[0] == "abstain"


def test_mcp_protocol():
    init = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["serverInfo"]["name"] == "touchstone"
    tools = {t["name"] for t in mcp_server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["tools"]}
    assert tools == {"touchstone_intents", "touchstone_pick", "touchstone_ask", "touchstone_guard_payout", "touchstone_guard_cve_gate"}
    res = mcp_server.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                             "params": {"name": "touchstone_pick", "arguments": {"intent": "FACT_CHECK_GENERAL"}}})
    assert json.loads(res["content"][0]["text"])["leaderboard_rank1"] == "factwire-fact-check"
    bad = mcp_server.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nope", "arguments": {}}})
    assert bad.get("isError")
    try:
        mcp_server.handle({"jsonrpc": "2.0", "id": 5, "method": "no/such/method"})
    except ValueError:
        pass
    else:
        raise AssertionError("unknown method should error")


def test_judge_is_deterministic():
    fd = os.environ.get("TG_FOUNDATION")
    adapter = os.path.join(ROOT, "adapter-GENERIC-2d70a84881dd.safetensors")
    if not fd or not os.path.exists(adapter):
        print("  (skipped: needs TG_FOUNDATION and the GENERIC adapter)")
        return
    from judge import Judge
    j = Judge(adapter)
    a = j.score('{"cve_id": "CVE-2024-3400"}', '{"cvss_base_score": 10}')
    b = j.score('{"cve_id": "CVE-2024-3400"}', '{"cvss_base_score": 10}')
    assert a == b


def _guard_sandbox():
    """Point Touchstone Guard at a throwaway folder so tests never touch real memos."""
    import tempfile
    import guard
    d = tempfile.mkdtemp()
    guard.GUARD_DIR, guard.MEMOS, guard.PAYOUTS = d, os.path.join(d, "memos.jsonl"), os.path.join(d, "payouts.jsonl")
    return guard


def _fake(answer, label, miner="m1", cost=0.01, why="fixture"):
    def asker(intent, params, **_):
        return {"intent": intent, "params": params, "picked": miner, "why": "test", "answer": answer,
                "verified": {"label": label, "why": why} if label else None, "cost_usd": cost if miner else 0.0,
                "receipt": {"receipt_hash": "0xtest"} if miner else None, "leaderboard_would_pick": "r1",
                "leaderboard_pick_checked": "0/5", "tried": []}
    return asker


def test_guard_payout_decisions_never_release_unchecked():
    g = _guard_sandbox()
    cases = [({"matched": False}, "correct", "RELEASE"), ({"matched": True}, "correct", "HOLD"),
             ({"matched": False}, "wrong", "HOLD"),        # miner missed a listed name
             ({"matched": True}, "wrong", "REVIEW"), ({"matched": None}, None, "REVIEW"),
             ({"matched": False}, "unchecked", "REVIEW"), (None, None, "REVIEW")]
    for ans, label, want in cases:
        m = g.run_payout("Some Payee", 10, "0xabc", 0.05, asker=_fake(ans, label))
        assert m["decision"] == want, (ans, label, m["decision"])
        assert m["instruction"]["simulated"] is True
    # no-answer case: nothing billed
    m = g.run_payout("Nobody", 10, None, 0.05, asker=_fake(None, None, miner=None))
    assert m["decision"] == "REVIEW" and m["total_cost_usd"] == 0
    released = [json.loads(l) for l in open(g.PAYOUTS)]
    assert sum(r["status"] == "released" for r in released) == 1


def test_guard_pay_sends_only_when_name_and_wallet_both_clear():
    g = _guard_sandbox()
    sent = []

    def sender(to, sol, memo):
        sent.append((to, sol, memo))
        return {"signature": "sig" + str(len(sent)), "to": to, "memo": memo, "cluster": "devnet"}

    def asker_by(results):  # name -> (answer, label)
        def asker(intent, params, **_):
            ans, label = results[params["name"]]
            return _fake(ans, label)(intent, params)
        return asker
    clean, listed = ({"matched": False}, "correct"), ({"matched": True}, "correct")
    m = g.run_pay("Northwind", "W1", 0.01, 0.1, asker=asker_by({"Northwind": clean, "W1": clean}), sender=sender)
    assert m["decision"] == "RELEASE" and len(sent) == 1 and m["onchain"]["signature"] == "sig1"
    assert m["screen_digest"][:32] in sent[0][2]  # the on-chain memo points at the screens
    # innocent name, sanctioned wallet: a name-only screen would have paid
    m = g.run_pay("Northwind", "W2", 0.01, 0.1, asker=asker_by({"Northwind": clean, "W2": listed}), sender=sender)
    assert m["decision"] == "HOLD" and "wallet" in m["reason"] and len(sent) == 1 and m["onchain"] is None
    m = g.run_pay("Bad Co", "W1", 0.01, 0.1, asker=asker_by({"Bad Co": listed, "W1": clean}), sender=sender)
    assert m["decision"] == "HOLD" and len(sent) == 1
    m = g.run_pay("Northwind", "W3", 0.01, 0.1, asker=asker_by({"Northwind": clean, "W3": ({"matched": False}, "unchecked")}),
                  sender=sender)
    assert m["decision"] == "REVIEW" and len(sent) == 1
    assert g.verify_chain(g.MEMOS)[0]


def test_guard_wallet_batch_holds_on_any_listed_wallet():
    g = _guard_sandbox()
    res = {"A": ({"matched": False}, "correct"), "B": ({"matched": True}, "correct"), "C": ({"matched": False}, "unchecked")}

    def asker(intent, params, **_):
        return _fake(*res[params["name"]])(intent, params)
    m = g.run_wallet_batch(["A", "B", "C", "D"], 0.25, 3, asker=asker)
    assert m["decision"] == "HOLD" and [r["status"] for r in m["per_wallet"]] == ["CLEAR", "LISTED", "REVIEW", "REVIEW"]
    assert m["paid_asks"] == 3  # D was over the limit: not bought, not cleared
    assert g.run_wallet_batch(["A"], 0.25, 3, asker=asker)["decision"] == "RELEASE"
    assert g.run_wallet_batch(["A", "C"], 0.25, 3, asker=asker)["decision"] == "REVIEW"


def test_guard_validators_only_allow_checked_funded():
    g = _guard_sandbox()
    res = {1: ({"effective_balance": 32000000000}, "correct"), 2: ({"effective_balance": 0}, "correct"),
           3: ({"effective_balance": 32}, "correct"), 4: ({"effective_balance": 32000000000}, "wrong"), 5: (None, None)}

    def asker(intent, params, **_):
        return _fake(*res[params["validator_index"]])(intent, params)
    m = g.run_validators([1, 2, 3, 4, 5], 32, 0.25, asker=asker)
    assert [r["status"] for r in m["per_validator"]] == ["ALLOW", "HOLD", "ALLOW", "REVIEW", "REVIEW"]
    assert m["decision"] == "HOLD"
    assert g.run_validators([1, 3], 32, 0.25, asker=asker)["decision"] == "ALLOW"


def test_validator_checker_reads_beacon_gwei_or_eth():
    import tempfile
    old, reality.TRUTH = reality.TRUTH, tempfile.mkdtemp()
    json.dump({"data": {"status": "active_ongoing", "validator": {"effective_balance": "1969000000000"}}},
              open(os.path.join(reality.TRUTH, "beacon_validator_7.json"), "w"))
    assert reality.check_validator({"validator_index": 7}, {"effective_balance": 1969000000000})[0] == "correct"
    assert reality.check_validator({"validator_index": 7}, {"effective_balance": 1969})[0] == "correct"
    assert reality.check_validator({"validator_index": 7}, {"effective_balance": 32000000000})[0] == "wrong"
    assert reality.check_validator({"validator_index": 7}, {"effective_balance": None})[0] == "empty"
    reality.TRUTH = old


def test_wallet_screen_matches_ofac_addresses_exactly():
    # OFAC publishes crypto addresses on SDN entries; EVM ones match in any case, base58 ones exactly
    assert reality.check_sanctions({"name": "0x098b716b8aaf21512996dc57eb0615e2383e2f96"}, {"matched": True})[0] == "correct"
    assert reality.check_sanctions({"name": "0x098B716B8Aaf21512996dC57EB0615e2383E2f96"}, {"matched": False})[0] == "wrong"
    assert reality.check_sanctions({"name": "6wjqWWra8ombzaw6VHrG5xpQ972jCYF6bbHiFCbWmr4U"}, {"matched": True})[0] == "correct"
    assert reality.check_sanctions({"name": "6WJQWWRA8OMBZAW6VHRG5XPQ972JCYF6BBHIFCBWMR4U"}, {"matched": False})[0] == "correct"
    assert reality.check_sanctions({"name": "6Vw1QamVdLDiAU39HW8c6oCccN1LPU5mtUCt4BBYMGS5"}, {"matched": True})[0] == "wrong"


def test_guard_cve_gate_blocks_allows_reviews():
    g = _guard_sandbox()
    assert g.run_cve_gate(["CVE-2024-3400"], 7.0, 0.2, 5, asker=_fake({"cvss_base_score": 10}, "correct"))["decision"] == "BLOCK"
    assert g.run_cve_gate(["CVE-2024-0001"], 7.0, 0.2, 5, asker=_fake({"cvss_base_score": 5.3}, "correct"))["decision"] == "ALLOW"
    assert g.run_cve_gate(["CVE-2024-0001"], 7.0, 0.2, 5, asker=_fake({"cvss_base_score": 5.3}, "wrong"))["decision"] == "REVIEW"
    assert g.run_cve_gate(["CVE-2024-0001"], 7.0, 0.2, 5, asker=_fake({"entries": []}, "empty"))["decision"] == "REVIEW"
    m = g.run_cve_gate(["CVE-2024-0001", "CVE-2024-0002"], 7.0, 0.2, 1, asker=_fake({"cvss_base_score": 2}, "correct"))
    assert m["decision"] == "REVIEW" and m["paid_asks"] == 1  # second CVE over the limit: not bought, not cleared


def test_guard_memo_chain_detects_edits():
    g = _guard_sandbox()
    for _ in range(3):
        g.run_payout("A", 1, None, 0.05, asker=_fake({"matched": False}, "correct"))
    assert g.verify_chain(g.MEMOS)[0]
    lines = open(g.MEMOS).read().splitlines()
    lines[1] = lines[1].replace('"RELEASE"', '"HOLD"')
    open(g.MEMOS, "w").write("\n".join(lines) + "\n")
    ok, msg = g.verify_chain(g.MEMOS)
    assert not ok and "edited" in msg


def test_guard_reads_cves_from_audit_output():
    import tempfile
    g = _guard_sandbox()
    p = os.path.join(tempfile.mkdtemp(), "audit.json")
    json.dump({"dependencies": [{"name": "x", "vulns": [{"id": "PYSEC-1", "aliases": ["CVE-2023-1234", "cve-2023-1234"]},
                                                        {"id": "GHSA-x", "aliases": ["CVE-2022-9999"]}]}]}, open(p, "w"))
    assert g.cves_from_file(p) == ["CVE-2022-9999", "CVE-2023-1234"]


if __name__ == "__main__":
    failed = 0
    for name, fn in [(k, v) for k, v in dict(globals()).items() if k.startswith("test_") and callable(v)]:
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                fn()
            print(f"ok    {name}" + (out.getvalue().rstrip() and "\n" + out.getvalue().rstrip()))
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"FAIL  {name}: {type(e).__name__}: {e}")
    print(f"\n{'all passed' if not failed else f'{failed} failed'}")
    sys.exit(1 if failed else 0)
