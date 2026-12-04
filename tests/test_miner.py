"""Offline tests for Touchstone as a Telegraph Provider (site/api/_touchstone/core.py).
No network, no key, no spending: the paid ask, the escrow balance and NVD are replaced with fakes.
Run: python3 tests/test_miner.py  (or pytest)
"""
import contextlib
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "site", "api", "_touchstone"))
import core  # noqa: E402

os.environ["TELEGRAPH_API_KEY"] = "test-key-not-real"
os.environ["TOUCHSTONE_MINER_KEY"] = "secret-for-tests"
os.environ["TOUCHSTONE_SANCTIONS_MODE"] = "upstream"  # most tests below cover the buy-and-check path
os.environ["TOUCHSTONE_VALIDATOR_MODE"] = "upstream"  # and the buy-and-check path for validators


class Fake:
    """Stands in for the network: escrow balance, upstream answers per miner, NVD scores."""
    def __init__(self, answers, balance=2.50, nvd=None):
        self.answers, self.balance, self.nvd, self.asked = answers, balance, nvd, []

    def req(self, method, path, body=None, timeout=60):
        if path == "/engine/escrow/balance":
            return 200, {"effectiveBalance": str(self.balance)}
        miner = path.rsplit("/", 1)[-1]
        self.asked.append(miner)
        a = self.answers.get(miner)
        if a is None:
            return 500, {"error": "down"}
        return 200, {"result": {"result": a, "cost_usd": 0.01}, "receipt": {"receipt_hash": f"0x{miner}", "amount_uusdc": "10000"}}

    def nvd_scores(self, cve):
        if self.nvd == "down":
            raise OSError("NVD unreachable")
        return self.nvd


@contextlib.contextmanager
def network(fake):
    real = core._req, core.nvd_scores
    core._req, core.nvd_scores = fake.req, fake.nvd_scores
    core._cache.clear()
    core._spend.clear()
    core._bal = None
    core._nvd_primary.clear()
    core._nvd_version.clear()
    try:
        yield fake
    finally:
        core._req, core.nvd_scores = real


def test_validator_answer_is_checked_on_the_beacon_chain_and_skips_wrong_miners():
    picks = [c["miner"] for c in core.candidates(core.VALIDATOR)]
    assert picks and "touchstone-validators" not in picks and "chainsight-oracle" not in picks[:3]
    real = core.beacon_effective_balance
    core.beacon_effective_balance = lambda i: (0, "withdrawal_done")
    try:
        answers = {picks[0]: {"effective_balance": 32000000000}, picks[1]: {"effective_balance": 0}}
        with network(Fake(answers)) as f:
            out = core.answer(core.VALIDATOR, {"validator_index": 500000})
        assert out["effective_balance"] == 0 and out["touchstone"]["status"] == "checked"
        assert out["touchstone"]["bought_from"] == picks[1] and f.asked == picks[:2]  # first one was wrong: not returned
        assert out["touchstone"]["miner"] == "touchstone-validators"
        core.beacon_effective_balance = lambda i: (1969000000000, "active_ongoing")
        with network(Fake({picks[0]: {"effective_balance": 1969}})):  # ETH alias -> returned in gwei
            out = core.answer(core.VALIDATOR, {"validator_index": 1988512})
        assert out["effective_balance"] == 1969000000000
    finally:
        core.beacon_effective_balance = real


def test_second_key_works_and_empty_keys_never_match():
    os.environ["TOUCHSTONE_MINER_KEY_2"] = "second-key"
    try:
        assert core.authorized({"X-Touchstone-Key": "second-key"})
        assert core.authorized({"X-Touchstone-Key": "secret-for-tests"})
        assert not core.authorized({"X-Touchstone-Key": "wrong"})
        assert not core.authorized({})
    finally:
        del os.environ["TOUCHSTONE_MINER_KEY_2"]
    assert not core.authorized({"X-Touchstone-Key": ""})


def test_listed_name_is_checked_and_returned():
    with network(Fake({"cachet-sanctions": {"name": "Wagner Group", "matched": True, "matches": ["x"], "lists": ["OFAC SDN"]}})) as f:
        out = core.answer(core.SANCTIONS, {"name": "Wagner Group"})
    assert out["matched"] is True and out["touchstone"]["status"] == "checked"
    assert out["touchstone"]["bought_from"] == "cachet-sanctions" and f.asked == ["cachet-sanctions"]
    assert "22543" in out["touchstone"]["check_detail"]


def test_wrong_answer_is_never_returned_next_miner_tried():
    # first pick says "no match" for a listed name (wrong); the second gets it right
    first, second = [c["miner"] for c in core.candidates(core.SANCTIONS)][:2]
    with network(Fake({first: {"matched": False}, second: {"matched": True}})) as f:
        out = core.answer(core.SANCTIONS, {"name": "Viktor Bout"})
    assert f.asked == [first, second]
    assert out["matched"] is True and out["touchstone"]["bought_from"] == second
    assert out["touchstone"]["tried"][0]["result"] == "wrong"


def test_no_checkable_upstream_answer_falls_back_to_ofac_itself():
    first, *rest = [c["miner"] for c in core.candidates(core.SANCTIONS)]
    with network(Fake({first: {"matched": None}, **{m: {"matched": False} for m in rest}})):
        out = core.answer(core.SANCTIONS, {"name": "Viktor Bout"})  # listed: every "no match" is wrong
    # never the upstream's wrong "clean": the answer comes from OFAC's own list, marked as such
    assert out["matched"] is True and out["touchstone"]["source"] == "lists-direct"
    assert out["touchstone"]["bought_from"] is None and "OFAC" in out["touchstone"]["picked_because"]


def test_all_upstreams_down_still_answers_from_ofac():
    with network(Fake({})) as f:  # every upstream returns http 500
        out = core.answer(core.SANCTIONS, {"name": "Lagos Harbour Logistics Ltd"})
        wal = core.answer(core.SANCTIONS, {"name": "TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81"})
    assert out["matched"] is False and out["touchstone"]["source"] == "lists-direct" and f.asked
    assert wal["matched"] is True and "entry" in wal["touchstone"]["check_detail"]


def test_clean_name_released_only_when_source_agrees():
    with network(Fake({"cachet-sanctions": {"matched": False, "lists": ["OFAC SDN"]}})):
        out = core.answer(core.SANCTIONS, {"name": "Lagos Harbour Logistics Ltd"})
    assert out["matched"] is False and out["touchstone"]["status"] == "checked"


def test_cache_means_no_second_purchase():
    with network(Fake({"cachet-sanctions": {"matched": True}})) as f:
        core.answer(core.SANCTIONS, {"name": "Wagner Group"})
        out = core.answer(core.SANCTIONS, {"name": "wagner group"})  # same name, different case
    assert f.asked == ["cachet-sanctions"] and out["touchstone"]["cached"] is True


def test_escrow_floor_stops_purchases():
    with network(Fake({"cachet-sanctions": {"matched": True}}, balance=0.51)) as f:
        out = core.answer(core.SANCTIONS, {"name": "Wagner Group"})
    # nothing is bought below the floor; the answer comes free from OFAC's own list
    assert f.asked == [] and out["touchstone"]["source"] == "lists-direct" and "floor" in out["touchstone"]["picked_because"]


def test_daily_cap_stops_purchases():
    with network(Fake({"cachet-sanctions": {"matched": True}})) as f:
        core._spend[__import__("time").strftime("%Y-%m-%d", __import__("time").gmtime())] = core.daily_cap()
        out = core.answer(core.SANCTIONS, {"name": "Wagner Group"})
    assert f.asked == [] and "daily" in out["touchstone"]["picked_because"] and out["matched"] is True  # free OFAC answer


def test_never_routes_to_itself():
    ev = core.evidence()
    ev["miners"].append({"intent_id": core.SANCTIONS, "miner": core.OWN_SLUG, "correct": 99, "answers": 99,
                         "accuracy_pct": 100.0, "leaderboard_rank": 1})
    try:
        assert core.OWN_SLUG not in [c["miner"] for c in core.candidates(core.SANCTIONS)]
    finally:
        ev["miners"].pop()


def test_cve_checked_against_nvd():
    with network(Fake({"zk-cve-triage": {"cvss_base_score": 10}}, nvd=[10.0])):
        out = core.answer(core.VULN, {"cve_id": "CVE-2024-3400"})
    assert out["cvss_base_score"] == 10 and out["touchstone"]["status"] == "checked"


def test_nvd_falls_back_to_v4_then_v2_when_no_v3():
    import io
    import urllib.request as ur

    def fake_open(metrics):
        body = json.dumps({"vulnerabilities": [{"cve": {"metrics": metrics}}]}).encode()
        return lambda req, timeout=None: io.BytesIO(body)
    real = ur.urlopen
    try:
        for cve, metrics, want, ver in [
            ("CVE-0000-0001", {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}], "cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]}, [9.8], "3.x"),
            ("CVE-0000-0002", {"cvssMetricV40": [{"cvssData": {"baseScore": 8.7}}]}, [8.7], "4.0"),
            ("CVE-0000-0003", {"cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]}, [7.5], "2.0"),
            ("CVE-0000-0004", {}, None, None),
        ]:
            ur.urlopen = fake_open(metrics)
            core._nvd_cache.pop(cve, None)
            assert core.nvd_scores(cve) == want and core.nvd_version(cve) == ver, cve
    finally:
        ur.urlopen = real


def test_cve_answered_from_nvd_when_no_upstream_score_and_not_bought_for_v2_only():
    cves = [c["miner"] for c in core.candidates(core.VULN)]
    with network(Fake({m: {"cvss_base_score": None} for m in cves}, nvd=[9.8])) as f:
        core._nvd_primary["CVE-2021-44228"], core._nvd_version["CVE-2021-44228"] = 10.0, None  # v3 not known yet
        out = core.answer(core.VULN, {"cve_id": "CVE-2021-44228"})
    assert out["cvss_base_score"] == 10.0 and out["touchstone"]["source"] == "nvd-direct" and f.asked  # tried upstream first
    with network(Fake({m: {"cvss_base_score": 7.5} for m in cves}, nvd=[7.5])) as f:
        core._nvd_primary["CVE-2003-0352"], core._nvd_version["CVE-2003-0352"] = 7.5, "2.0"
        out = core.answer(core.VULN, {"cve_id": "CVE-2003-0352"})
    assert out["cvss_base_score"] == 7.5 and out["touchstone"]["source"] == "nvd-direct" and f.asked == []  # v2 only: no purchase


def test_cve_nvd_down_means_unchecked_and_no_more_buying():
    with network(Fake({"zk-cve-triage": {"cvss_base_score": 10}, "vuln-circl-cve": {"cvss_base_score": 10}}, nvd="down")) as f:
        out = core.answer(core.VULN, {"cve_id": "CVE-2024-3400"})
    assert out["cvss_base_score"] is None and out["touchstone"]["status"] == "unchecked"
    assert f.asked == ["zk-cve-triage"]  # stops after the first: the source is down, a second buy can't be checked


class FakeHandler:
    def __init__(self, headers, body):
        self.headers, self.rfile, self.wfile, self.code = headers, io.BytesIO(body), io.BytesIO(), None

    def send_response(self, code):
        self.code = code

    def send_header(self, *a):
        pass

    def end_headers(self):
        pass


def test_http_auth_and_validation():
    body = json.dumps({"name": "Wagner Group"}).encode()
    h = FakeHandler({"Content-Length": str(len(body))}, body)
    core.handle(h, core.SANCTIONS, ["name"])
    assert h.code == 401
    bad = json.dumps({"cve_id": "not-a-cve"}).encode()
    h = FakeHandler({"Content-Length": str(len(bad)), "X-Touchstone-Key": "secret-for-tests"}, bad)
    core.handle(h, core.VULN, ["cve_id"])
    assert h.code == 400
    with network(Fake({"cachet-sanctions": {"matched": True}})):
        h = FakeHandler({"Content-Length": str(len(body)), "X-Touchstone-Key": "secret-for-tests"}, body)
        core.handle(h, core.SANCTIONS, ["name"])
    assert h.code == 200 and json.loads(h.wfile.getvalue())["touchstone"]["status"] == "checked"


def test_try_box_replays_recorded_and_never_spends_without_budget():
    import importlib
    sys.path.insert(0, os.path.join(ROOT, "site", "api"))
    t = importlib.import_module("try")
    r = t.run("sanctions", "Wagner Group")
    assert r["mode"] == "recorded" and r["checked"]["label"] == "correct" and r["rank1"]["miner"] == "zk-sanctions"
    old = os.environ.pop("TELEGRAPH_API_KEY", None)
    try:
        r = t.run("sanctions", "Some Unlisted Bakery Ltd")
        assert r["mode"] == "source-only" and r["source_now"]["listed"] is False
        os.environ["TELEGRAPH_API_KEY"] = "x"; os.environ["TOUCHSTONE_TRY_LIVE"] = "0"
        assert t.live_allowed("1.2.3.4")
        os.environ["TOUCHSTONE_TRY_LIVE"] = "1"
        day = __import__("time").strftime("%Y-%m-%d", __import__("time").gmtime())
        t._per_ip[(day, "1.2.3.4")] = 2
        assert "per visitor" in t.live_allowed("1.2.3.4")
        t._try_spend[day] = 0.10
        assert "budget" in t.live_allowed("5.6.7.8")
    finally:
        os.environ.pop("TOUCHSTONE_TRY_LIVE", None)
        if old is None:
            os.environ.pop("TELEGRAPH_API_KEY", None)
        else:
            os.environ["TELEGRAPH_API_KEY"] = old


def test_slow_node_is_an_upstream_failure_not_a_crash():
    import urllib.request
    real = urllib.request.urlopen
    def boom(*a, **k):
        raise TimeoutError("timed out")
    urllib.request.urlopen = boom
    os.environ.setdefault("TELEGRAPH_API_KEY", "x")
    try:
        status, body = core._req("POST", "/engine/ask/x", {"a": 1}, timeout=1)
        assert status == 599 and "TimeoutError" in body["error"]
        core._bal = None
        assert "could not read escrow balance" in core.spend_check()
    finally:
        urllib.request.urlopen = real


def test_deadline_stops_buying_before_the_node_gives_up(monkeypatch):
    # with too little time left there is no purchase at all; the answer comes straight from the lists we hold, fast
    monkeypatch.setenv("TOUCHSTONE_DEADLINE_S", "5")
    with network(Fake({"cachet-sanctions": {"matched": True}})) as f:
        out = core.answer(core.SANCTIONS, {"name": "Viktor Bout"})
    assert f.asked == []
    assert out["touchstone"]["source"] == "lists-direct" and "out of time" in out["touchstone"]["picked_because"]
    assert core._deadline is None


# ---------------------------------------------------------------- four lists + measured name matching (3 Dec)
def test_screen_reads_un_uk_eu_not_just_ofac():
    found = core.screen("Wagner Group")
    assert {"OFAC", "UK", "EU"} <= set(found)
    assert "UN" in core.screen("Al-Qaida")
    assert [c["list"] for c in core.lists_checked()] == ["OFAC", "UN", "UK", "EU"]


def test_one_word_of_a_longer_listed_name_is_not_a_match():
    assert core.screen("Apple Inc") == {}  # OFAC lists "Oriental Apple Company", not Apple
    assert core.screen("Visa Inc") == {}
    assert "EU" in core.screen("Structura")  # generic words do not count: "Structura National Technologies"


def test_spelling_variants_are_possible_matches_but_not_for_companies():
    found, how = core.screen_detail("Mohammed Ghanbari")
    assert how == "spelling" and found
    assert core.screen_detail("Sony Group Corporation") == ({}, None)


def test_accents_are_ignored():
    assert core.screen("Andreas Martin Müller") == core.screen("Andreas Martin Muller") != {}


def test_upstream_match_on_a_non_ofac_list_counts_as_correct():
    # matched=True is right if any list holds the name; matched=False is judged on OFAC, and the answer says
    # which other lists hold it so a listed name never reads clean
    eu_only = next(n for n in ("Andreas Martin Müller",) if "OFAC" not in core.screen(n))
    assert core.check(core.SANCTIONS, {"name": eu_only}, {"matched": True})[0] == "correct"
    assert core.check(core.SANCTIONS, {"name": eu_only}, {"matched": False})[0] == "correct"
    out = core.shape(core.SANCTIONS, {"name": eu_only}, {"matched": False}, "checked", {"source": "x"})
    assert out["touchstone"]["also_listed"]


def test_direct_mode_answers_sanctions_from_the_lists_without_buying():
    os.environ["TOUCHSTONE_SANCTIONS_MODE"] = "direct"
    try:
        with network(Fake({"cachet-sanctions": {"matched": False}})) as f:
            listed = core.answer(core.SANCTIONS, {"name": "Wagner Group"})
            clean = core.answer(core.SANCTIONS, {"name": "Lagos Harbour Logistics Ltd"})
            wal = core.answer(core.SANCTIONS, {"name": "TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81"})
    finally:
        os.environ["TOUCHSTONE_SANCTIONS_MODE"] = "upstream"
    assert f.asked == []  # nothing bought
    assert listed["matched"] is True and listed["touchstone"]["source"] == "lists-direct"
    assert "OFAC" in listed["lists"] and listed["touchstone"]["upstream_cost_usd"] == 0.0
    assert clean["matched"] is False and clean["touchstone"]["status"] == "checked"
    assert wal["matched"] is True



if __name__ == "__main__":
    failed = 0
    for name, fn in [(k, v) for k, v in dict(globals()).items() if k.startswith("test_") and callable(v) and not v.__code__.co_argcount]:  # pytest-fixture tests run under pytest
        try:
            fn()
            print(f"ok    {name}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"FAIL  {name}: {type(e).__name__}: {e}")
    print(f"\n{'all passed' if not failed else f'{failed} failed'}")
    sys.exit(1 if failed else 0)
