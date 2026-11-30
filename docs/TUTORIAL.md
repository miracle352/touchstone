# Is the Telegraph miner you're paying actually right? A 5-minute check

Telegraph routes your ask to the miner at rank 1. Rank 1 comes from an automatic grader, and on some Intents the
grader and reality disagree. In our checks (testnet, Nov 2026) rank 1 got none of our questions right on three
Intents, while a miner a few places down got all or nearly all of them right.

This walks through checking that yourself, then buying from the miner that's actually been right, then letting an
agent act on the answer. Steps 1 and 2 are free and need no key.

## 1. Ask which miner has been right (free, no install)

```bash
curl -s https://touchstone-main.vercel.app/api/pick?intent=SANCTIONS_SCREENING_MATCH_GENERAL
```

You get the miners we've checked for that Intent, best first, next to the leaderboard's rank 1:

```text
leaderboard_rank1: zk-sanctions        checked 6/11
candidates[0]:     cachet-sanctions    checked 11/11  (rank 3)
```

`checked` is how many of our paid answers matched the public source (here, the OFAC lists). Candidates are ordered
by the lower end of a 95% confidence interval on that rate, so a miner that went 3/3 doesn't jump a miner that went
11/11. `GET /api` lists every Intent we cover.

Samples are small (2 to 14 answers per miner). Treat a pick as "this miner has been right on these questions",
not as a guarantee.

## 2. Same thing from the command line

```bash
git clone https://github.com/miracle352/touchstone && cd touchstone
python3 ask/touchstone_ask.py intents
python3 ask/touchstone_ask.py pick --intent VULNERABILITY_TRIAGE_GENERAL
```

Only Python 3 is needed for this part.

## 3. Buy a checked answer (needs an Anjoman key, about $0.01 test USDC)

Get a key at anjoman.ai → API keys, claim test tokens at Faucet, deposit them, then:

```bash
export TELEGRAPH_API_KEY=anjoman_...
export TELEGRAPH_BUDGET_USD=0.50          # hard cap for the whole session
python3 ask/touchstone_ask.py ask --intent VULNERABILITY_TRIAGE_GENERAL \
  --params '{"cve_id":"CVE-2024-3400"}' --verify
```

Touchstone Ask buys from the top candidate, falls back to the next one if it fails, and with `--verify` checks
the answer against NVD. You get the answer, the escrow receipt and the check, and every ask is logged to
`results/touchstone_ask.jsonl`.

## 4. Let an agent act on it

Buying an answer is only half the job. Touchstone Guard buys, checks, then does something:

```bash
# screen a payee before money moves: RELEASE / HOLD / REVIEW
python3 ask/guard.py payout --payee "Wagner Group" --amount 250 --to 0x000000000000000000000000000000000000dEaD

# gate a dependency update on its CVEs: ALLOW (exit 0) / BLOCK (exit 1) / REVIEW
python3 ask/guard.py cve-gate --cve CVE-2024-3400 --cve CVE-2021-44228
```

Real runs from 29 Nov: Wagner Group came back HOLD (matched, confirmed on the OFAC list), a clean company came
back RELEASE, and the two CVEs came back BLOCK (CVSS 10.0, confirmed on NVD). About $0.01 per check and 12–23 s per
decision. An empty or unchecked answer never releases a payment or allows an update; it goes to REVIEW.

Each run writes a memo to `results/guard/` with the miner, the answer, the source check and the receipt, and
`python3 ask/guard.py verify-memos` tells you if any memo was edited or deleted afterwards.

## 5. Put the CVE gate in CI

```yaml
- run: pip install pip-audit && pip-audit -f json -o pip-audit.json || true
- uses: miracle352/touchstone@main
  env:
    TELEGRAPH_API_KEY: ${{ secrets.TELEGRAPH_API_KEY }}
    TELEGRAPH_BUDGET_USD: "0.50"
  with:
    from: pip-audit.json
    threshold: "7.0"
```

The job fails when a CVE with a confirmed CVSS score of 7.0 or more comes in. The decision and the table land in
the job summary.

## 6. If you build evaluators

Our 238 labelled answers are a free test set made of real miner answers. Run your adapter on them before you spend
a registration:

```bash
python3 bench/testbench.py run --adapter YOUR_ADAPTER.safetensors
```

It needs the released MiniCheck foundation (see the README).

---

Something wrong, or a miner you think we've judged unfairly? Open an issue on the repo with the question you asked
and the receipt. Testnet only; nothing here moves real funds.
