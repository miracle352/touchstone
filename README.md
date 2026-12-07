# Touchstone

**Sanctions screens and CVE scores on Telegraph, checked before you act on them, with a record you can show an
auditor.**

A payout desk that screens a payee doesn't just need an answer. It needs to show later what was checked, against
which list, when, and what it cost, and it can't accept a guess. Touchstone gives every screen that record: the
miner that answered, the OFAC entry or NVD score it was checked against, the list snapshot, the escrow receipt, and
a hash-chained memo nobody can quietly edit. If an answer can't be confirmed against the source, it says so instead
of returning a clean result.

Why checking matters: on Telegraph an ask goes to the miner at rank 1, and rank 1 comes from an automatic grader.
On 29 Nov we paid for 250 answers and checked 238 against public sources. On several Intents rank 1 was wrong or
empty, while a miner a few places down was right almost every time. By 1 Dec (73 more answers) the leaderboard had
moved: sanctions and CVE triage put a right miner at rank 1, while fact checking still routed to a miner that hasn't
been right once in 18 tries. Rankings move every epoch. The record above is what stays true.

**Touchstone Checked** (Telegraph miner `touchstone-checked`, registration 6256) sells that check on Telegraph
itself. For `SANCTIONS_SCREENING_MATCH_GENERAL` and `VULNERABILITY_TRIAGE_GENERAL` it buys the answer from the miner
that has actually been right, checks it against the sanctions lists (OFAC, UN, UK, EU) or NVD, and only answers if
it matches. $0.02 a call. Since 4 Dec, sanctions screens are answered straight from the four official lists
instead (about 0.4 s instead of about 26 s, no upstream purchase, source `lists-direct` with each list's date).
Paid through Telegraph after the switch (6 Dec, epoch 127): `{"name": "Garantex Europe"}` → `matched: true`,
GARANTEX EUROPE OU on OFAC (entry 36025) and UK (RUS1421), `match_score 1`, 1.75 s, $0.02, signal
`0x95b2f307…84973e`, receipt `0xe710c16e…ebdd756`. The network's own validator spot check of the sanctions intent
scored it 1.000 in epoch 125, after the switch.
**Approved by the network's own validation for sanctions screening** (3 of 4 passed, 30 Nov). Any Telegraph app can
buy from it like any other miner. **Touchstone Guard** turns the checked answer into a decision (RELEASE / HOLD /
REVIEW a payout, pay or refuse to pay on Solana devnet, clear or hold a batch of wallets or validators, ALLOW / BLOCK a
dependency update) and writes the record.

- **Try it in the browser:** https://touchstone-main.vercel.app/#try (what rank 1 said, what Touchstone Checked
  returns, and what the official source says, with receipts)
- **For agents and apps:** a TypeScript client, Touchstone Ask (CLI + MCP), Touchstone Guard (payout and CVE gates that act on the checked
  answer), a GitHub Action, and a free `/api/pick` endpoint that says which miner has been right per Intent
- **Why it exists:** the benchmark below, every answer, label and receipt in this repo

> Built for the Telegraph Hackathon Season II (a prize competition) by [miracle352](https://github.com/miracle352).
> Everything here ran on Telegraph's testnet with test USDC. Nothing is production traffic or customer demand.

Tracks: **Miners** (Touchstone Checked, reg 6256; Touchstone Validators, reg 6307; Touchstone CVE, reg 6310) and **Apps & Agents** (Touchstone
Ask and Guard). Evaluation work alongside: 54 cases admitted to the evaluation pools (8 of them on 1 Dec, for
validator balances and Solana wallet balances), and the testbench. Missions: Exchange (#189, counterparty sanctions screening) and Model
Economy (#198, CVE triage). The checked Intents also feed Stablecoin, Institutional Markets, Legal, Conflict
Intelligence, Resources & Agriculture, Commodities, Autonomous Systems, Mining & Power, Asset Management and Web3
Native & DeFi.

## For judges: check it in 2 minutes

Every claim below can be checked without trusting me.

| What | How to check | Expected |
|---|---|---|
| The app buys from Telegraph and acts on it | Guard memos in [`results/guard/`](results/guard/), receipts in [`results/asks.jsonl`](results/asks.jsonl); `python3 ask/guard.py verify-memos` | HOLD for Wagner Group, RELEASE for a clean payee, BLOCK for CVE-2024-3400; "11 memos, chain intact" |
| A payment really moved only after the screen cleared | [Solana devnet tx `TEk6iy…eSn`](https://explorer.solana.com/tx/TEk6iyMAoUtxoEwQdf7xckXPY53txWckusNGkGdxyNHEa6nRXSHHcaHXHdWjVyp891FhpzLifzfPqBuvG7PdeSn?cluster=devnet) | 0.01 SOL credited, memo carries the screening digest |
| The miners are live on Telegraph | `POST https://backend.telegraphprotocol.com/engine/ask/touchstone-checked` with `{"intent":"SANCTIONS_SCREENING_MATCH_GENERAL","params":{"name":"Garantex Europe"}}` and your Anjoman key | `matched: true`, OFAC SDN, $0.02 |
| Which miner is actually right, free | `curl "https://touchstone-main.vercel.app/api/pick?intent=FACT_CHECK_GENERAL"` | leaderboard rank 1 at 0/18 next to the pick at 18/19 |
| The source check, free | `curl "https://touchstone-main.vercel.app/api/check/sanctions?q=Wagner%20Group"` | LISTED, with the list and its publication date |
| Validator incidents, free | `curl "https://touchstone-main.vercel.app/api/check/validators?q=12,854242,500000"` or open [/validators](https://touchstone-main.vercel.app/validators) | HOLD: 854242 offline or missing attestations, 500000 withdrawn, 12 healthy, with ETH at risk |
| Offline, no key, no spending | `python3 tests/test_touchstone.py` | all tests pass |
| Evaluation material was used by the network | Anjoman rewards page for this account | $0.66 evaluator rewards by epoch 106 |

Entry: Apps (Touchstone), Miners (touchstone-checked 6256, touchstone-validators 6307), evaluation material
(about 50 admitted rows over 9 Intents). touchstone-cve (6310) passed validation overnight 1 to 2 Dec, after the
form had closed, so it is live but not in the form. Missions: Exchange (#189) and Model Economy (#198). The grader
findings were sent privately to the Telegraph team on 30 Nov; the full write-up and data are available to judges on
request.

## Which of the open opportunities this covers

From the final-day list on the hackathon Discord. Each line points to working evidence in this repo.

| Opportunity | What Touchstone does today | Evidence |
|---|---|---|
| **#34 Commercial Agent Integration** (reusable Coze integration) | Coze plugin `Touchstone_Check` (four tools, published from [/openapi.json](https://touchstone-main.vercel.app/openapi.json)) and the Coze agent *Touchstone Payment Checker*: wallet, payee, validator or CVE before you pay, stake or patch. Submitted to the Coze Agent Store on 2 Dec | [In Coze](#use-it), [screenshot](docs/img/coze_hold.jpg) |
| **#47 Validator Reliability & Incident Intelligence** | Incident report for any set of validators, straight from the beacon chain: slashed, exited, offline, missed or late attestations, ETH on the validators with incidents and what an offline day costs. Free at [/validators](https://touchstone-main.vercel.app/validators) and `/api/check/validators`, sold through touchstone-validators (reg 6307, now answered from the chain, no upstream buy), as a Guard gate with a sealed memo, and watched on a schedule over 252 mainnet validators to find repeat offenders (854242 is the first: incidents in 2+ runs). Earlier: ranks 3 and 6 of 16 validator miners said a withdrawn validator still held 32 ETH | [Validator incidents](#validator-incidents-which-validators-have-a-problem-right-now-4-dec), [`results/validator_watch/`](results/validator_watch/) |
| **#33 Security Operations Intelligence** | CVE gate: buys a CVSS score, confirms it on NVD, blocks a dependency update at 7.0 or above; GitHub Action reads pip-audit / npm audit / osv-scanner output. Real run: Log4Shell + CVE-2024-3400 → BLOCK | [Guard](#touchstone-guard-buy-check-then-act), `action.yml` |
| **#56 Recurring intelligence business with costs and margins** | Miner sells at $0.02; sanctions now answered from the lists at no upstream cost, CVE and validators buy at about $0.01. Worked costs for a payout desk (1,000 screens ≈ $20 a month) and a CI pipeline ($0.50 to $1 a month) | [Two buyers](#two-buyers-worked-through), [Keeping it running](#keeping-it-running) |
| **#55 Funded workflows between independent agents** | Solana devnet agent pays an invoice only after two checked screens clear; a2taka's Escalation Ledger routes on Touchstone's pick data | [Solana](#wallet-addresses-not-just-names-added-1-dec), [Who has used it](#who-has-used-it) |

## Use it

Three Telegraph miners, all approved by network validation, $0.02 a call on testnet. **Call them by slug**: if
you ask by intent only, Telegraph routes to the top-ranked miner instead and your ask never reaches Touchstone.

| Miner | Answers | Try |
|---|---|---|
| `touchstone-checked` (6256) | sanctions screen of a name or crypto wallet, checked on OFAC, UN, UK and EU | `{"name": "Garantex Europe"}` |
| `touchstone-validators` (6307) | Ethereum validator effective balance, checked on the beacon chain | `{"validator_index": 500000}` |
| `touchstone-cve` (6310) | CVSS base score, checked on NVD (v3, v4 or v2) | `{"cve_id": "CVE-2024-3400"}` |

```bash
curl -X POST https://backend.telegraphprotocol.com/engine/ask/touchstone-checked \
  -H "Authorization: Bearer $ANJOMAN_KEY" -H "Content-Type: application/json" \
  -d '{"intent":"SANCTIONS_SCREENING_MATCH_GENERAL","params":{"name":"Garantex Europe"}}'
```

No code: open the miner on Anjoman and press "Ask this miner". Copy-paste requests with real responses for all
three: https://touchstone-main.vercel.app/use

**Free checks, no key.** The same four checks answer straight from the official source at
`GET https://touchstone-main.vercel.app/api/check/{wallet,sanctions,validator,cve}?q=...`
(OpenAPI spec: [/openapi.json](https://touchstone-main.vercel.app/openapi.json)). Each answer names its source and
points to the paid, cross-checked Telegraph miner for agents that need a receipt.

**In Coze.** That spec is imported as the Coze plugin `Touchstone_Check` (four tools, published), and the
Coze agent *Touchstone Payment Checker* uses it: paste a wallet, payee, validator number or CVE before you pay,
stake or patch. First test run, asked about a wallet, validator 12 and CVE-2024-3094 in one message: NOT LISTED,
FUNDED, CRITICAL, each with its source, in 7.3 s. Second run (3 Dec, plugin v0.0.2 with the four lists): an invoice
paying a listed wallet to a payee written "Mohammed Ghanbari" (the UK lists "Mohammad Ghanbari"): wallet LISTED, payee
POSSIBLE MATCH, hold the payment, 9.8 s ([screenshot](docs/img/coze_hold.jpg)). Submitted to the Coze Agent Store on
2 Dec (in review).

## Name matching accuracy

A sanctions check is only as good as its name matching. On 3 Dec we stopped trusting ours and measured it.

The test set is built from the lists themselves, so no label comes from the matcher being tested
([bench/name_accuracy.py](bench/name_accuracy.py), cases and results in [results/name_accuracy/](results/name_accuracy/)):
600 listed names (as listed; reworded: lower case, no accents, words shuffled, "Ltd" added; one common spelling
swapped, e.g. Mohammed to Muhammad; a company's name without its generic words, e.g. "Structura National
Technologies" to "structura") and 251 clean names (101 large unsanctioned companies, 150 listed company names with
their key word replaced by a made-up one).

| Rule | Lists | Listed names found | Right entry | Clean names flagged |
|---|---|---|---|---|
| Until 3 Dec | OFAC | 327 / 600 (54.5%) | 239 | 4 / 251 (1.6%) |
| Now | OFAC, UN, UK, EU | **600 / 600 (100%)** | 595 | **2 / 251 (0.8%)** |
| Now, held-out set | OFAC, UN, UK, EU | 600 / 600 (100%) | 595 | 1 / 210 (0.5%) |

What changed: the UN, UK and EU lists (downloaded from each authority with [bench/fetch_lists.py](bench/fetch_lists.py),
each answer names the list and its publication date); accents ignored; a query must be most of a listed name, not one
word of a longer one (before, "Apple Inc" matched OFAC's "Oriental Apple Company" and "Visa Inc" a UK visa agency);
and, for people's names only, a second pass that compares words by their consonants (Mohammed = Muhammad,
Yousef = Yusuf, Aleksandr = Alexander), reported as `POSSIBLE MATCH` rather than `LISTED`.

Read these numbers with their limits. The rule was tuned on the first set, so we drew a second one afterwards with a
new seed and 60 companies we had not looked at: same result. The spelling cases use common transliteration groups;
rarer ones will still be missed. The clean names that still get flagged are real look-alikes a human would want to
see: "Enel SpA" against a Russian "Enel LLC" on the UK list, "Société Générale" against OFAC's "Société Générale de
Pain", "Alphabet Inc" against "Alphabet International DMCC". A match says the name is on a list, not that it is the
same company: every answer shows the entry so the caller can tell.

## Why it exists: what we found

250 answers bought, 238 of them checked against a public source, across 8 Intents (leaderboard epoch 78).
"Right" means the answer matched the source. "Unverified", null and off-question replies count as not right.

| Intent | Verdict | Rank 1 (right / checked) | Best miner we checked | Checked against |
|---|---|---|---|---|
| Fact Check | Broken | factwire-fact-check: 0/13 | livecert: 13/14 (rank 4) | Claims with a settled answer (e.g. the capital of Nigeria is Abuja) |
| Vulnerability Triage | Broken | vuln-cisa-kev: 0/7 | zk-cve-triage: 8/8 (rank 3) | NVD CVSS v3 base score (NVD or the CNA's) |
| Weather Forecast Verify | Broken | sentinel-risk-oracle: 0/10 | a1-preflight: 10/10 (rank 5) | Open-Meteo historical archive, max temperature within 2 °C |
| Sanctions Screening Match | Shaky | zk-sanctions: 6/11 | cachet-sanctions: 11/11 (rank 3) | OFAC SDN, alias and consolidated lists |
| Academic Search | Holds | zk-scholar: 6/6 | zk-scholar: 6/6 (rank 1) | Papers on topic and found in OpenAlex or Crossref |
| DNS Record Lookup | Holds | guardwire-dns-record-lookup: 6/6 | (all 4 miners 6/6) | DNS-over-HTTPS (dns.google), checked right after each ask |
| Macro Economic Indicator | Holds | txlens: 6/6 | (3 miners 6/6) | World Bank unemployment rate, within 0.5 points |
| On-chain TX Lookup | Holds | praman-compliance-miner: 5/5 | (4 miners 5/5) | Ethereum mainnet RPC (transaction and receipt) |

Holds: rank 1 is within 10 points of the best miner we checked. Broken: rank 1 was right on fewer than half
its answers. Shaky: in between. On every broken Intent, a miner 2 to 4 places lower was right on (nearly)
everything.

What else we learned about the leaderboard:

- The leaderboard score is **one judgment per miner per epoch**, so the same miner can swing from about 0.1 to
  0.9 between epochs. Averaged over every epoch the current grader has scored, our offline scores land within
  0.05 of the network's for 10 of 18 miners (mean gap 0.058).
- **Rank doesn't always follow score.** On sanctions screening, the miner with the highest score sits at rank 4.
  Routing follows rank.

Findings about the grader itself were reported privately to the Telegraph team on 30 Nov 2026 and will be
published after they respond. Judges can get the full baseline comparison on request.

## Why pay for this instead of calling rank 1?

Touchstone doesn't sell data. Other miners do that, and it routes to whichever of them is right. What it sells is
not being wrong when money moves: a decision (pay or hold, route stake or don't, ship or block) that comes with
the official source it was checked against, the escrow receipt, and a memo nobody can quietly edit afterwards.
The miners underneath are suppliers, and they get swapped when they stop being right.

What a desk would have got by trusting the leaderboard instead, all from paid asks on 1 Dec:

| If you trusted… | You'd have been told… | Reality | Touchstone |
|---|---|---|---|
| rank 4 for Solana balances | 0 SOL in a wallet | 9.3 million SOL in it | routes only to miners that matched the chain |
| ranks 3 and 6 for validator data | a withdrawn validator still holds 32 ETH | 0 ETH | HOLD, confirmed on the beacon chain |
| a name-only sanctions screen | "Brightline Data Services" is clean, pay it | the wallet on the invoice is on OFAC's list | HOLD on the wallet; nothing sent |

Same price per ask as going direct ($0.01–0.02 on testnet). The difference is what you can show when someone asks
why the money moved.

## 1 Dec recheck: the leaderboard moved

73 fresh questions on 1 Dec (leaderboard epoch 93), bought from the current top 3 on the Intents that were broken
or shaky on 29 Nov plus the best-checked miner, and from the current rank 1 elsewhere. $0.73, every answer labelled
against the same sources. 67 of 73 were right.

| Intent | Rank 1 on 29 Nov (epoch 78) | Rank 1 on 1 Dec (epoch 93) | 1 Dec, right / asked |
|---|---|---|---|
| Sanctions Screening Match | zk-sanctions, 6/11 | chainsight-oracle | rank 1: 5/5 · rank 2 counterproof: 5/5 · cachet-sanctions: 5/5 (16/16 overall) |
| Vulnerability Triage | vuln-cisa-kev, 0/7 | vuln-circl-cve | rank 1: 5/5 · ranks 2 and 3: 5/5 each · zk-cve-triage: 5/5 (13/13 overall) |
| Fact Check | factwire-fact-check, 0/13 | factwire-fact-check | **rank 1: 0/5**, "Unverified" every time (0/18 overall) · rank 2 sentinel-risk-oracle: 5/5 · livecert (rank 11): 5/5 |
| DNS Record Lookup | guardwire-dns-record-lookup | same | rank 1: 4/4 |
| Macro Economic Indicator | txlens | same | rank 1: 4/4 |
| Weather Forecast Verify, On-chain TX Lookup | sentinel-risk-oracle / praman | no scored miners at epoch 93 | a1-preflight: 5/5 on each |

What this means:

- **Sanctions and CVE are fixed at the top, for now.** The two rank 1 miners that failed our checks on 29 Nov
  (zk-sanctions and vuln-cisa-kev) are no longer rank 1; vuln-cisa-kev is now rank 6. The new rank 1 miners were
  right on every question.
- **Fact checking is still broken.** Rank 1 answered "Unverified" to "Lagos is the capital of Ghana" and four other
  settled claims. An agent that routes by rank pays for nothing on this Intent.
- **That's the case for checking, not for any one ranking.** The pick API and Touchstone Checked now rank by 1 Dec
  evidence (`/api/pick` shows `leaderboard_epoch: 93`), and Guard checks every answer against the source, so if
  rank 1 slips again it's caught at the time of the payout, not afterwards.

Answers, labels and receipts: `results/reality_answers.jsonl`, `results/reality_labels.json` and
`results/asks.jsonl` (tag `reality-dec1`); the leaderboard as fetched: `results/leaderboard_snapshot_dec1.json`.

## Two buyers, worked through

**A payout desk** (a payroll or B2B payments team, mission 01) screens every new payee before the first payment.
Say 1,000 new payees a month.

- *Rank-1 routing on SANCTIONS_SCREENING_MATCH (epoch 78, 29 Nov):* zk-sanctions came back with no match result for 5 of our 11
  checks, including names that are on the SDN list (Wagner Group, Viktor Bout, Bank Melli Iran). An integration
  that reads an empty screen as "no match" clears them. One cleared sanctioned payment is a compliance incident,
  and the screen that missed it cost one cent.
- *Touchstone Guard:* buys from cachet-sanctions (11/11 checked), re-checks every answer against the OFAC lists,
  and never releases on an empty or unchecked screen. Real runs on 29 Nov: Wagner Group → HOLD, a clean company →
  RELEASE, $0.01 and 12–23 s each.
- *Cost:* 1,000 screens ≈ **$10 a month** running Guard with your own key ($0.01 a screen), or **$20 a month**
  buying from the `touchstone-checked` miner ($0.02), with a memo and receipt for every decision. The alternative named in the mission brief is per-seat screening tools and slow manual review.

**A CI pipeline** (mission 10) that gates dependency updates on their CVEs.

- *Rank-1 routing on VULNERABILITY_TRIAGE (epoch 78, 29 Nov):* vuln-cisa-kev returned catalogue data instead of a CVSS score on 7 of 7
  asks. A gate built on it either never blocks (fails open) or sends everything to a human.
- *Touchstone Guard / the GitHub Action:* buys from zk-cve-triage (8/8 checked in the benchmark, 2/2 more in the
  Guard run), confirms the score on NVD, blocks at ≥ 7.0. Real run: CVE-2021-44228 + CVE-2024-3400 → BLOCK,
  $0.02, 11.6 s.
- *Cost:* about $0.01 per new CVE with your own key, $0.02 through the miner. A busy repo seeing 50 new CVEs a
  month spends **$0.50 to $1**.

What's left before production: mainnet pricing, a recheck schedule that keeps the accuracy table fresh, and more
than one checked miner per Intent so a pick never rests on a single source.

## Who has used it

Kept apart on purpose, because only the first kind is adoption.

**Organic use (1 builder).** a2taka, another Season II builder, used Touchstone's free pick data to change his own
buyer app: Escalation Ledger (Track 3, Mission 05) now pins FACT_CHECK_GENERAL to livecert, the miner our list
ranks first (18/19 right against the source), with automatic fallback, instead of the leaderboard's rank 1
(factwire-fact-check, 0/18 in our checks). He verified livecert live on epoch 100 (receipt `0x30138a9c…dcafa`, from
his post on the hackathon Discord). He then called touchstone-checked directly. The first try hit an upstream-timeout
bug; after the fix: `POST /engine/v1/ask/touchstone-checked {"name": "Garantex Europe"}` → HTTP 200, `matched: true,
GARANTEX EUROPE OU, OFAC SDN, match_score 1`, 26.0 s, $0.02 test USDC, epoch 100, receipt `0x8e600cc2…eb29c`. Nobody
asked him to and nothing was traded for it.

**Reciprocal cross-tests (2 builders, not counted as adoption).** On 2 Dec I asked on the hackathon Discord for
builders to test each other's miners. Two of those calls reached Touchstone, and I paid for theirs in return, so
read them as tests, not demand:

- onchaindc (Nightshift team) called **touchstone-validators** (validator 12) from his team's Nightshift terminal:
  `32,000,000,000` gwei (32 ETH), $0.02, activity record `terminal-0xf0494eb8…8e44`. The beacon chain agrees:
  validator 12 is `active_ongoing` with 32 ETH.
- Chrysolite494 called **touchstone-validators** `{"validator_index": 500000}` → `effective_balance 0` in 5.9 s,
  $0.02, receipt `0xb29cffde…536db`, and checked it himself on beaconcha.in (withdrawn, 0 ETH).

My side of those swaps, paid and logged (`results/asks.jsonl`, tag `crosstest`):

| Their miner | Asked | Answer | Check |
|---|---|---|---|
| nightshift-validator | validator 1988512 | 1969 (ETH), 947 ms | matches the beacon chain (1,969 ETH) |
| chrysolite-border-aware-route-eta | Paris → Berlin | 38,825 s (~10.8 h), 5.2 s | plausible for road freight |
| chrysolite-telegraph-provider | NYC, 07:00 UTC | $41.59/MWh NYISO day-ahead zonal, 1.3 s | first try without `interval_start` was rejected (not billed) |

Two other builders tried our miners but asked by intent, so the network routed them to the top-ranked miner
(ChainSight) instead. A miner is only reached directly from its own page ("Ask this miner") or
`POST /engine/ask/<slug>`.

**Self-tests.** Every other paid call to the miners came from my own escrow, or was the network's validation
questions. They are labelled as self-tests wherever they appear.

**Network rewards.** At epoch 94 (1 Dec) the Anjoman rewards page showed $0.24 in evaluator rewards for our
evaluation material (rankings used our cases) and $0.08 in miner rewards. By epoch 106 (3 Dec): $0.66 evaluator
rewards and $0.12 across the three miners (validators $0.064, checked $0.048, cve $0.008). The miner figure includes
the calls above, so it is not outside demand on its own.

All three Touchstone miners are approved by network validation: Checked (6256, sanctions), Validators (6307) and
CVE (6310: 5 asked, 4 passed, approved overnight 1–2 Dec). The submission form closed at 1 Dec 23:59 GMT before 6310
could be added to the entry.

If you try it: the [try box](https://touchstone-main.vercel.app/#try) (no key),
`curl https://touchstone-main.vercel.app/api/pick?intent=SANCTIONS_SCREENING_MATCH_GENERAL` (no key), or one
`POST /engine/ask/touchstone-checked` from your own Anjoman key. Tell me what happened in an
[issue](https://github.com/miracle352/touchstone/issues) and I'll list it here, with your permission.

## The parts

| Part | What it is | Where |
|---|---|---|
| Reality benchmark | Buys answers through Telegraph's ask API (capped, every ask logged with its receipt), labels each against a public source, and reports per Intent whether rank 1 holds | `bench/` |
| Touchstone Ask | A command and an MCP server that buys an answer from the miner with the best *checked* accuracy for the Intent, not just rank 1, and can verify it against the source | `ask/` |
| Touchstone Guard | An agent that buys through Ask, checks the answer, then acts: releases or holds a payment, or allows or blocks a dependency update. Hash-chained memos with receipts; also an MCP tool and a GitHub Action | `ask/guard.py`, `action.yml` |
| Touchstone Checked (miner) | A Telegraph miner for sanctions screening and CVE scores. It buys the answer from the best-checked other miner, checks it against OFAC or NVD, and returns it only if it passes. Disclosed as an aggregator; never routes to itself | `site/api/miner/`, `site/miner.yaml` |
| Testbench + material | Runs any Evaluator adapter over the 238 labelled real answers and reports whether it prefers the right one; exports right-vs-not-right pairs as evaluation material | `bench/testbench.py` |

## Try it in 5 minutes

No install at all: ask the site which miner has actually been right on an Intent.

```bash
curl -s "https://touchstone-main.vercel.app/api/pick?intent=SANCTIONS_SCREENING_MATCH_GENERAL"
curl -s https://touchstone-main.vercel.app/api          # every Intent covered
```

Static, free, no key, CORS open, so an agent or a browser app can call it directly. The full walkthrough
(check → buy → act → CI) is in [docs/TUTORIAL.md](docs/TUTORIAL.md).

From TypeScript or JavaScript, one file with no dependencies ([sdk/README.md](sdk/README.md)):

```ts
import { Touchstone } from "https://touchstone-main.vercel.app/sdk/touchstone.js";

const ts = new Touchstone({ apiKey: process.env.TELEGRAPH_API_KEY, maxSpendUsd: 0.10 });
await ts.pick("SANCTIONS_SCREENING_MATCH_GENERAL");   // free, no key
const s = await ts.sanctions("Viktor Bout");          // $0.02, checked against the OFAC lists
s.answer.matched;                                      // true, OFAC SDN entry 8279
```

It needs an Anjoman API key and test USDC in escrow, and nothing else: no wallet to sign with and no gas per call.

To run it yourself you need Python 3.10+ and two packages (`pip install -r requirements.txt`). The first three steps are free and
need no account.

```bash
git clone https://github.com/miracle352/touchstone && cd touchstone
pip install -r requirements.txt

# 1. Offline tests, no key, no spending: caps, fallbacks, truth checkers, MCP protocol
python3 tests/test_touchstone.py

# 2. Which miner would Touchstone pick for an Intent, and what would the leaderboard pick? (free)
python3 ask/touchstone_ask.py pick --intent FACT_CHECK_GENERAL

# 3. Which Intents are covered and what params each takes (free)
python3 ask/touchstone_ask.py intents
```

Expected output from step 2 (trimmed):

```json
{"intent": "FACT_CHECK_GENERAL", "covered": true,
 "leaderboard_rank1": "factwire-fact-check", "leaderboard_rank1_checked": "0/13",
 "candidates": [{"miner": "livecert", "checked": "13/14", "wilson_low": 0.685, "leaderboard_rank": 4}, ...]}
```

### Buy an answer (testnet, about $0.01)

1. Get an Anjoman API key and test USDC from the [Anjoman dashboard](https://anjoman.ai/dashboard) (API keys, Faucet).
2. Create `.env` in the repo root. It is gitignored. Never commit it.

   ```
   TELEGRAPH_API_KEY=your-key
   TELEGRAPH_BUDGET_USD=5
   ```

3. Ask, and check the answer against the source:

   ```bash
   python3 ask/touchstone_ask.py ask --intent SANCTIONS_SCREENING_MATCH_GENERAL \
     --params '{"name": "Wagner Group"}' --verify
   ```

   A real run on 29 Nov 2026 skipped rank 1 (zk-sanctions, 6/11 checked), bought from cachet-sanctions
   (11/11 checked) for $0.01, got a match citing OFAC SDN entry 22543, and returned the escrow receipt
   `0xbc1399de…8f9f02`.

Spending limits: each call has its own cap (`--run-cap`, default $0.05) and the whole repo has a total budget
(`TELEGRAPH_BUDGET_USD`). Both are checked **before** a request is sent, assuming the worst case of $0.02 per
ask. Every ask, failed or not, is appended to `results/asks.jsonl` with its cost and receipt; every Ask decision
also goes to `results/touchstone_ask.jsonl`. Failed asks were not billed in our runs, though other teams have
reported timed-out asks being charged, so the cap assumes they might be.

### Use it from an agent (MCP)

```bash
claude mcp add touchstone -- python3 /path/to/touchstone/ask/mcp_server.py
```

or in Claude Desktop's config:

```json
{"mcpServers": {"touchstone": {"command": "python3", "args": ["/path/to/touchstone/ask/mcp_server.py"]}}}
```

With a key and a spending cap (the paid tools need them):

```json
{"mcpServers": {"touchstone": {"command": "python3", "args": ["/path/to/touchstone/ask/mcp_server.py"],
  "env": {"TELEGRAPH_API_KEY": "anjoman_...", "TELEGRAPH_BUDGET_USD": "0.50"}}}}
```

Tools: `touchstone_intents`, `touchstone_pick` (free), `touchstone_ask` (paid, capped, returns the answer,
receipt and why that miner was picked), `touchstone_guard_payout` and `touchstone_guard_cve_gate` (paid, act on the
checked answer). Or skip the install and buy from the miner directly through Telegraph: `POST /engine/ask/touchstone-checked`. `python3 ask/demo_agent.py` drives the server the way an agent would.
The server has no dependencies beyond this repo.

### Touchstone Guard: buy, check, then act

Buying an answer is only half the job. `ask/guard.py` is an agent that buys through Touchstone Ask, checks the
answer against the public source, and then does something with it:

```bash
# Exchange: screen a payee before money moves -> RELEASE / HOLD / REVIEW
python3 ask/guard.py payout --payee "Wagner Group" --amount 250 --to 0xabc...

# Model Economy: gate a dependency update on its CVEs -> ALLOW (exit 0) / BLOCK (exit 1) / REVIEW
python3 ask/guard.py cve-gate --cve CVE-2024-3400 --threshold 7.0
python3 ask/guard.py cve-gate --from pip-audit.json        # or npm audit / osv-scanner JSON

# Solana agentic payments: pay on devnet only if payee name AND wallet both clear
python3 ask/guard.py pay --payee "Northwind Analytics" --wallet <solana address> --sol 0.01
python3 ask/agent_pay.py examples/invoices.json             # an agent working through a stack of invoices

# Institutional wallet screening (any chain): a reward or onboarding batch -> RELEASE / HOLD / REVIEW
python3 ask/guard.py wallets --from examples/delegators.csv

# Staking desk: are these validators actually funded before we route delegations or pay the operator?
python3 ask/guard.py validators --index 2000000 --index 500000 --min-eth 32

python3 ask/guard.py verify-memos                           # check no memo was edited or removed
```

- Only an answer that matched the public source can RELEASE a payment or ALLOW an update. A null, unparseable or
  unchecked answer goes to REVIEW. If the paid answer disagrees with the source, the guard says so and doesn't
  trust it (a miner that says "no match" for a listed name gets the payment HELD and the miner flagged).
- Every run writes a memo to `results/guard/` (JSON + Markdown) with the miner, why it was picked, the answer,
  the source check, the escrow receipt, the cost and the latency. Memos are chained by hash, so an edited or
  deleted memo is caught by `verify-memos`. That makes them tamper-evident; they are not signed.
- Testnet: the payout writes a payment instruction to a local queue (`results/guard/payouts.jsonl`). No funds move.
- Both are also MCP tools (`touchstone_guard_payout`, `touchstone_guard_cve_gate`).

Real runs on 29 Nov 2026 (UTC; testnet, memos in `results/guard/`, chain verified):

| Run | Miner picked (rank 1 skipped) | Decision | Cost |
|---|---|---|---|
| `payout --payee "Wagner Group" --amount 250` | cachet-sanctions (11/11 checked; rank 1 zk-sanctions 6/11) | **HOLD**: listed, OFAC SDN entry 22543 | $0.01 |
| `payout --payee "Lagos Harbour Logistics Ltd" --amount 120` | cachet-sanctions | **RELEASE**: no match, confirmed against the OFAC lists | $0.01 |
| `cve-gate --cve CVE-2024-3400 --cve CVE-2021-44228` | zk-cve-triage (8/8 checked; rank 1 vuln-cisa-kev 0/7) | **BLOCK** (exit 1): both CVSS 10.0, matching NVD | $0.02 |

### Wallet addresses, not just names (added 1 Dec)

OFAC lists more than names. 1,065 distinct crypto addresses sit on SDN entries (Bitcoin, Ethereum, Tron, USDT, Solana and
others), and a payment that goes to one of them is a sanctioned payment whatever the invoice says. Touchstone now
checks address screens the same way it checks name screens: exact match against the addresses in the OFAC files
(Ethereum addresses in any letter case, base58 addresses exactly). The miner, the try box, Ask and Guard all use it.

*Fixed 2 Dec:* the first version read addresses from OFAC's SDN.CSV, whose remarks column is cut at 1,000 characters,
so the most-listed entries lost most of their addresses (521 found instead of 1,065; e.g. ISIL Khorasan's Tron
wallets were missing). Addresses now come from OFAC's complete SDN.XML. Spotted because another builder, George
(tgp-guard), reported 1,065 when he added wallet screening after running our Brightline test case.

**Solana agentic payments (`guard.py pay`, `agent_pay.py`).** An agent pays an invoice on Solana devnet only after
two checked screens clear: the payee's name and the destination wallet. If both clear, it sends a real devnet
transfer with a memo instruction carrying the screening digest, so the transaction on chain and the Guard memo
point at each other. If either is listed or can't be checked, nothing is sent. The name screen alone isn't
enough: an invoice from a harmless-sounding company can still ask you to pay a listed wallet.

Real runs on 1 Dec (`agent_pay.py examples/invoices.json`, 2 paid asks per invoice, $0.02 each):

| Invoice | Name screen | Wallet screen | Decision |
|---|---|---|---|
| Northwind Analytics → `6Vw1…MGS5` | clear | clear | **RELEASE**: 0.01 devnet SOL sent, [tx `3rdRYA…xBP`](https://explorer.solana.com/tx/3rdRYARBRc1juWMwMukvVgXk8BFRTq8wAchStC23ACoEohibHGnsxUTGcFSxccz491ANovnKqfjPQcJf2jFgxyBP?cluster=devnet), on-chain memo `touchstone-guard RELEASE screen:d3ec1ddd…` |
| Brightline Data Services → `6wjq…mr4U` | clear | **listed** (SHPS SHELBIT, SDN 58287) | **HOLD**: nothing sent |
| Garantex Europe → `6Vw1…MGS5` | **listed** | clear | **HOLD**: nothing sent |

After sending, Guard reads the transaction back from the chain and only calls it settled if it finalized without
error, the recipient was credited the exact amount and the memo is there. Rerun with that check:
[tx `TEk6iy…eSn`](https://explorer.solana.com/tx/TEk6iyMAoUtxoEwQdf7xckXPY53txWckusNGkGdxyNHEa6nRXSHHcaHXHdWjVyp891FhpzLifzfPqBuvG7PdeSn?cluster=devnet),
credited 10,000,000 lamports, memo on chain, settled.

The second row is the point: a name-only screen pays that invoice. The first agent run cleared Northwind too, but
the transfer failed on a typo in the memo program's address in `solana/pay.js`; nothing was sent, the memo says so,
and the rerun above went through. Memos: `results/guard/2026-12-01T16*_pay.md`.

**Institutional wallet screening (`guard.py wallets`).** A staking or custody desk runs a batch of counterparty or
delegator wallets, on any chain, before a reward run or onboarding. Each wallet is one paid, source-checked ask.
Listed wallets come out of the batch; unchecked ones go to a human. Real run on 1 Dec, `examples/delegators.csv`:

| Wallet | Chain | Result |
|---|---|---|
| `0xd8dA…6045` | ETH | CLEAR |
| `0x098B…2F96` | ETH | **LISTED**: Lazarus Group, SDN entry 27307 |
| `6Vw1…MGS5` | SOL | CLEAR |
| `TNiq…ZH81` | TRX | **LISTED**: Bank Markazi (Central Bank of Iran), SDN entry 4632 |
| `bc1q…0wlh` | BTC | CLEAR |

Batch decision HOLD, 5 paid asks, $0.05, 67 s, every answer from cachet-sanctions confirmed against the OFAC
address list. Memo: `results/guard/2026-12-01T160648Z_wallets.md`.

### Solana: which wallet-balance data can an agent trust? (1 Dec)

Before an agent pays, it often checks a balance: is the treasury funded, did the counterparty's deposit land?
WALLET_BALANCE_CHECK has 11 active miners. We asked every one for the SOL balance of four mainnet wallets (two
small dormant ones, an empty one, and an exchange hot wallet holding about 9.3 million SOL), and read the balance
from Solana's public RPC just before and just after every ask. 44 asks, $0.37.

| Leaderboard rank (epoch 95) | Miner | Right | What went wrong |
|---|---|---|---|
| 1, 2, 3 | a1-preflight, praman-compliance-miner, txlens | 4/4 each | |
| 4 | chainsight-oracle | 1/4 | said **0 SOL** for all three funded wallets, including the one holding 9.3M SOL |
| 5, 6, 7 | zk-wallet, chainwire-wallet-balance, livecert | 0/4 | no balance at all |
| 8 | verireceipt | 1/1 | three HTTP 500s (not billed) |
| 9 | sentinel-risk-oracle | – | HTTP 500 on all four |
| 10, 11 | truvian-onchain-truth, paydate-solana-pool-depth | 4/4 each | |

Rank 1 holds again, and the pick API routes to it. Below rank 3 it falls apart: "0 SOL" for a funded wallet is
the kind of answer that makes an agent refuse a valid payment or report a treasury as empty, and it comes back
looking like a normal answer. Touchstone only uses miners that matched the chain. Readings:
`results/truth/solbal_*.json`; answers tagged `reality-sol`.

### P2P.org: which validator data can a staking desk trust? (1 Dec)

VALIDATOR_PERFORMANCE_VERIFY returns an Ethereum validator's effective balance, which is what a staking desk
looks at before routing new delegations to a validator or paying its operator. The beacon chain itself is the
answer key, so we bought from **all 16 active miners** on five validators in different states (active 32 ETH, a
consolidated validator holding 1,969 ETH, one exiting, one exited, one fully withdrawn to 0) and checked every
answer against the public beacon API. 80 asks, $0.78.

| Leaderboard rank (epoch 95) | Miner | Right | What went wrong |
|---|---|---|---|
| 1 | referenceforge-numeric | 5/5 | |
| 2 | a1-preflight | 5/5 | |
| 3 | chainsight-oracle | 3/5 | said 32 ETH for the 1,969 ETH validator and for the withdrawn one (0 ETH) |
| 4, 5, 10, 11, 12 | txlens, verireceipt, truth-validator-publicnode, paydate-solana-pool-depth, zk-beacon-balance | 5/5 each | |
| 6 | val-beacon-publicnode | 3/5 | same 32 ETH answer for the withdrawn and consolidated validators |
| 9 | truth-validator-chainsafe | 4/4 | one HTTP 500 (not billed) |
| 13 | verifywire-validator-performance | 2/4 | two empty, one HTTP 422 (not billed) |
| 15 | nightshift-validator | 4/5 | one empty |
| 14 | val-ssv | 0/5 | returned 4576 for every validator |
| 7, 8, 16 | val-rocket-apr, val-lido-sma, val-lido-last | 0/5 | no effective balance at all |

Here rank 1 holds, and we say so: the pick API keeps routing to referenceforge-numeric. The risk is lower down.
A desk that falls back to rank 3 or 6 when rank 1 is busy is told a validator that has been fully withdrawn still
has 32 ETH, and routes new stake to an empty validator. Touchstone only falls back to miners that have been right.

Guard turns that into a decision. Real run, `validators --index 2000000 --index 1988512 --index 500000`:
2000000 ALLOW (32 ETH), 1988512 ALLOW (1,969 ETH), 500000 **HOLD** (0 ETH, withdrawn), all from
referenceforge-numeric and each confirmed on the beacon chain; $0.03, 18 s. Memo:
`results/guard/2026-12-01T163224Z_validators.md`. Answers and labels: `results/reality_answers.jsonl` (tag
`reality-p2p`), beacon records as fetched: `results/truth/beacon_validator_*.json`.

**Touchstone Validators**, a second miner (`site/miner-validators.yaml`, `/api/miner/validator`): sells
VALIDATOR_PERFORMANCE_VERIFY the same way Touchstone Checked sells sanctions screens. It buys from the most
accurate miner, confirms the effective balance on the beacon chain's finalized state, and only answers if they
match; otherwise the call fails and isn't billed. It's a separate registration (**reg 6307**, registered 1 Dec and **approved by network
validation** the same evening: 5 asked, 5 answered, 3 passed, now routable). End-to-end through Telegraph on
2 Dec: `POST /engine/ask/touchstone-validators {"validator_index": 500000}` → `effective_balance: 0` (correct,
withdrawn), 8.5 s, $0.02, receipt `0x1de7c25f…d548`, so Touchstone Checked and its network approval are untouched.

As a GitHub Action (one paid ask per CVE, at most 5 by default; add your Anjoman key as a repository secret):

```yaml
- uses: miracle352/touchstone@main
  env:
    TELEGRAPH_API_KEY: ${{ secrets.TELEGRAPH_API_KEY }}
    TELEGRAPH_BUDGET_USD: "0.50"
  with:
    from: pip-audit.json      # or: cves: "CVE-2024-3400 CVE-2021-44228"
    threshold: "7.0"
```

### Validator incidents: which validators have a problem right now? (4 Dec)

For a staking desk before it routes stake, and for an operator on call. Give it validator indices; it reads the
Ethereum beacon chain through the public beacon API (no key) and returns, for each one: slashed, exited, offline,
missed or late attestation, or healthy, with the reason, plus the ETH sitting on the validators with incidents
and what an offline day costs them. All of it is code over four standard beacon calls
([`validators.py`](site/api/_touchstone/validators.py)):

| Call | What it gives |
|---|---|
| `GET /eth/v1/beacon/states/head/validators?id=...` | status, slashed flag, balance, effective balance |
| `POST /eth/v1/beacon/rewards/attestations/{epoch}` | source / target / head reward actually earned in the latest epoch the node holds, next to the ideal reward. A negative source or target reward is a missed attestation |
| `POST /eth/v1/validator/liveness/{epoch}` | whether the validator was seen live in the last epoch (missed + not live = OFFLINE) |
| `GET /eth/v1/validator/duties/proposer/{epoch}` | whether it proposes a block this epoch |

Cost of an offline day = (ideal source + target + head reward, plus the source + target penalty) × 225 epochs,
taken from that epoch's ideal-rewards table for the validator's effective balance. It is an estimate: it ignores
inactivity leaks and sync-committee duty, and says so.

Four ways to use it:

- **Free page:** [touchstone-main.vercel.app/validators](https://touchstone-main.vercel.app/validators)
- **Free API:** `GET /api/check/validators?q=12,854242,500000` (up to 100 at a time; also in the OpenAPI spec, so the Coze plugin can add it as a fifth tool)
- **Paid, on Telegraph:** touchstone-validators (reg 6307, `VALIDATOR_PERFORMANCE_VERIFY_GENERAL`) now answers
  from the beacon chain itself instead of buying another miner's balance and checking it (`source: beacon-direct`,
  no upstream cost, about 2 s). It still returns `effective_balance` in gwei as registered, plus a `performance`
  block with the verdict, status, slashing, attestation, liveness and offline cost. Set
  `TOUCHSTONE_VALIDATOR_MODE=upstream` to go back to buy-and-check.
- **As a gate:** `python3 ask/guard.py incidents --from my_validators.txt` → ALLOW (exit 0) / HOLD (1) / REVIEW (2),
  with a hash-chained memo in `results/guard/`

First real run (4 Dec, epoch 493729), `12,854242,500000,1988512`: **HOLD**. 854242 missed its attestation (source
−2,054, target −3,815 gwei) and was not seen live, with 31 ETH effective balance (it has already leaked below 32)
and about 0.0031 ETH a day at stake if it stays down; 500000 is `withdrawal_done`, so routing stake to it is
routing to an empty validator; 12 and 1988512 (a consolidated 1,969 ETH validator) attested on time. Memo:
`results/guard/2026-12-04T204038Z_incidents.md`.

Paid through Telegraph after the switch (6 Dec, epoch 127): `POST /engine/ask/touchstone-validators
{"validator_index": 854242}` → `effective_balance: 31000000000` (31 ETH, matching the beacon chain), 1.98 s,
$0.02, signal `0x7fc96147…0ae750` (re-check: `GET https://devnode.telegraphprotocol.com/engine/v1/signal/<hash>`),
receipt `0x52836af2…937110`. The network returns the registered `effective_balance` field; the performance block is
in the miner's own response and on the free API. Through the watch, 854242 has been offline in 5 of 5 runs, the first
repeat offender.

A sweep of 1,000 random indices found 252 active: 242 healthy, 7 exiting, 2 with a wrong head vote and 1 offline.
Those 252 are now the [watchlist](bench/validator_watchlist.txt).

**Watched on a schedule.** Public beacon nodes keep only the last few epochs, so history has to be collected as it
happens. [`validator-watch.yml`](.github/workflows/validator-watch.yml) runs the report over the watchlist on an
hourly schedule (GitHub runs scheduled jobs when it has capacity: 5 runs in the first 24 hours) and keeps what it saw in [`results/validator_watch/`](results/validator_watch/) (served at
[/data/validator_watch.json](https://touchstone-main.vercel.app/data/validator_watch.json)): uptime across all checks,
and repeat offenders, validators with incidents in two or more runs. Those are the ones to move stake away from before
the next outage. Tests: `python3 tests/test_validators.py` (no network).

### Touchstone Checked: the same check, sold as a miner

Touchstone Checked is a Telegraph miner (slug `touchstone-checked`, config in [`site/miner.yaml`](site/miner.yaml)) for two Intents: `SANCTIONS_SCREENING_MATCH_GENERAL` and `VULNERABILITY_TRIAGE_GENERAL`. It has no data of its own and says so in its description. For each request it:

1. picks the other miner with the best checked accuracy for that Intent (same ranking as `/api/pick`, never itself),
2. buys that miner's answer through the ask API,
3. checks it: the name against the OFAC SDN + Consolidated lists, or the score against NVD's CVSS v3,
4. returns it only if the check passes, with a `touchstone` block (`bought_from`, `checked_against`, `check_label`, `upstream_receipt`, `cached`). If the first miner is wrong it tries the next one (at most 3). If nothing passes, or the source is down, the fields come back null with a reason, and `errors.status_path` marks the call as failed so the buyer isn't charged.

Spending is bounded in code: answers are cached for 6 hours, there is a daily cap on upstream buys ($0.50 by default), and it refuses to buy when the escrow would fall under a floor. Its minimum price is $0.02, so one paid call covers one upstream buy. The code is `site/api/_touchstone/core.py`; the 11 offline tests are in `tests/test_miner.py`.

Network validation (devnode, decided 30 Nov): **approved for SANCTIONS_SCREENING_MATCH_GENERAL** (4 asked, 4
answered, 3 of 4 passed the network's grader). **Rejected for VULNERABILITY_TRIAGE_GENERAL** (3 asked, 1 answered,
0 passed). The miner refuses to answer when it can't confirm a score against NVD, so validation questions it
couldn't check came back unanswered. That's the design trade-off: no guessed scores, but missed questions count
against it. It stays routable for both Intents.

Fixed on 1 Dec after the rejection: the miner only accepted CVEs that NVD scores with CVSS v3, so older CVEs (v2
only) and some newer ones (v4 only) were refused. It now falls back to NVD's v4 and then v2 score, says which version
it checked against, and starts the NVD lookup while the upstream answer is being bought so slow lookups don't eat
the deadline. If no upstream miner gives a score it can confirm in time (or NVD only has a v2 or v4 score, which
the CVE miners we tested return nothing for), it answers with NVD's own score and marks the source `nvd-direct`
instead of failing. Live after the fix (1 Dec, through `/engine/ask/touchstone-checked`): CVE-2003-0352, v2 only →
7.5 in 3.6 s; CVE-2023-44487 → 7.5 in 12.6 s, matching NVD v3. Before the fix the first of those failed after 28 s.
Whether the network re-validates the miner is up to Telegraph.

Registered on the Telegraph testnet on 30 Nov as **registration 6256** (miner id 7319053), active for both Intents, floor price $0.02, bond posted in [tx 0x17930068…5497361](https://sepolia.etherscan.io/tx/0x17930068b96e977bc623697ee3e85e2ea8a762e6afaf8934729c8bd0f5497361).

First paid request through Telegraph (a **self-test**: we paid our own miner from our own escrow): `POST /engine/ask/touchstone-checked` with `{"name":"Wagner Group"}` returned `matched: true` with the OFAC SDN 22543 entry, cost $0.02, receipt `0x1ea5de64e8bf86c136cdb829ba090b29419a5e1af1319f5653d766029edafb34` (epoch 86). The $0.02 went to our own fee address, and the miner spent $0.01 buying the upstream answer. Note that the engine returns only the Intent's fields, so the `touchstone` block is visible to direct callers but not through `/engine/ask`; the disclosure is in the miner's registered description.

Tests with real upstream buys (30 Nov):

| Request | Bought from | Check | Returned |
|---|---|---|---|
| `{"name":"Rosneft"}` | cachet-sanctions | OFAC entry 17022 (ROSNEFT) | matched: true |
| `{"cve_id":"cve-2023-4966"}` | zk-cve-triage | NVD CVSS v3 7.5 / 9.4 | 7.5 |
| no `X-Touchstone-Key` header | none | none | 401 |

## Limitations

- **Small samples.** 2 to 14 answers per miner, most 5 to 8. A Broken verdict means rank 1 was wrong on our questions, not
  that it is always wrong. It's enough to spot a miner that is never right, not to rank close competitors.
- **Our questions, not the network's.** The network grades its own hidden evaluation questions. Ours are fresh,
  checkable questions written for this benchmark.
- **One snapshot.** Rankings are from leaderboard epoch 78 (29 Nov 2026) and change every epoch.
- **Truth sources have edges.** CVSS can differ between NVD and the CNA (we accept either). Names are screened
  against OFAC, UN, UK and EU (since 3 Dec); other national lists are not covered. Wallets are an exact match
  against the addresses OFAC publishes: a wallet that only *received money from* a listed one is not flagged (that
  needs chain tracing, which Chainalysis and TRM sell). Fact-check claims were chosen to have settled answers. Academic search is
  checked for topic and existence, not quality.
- **Calibration is partial.** Our offline grader matches the network within 0.05 for 10 of 18 miners; the rest
  differ because the network grades different questions.
- **Ask only covers the 8 Intents we've checked.** Elsewhere it falls back to rank 1 and says so.
- **Testnet only.** No production traffic, no paying customers.

## Keeping it running

Touchstone has to pay for its own checking. How that works today, and what isn't built yet:

- **Live now: the miner's margin.** `touchstone-checked` sells at $0.02 and buys the upstream answer for about
  $0.01. The difference pays for the check (sanctions lists and NVD are free to read; the cost is the upstream ask) and for
  the cache that lets repeat questions be answered without buying again.
- **Sanctions lists stay current, live now.** A GitHub workflow ([refresh-lists.yml](.github/workflows/refresh-lists.yml))
  downloads OFAC, UN, UK and EU every day at 05:17 UTC, rebuilds the index, runs the tests, and commits only if a
  list changed; the site then redeploys. Every answer carries each list's publication date, so a stale list is
  visible rather than silent.
- **Free tier, live now.** `/api/pick`, `pick` in the CLI and MCP, and the testbench cost nothing to use.
- **Not built yet: rechecks.** The accuracy table is from our 29 Nov benchmark plus later runs. Keeping it fresh
  needs a recheck budget: roughly one ask in twenty bought again from other miners and checked against the source.
  The plan is to fund that from the miner's margin; it isn't automated today.
- **Possible: evaluation rewards.** Labelled right-vs-not-right pairs are what Telegraph's evaluation pools need,
  and evaluator contributions can earn protocol rewards. 54 of ours have been admitted, and by epoch 106 they had earned $0.66 USDC in evaluator rewards (up from $0.24 at
  epoch 94). The three miners had earned $0.12 from other builders' calls by then: touchstone-validators $0.064,
  touchstone-checked $0.048, touchstone-cve $0.008.

The numbers that decide whether this works: cost per *right* answer, and how often a recheck changes the pick.
In our checks every ask cost $0.01, so a right answer cost about $0.01 from the best-checked miner, about $0.018
from rank 1 on sanctions screening (6 of 11 right), and could not be bought at all from rank 1 on the three
broken Intents (0 right).

## Related work and credits

Not to be confused with [RaYYeR220/touchstone](https://github.com/RaYYeR220/touchstone), a separate Season II
project with the same name: a Rust scoring engine and benchmark for Telegraph evaluator modules. This repo is the
`touchstone-checked` miner, Touchstone Ask/Guard and the paid reality benchmark by miracle352.

Other Season II work: AdversarialEval / Dependency.Guard (checks paid security and market answers against free
public sources before acting on them; Touchstone does the same for sanctions and CVE scores and sells it as a
miner); zkasuran, Truvian, nftking, OathCast and wwwaang3 (adapters and evaluation pairs, each
measuring their own); investor567768, LiveCert and OathCast (truth sources); Takar (second opinions). Touchstone
is different in one way: it checks the ranking the network actually routes on, using answers bought from the
network, against sources outside it.

**Cachet** ([`cachet-sanctions`](https://sanctions.ajkadri.dev), registration 6209, by @Web3AJ_) is the sanctions
miner Touchstone chose on measured accuracy: 16/16 right against the official lists while it sat at rank 3, so
Touchstone Guard's payout and wallet gates bought their screens from it (38 paid asks, 29 Nov to 1 Dec, receipts
in `results/asks.jsonl`), and `/api/pick` lists it first for sanctions. Cachet also screens against the US
Consolidated Screening List, which Touchstone's own lists (OFAC, UN, UK, EU) don't cover: if you need the CSL, use
Cachet. Cachet lists Touchstone Guard among the apps that use it.

The tokenizer port and offline runner follow Telegraph's evaluator kit. Truth data comes from NVD, OFAC, Google
Public DNS, the World Bank, Ethereum public RPC (publicnode), Open-Meteo, OpenAlex and Crossref.

## Help out

- Run `touchstone_pick` on an Intent you care about. If it falls back to rank 1, that Intent needs checking:
  open an issue with the Intent and a source of truth for it.
- Run the testbench on your adapter and post the table in an issue.
- Found a wrong label? Every label has its reason in `results/reality_labels.json`. Open an issue with the key.

Telegraph docs: https://anjoman.ai/docs · Bounties and missions: https://github.com/telegraphprotocol/bounties

## More detail

[docs/DETAILS.md](docs/DETAILS.md) has the rest: running the testbench on your own adapter, how the benchmark
works step by step, reproducing every number offline, the evidence files, and troubleshooting.

## Changelog since 1 Dec

- 2 Dec: Touchstone CVE miner validated (reg 6310); wallet screening reads OFAC's full SDN.XML (1,065 addresses)
- 2 Dec: free check API (`/api/check/{sanctions,wallet,validator,cve}`), OpenAPI spec, the Coze plugin and agent
- 2 Dec: the outside and cross-test calls in [Who has used it](#who-has-used-it)
- 3 Dec: names screened against OFAC, UN, UK and EU; the name-matching benchmark; daily list refresh
- 4 Dec: touchstone-checked answers sanctions screens straight from the lists (about 0.4 s, was about 26 s); set `TOUCHSTONE_SANCTIONS_MODE=upstream` to go back to buy-and-check
- 4 Dec: validator incident reports (free page, free API, Guard `incidents`, scheduled watch of 252 mainnet validators); touchstone-validators answers from the beacon chain (`beacon-direct`)

## License

MIT, see `LICENSE`.
