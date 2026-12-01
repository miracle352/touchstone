# Touchstone: details

The reference half of the [README](../README.md).

## Run the testbench on your own adapter

```bash
# the foundation model Telegraph's adapters run on (~1.7 GB):
# https://github.com/telegraphprotocol/telegraph-foundation/releases/tag/minicheck-deberta-v3-large-512-v1
export TG_FOUNDATION=/path/to/foundation
python3 bench/testbench.py run --adapter my-adapter.safetensors
```

For each Intent it prints the AUC (chance a right answer outscores a not-right one; 0.5 is a coin flip) and the
pair win rate (on the same question, how often the right answer scores higher), next to the same numbers for
GENERIC, the adapter the network uses today. Pair wins are also split by the kind of not-right answer: wrong,
empty or abstain. Run against GENERIC itself, it reproduces the cached baseline exactly.

## How it works

1. **Buy.** `bench/reality.py buy` asks the top miners (and the rank-1 miner) on each Intent the same fresh
   questions through `POST /engine/ask/{miner}` with the Intent's params, via the capped client in `bench/ask.py`.
2. **Check.** Each answer is labelled against a public source, cached in `results/truth/` so labels can be
   rechecked: NVD for CVSS, the OFAC SDN, alias and consolidated CSVs, DNS over HTTPS, World Bank data,
   Ethereum RPC, the Open-Meteo archive, and OpenAlex and Crossref for papers. Every label keeps its reason.
3. **Compare.** `bench/reality.py report` puts accuracy next to leaderboard rank. `bench/history.py` pulls the
   network's per-epoch scores from the Anjoman explorer API, and `judge/judge.py` runs the network's adapter
   offline on the released foundation, so our grading can be lined up with the network's.
4. **Route.** Touchstone Ask ranks miners by the Wilson lower bound of their checked accuracy, so 8/8 beats 2/2
   and a miner with no evidence never beats one with good evidence. If the pick fails, it tries the next one.
   For an Intent with no evidence, it falls back to rank 1 and says so.

## Reproduce every number

```bash
./reproduce.sh
```

Uses the committed answers, receipts and truth snapshots, and spends nothing. It reruns the tests, labels,
report, Board data, site data and evaluation-material export, plus the grader steps if `TG_FOUNDATION` and the
GENERIC adapter are present. Rebuying answers is separate (`bench/reality.py buy`) because it costs money.

## Evidence

| What | File |
|---|---|
| Every paid ask: miner, Intent, params, HTTP status, cost, escrow receipt | `results/asks.jsonl` |
| Every Touchstone Ask decision: candidates, pick, why, answer, verification, receipt | `results/touchstone_ask.jsonl` |
| Raw answers | `results/calib_answers.jsonl`, `results/reality_answers.jsonl` |
| Labels with reasons | `results/reality_labels.json` |
| Truth-source snapshots | `results/truth/` |
| Per-Intent report | `results/reality_v1.json` |
| Leaderboard snapshot and per-epoch score history | `results/leaderboard_snapshot.json`, `results/history/` |
| Calibration against the network | `results/calibration_vs_history.json` |

Total spent: $4.71 of test USDC across the 467 paid asks in `results/asks.jsonl` (the 250 benchmark answers from 29 Nov, the 73 from the 1 Dec recheck,
about $0.01 each, plus the Touchstone Ask, Guard, SDK and 1 Dec wallet, Solana, validator and wallet-balance runs), plus a few cents of live checks from the try box
and the miner's own upstream buys, which are logged by the miner rather than in that file.

## Troubleshooting

- `503 no_compatible_miner`: the miner can't take that input. Check the Intent's params with
  `python3 ask/touchstone_ask.py intents`, or `GET https://devnode.telegraphprotocol.com/engine/v1/intents/<INTENT>`.
  Not billed.
- `BudgetExceeded`: a cap stopped the ask before it was sent. Raise `--run-cap` or `TELEGRAPH_BUDGET_USD`.
- `HTTP 429` from NVD or Open-Meteo while labelling: the source is rate-limiting. Those answers are left unlabelled
  and picked up on the next run.
- `TG_FOUNDATION` errors: download the four foundation files from the release above and point the variable at
  that folder.

