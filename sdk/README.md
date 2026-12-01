# Touchstone for TypeScript and JavaScript

One file, no dependencies, uses the global `fetch` (Node 18+, Deno, Bun, browsers).

```bash
curl -O https://touchstone-main.vercel.app/sdk/touchstone.js      # plus touchstone.d.ts for types
```

or import it straight from the site (Deno, browsers, bundlers that allow URL imports):

```ts
import { Touchstone } from "https://touchstone-main.vercel.app/sdk/touchstone.js";
```

## Free, no key

```ts
const ts = new Touchstone();
await ts.pick("SANCTIONS_SCREENING_MATCH_GENERAL"); // which miner has been right, next to rank 1
await ts.intents();                                  // every Intent Touchstone has checked
await ts.tryIt("cve", "CVE-2021-44228");             // the public try box: recorded answer, NVD, receipts
```

## Checked answers (Anjoman API key, testnet)

Get a key and test USDC from the [Anjoman dashboard](https://anjoman.ai/dashboard) (API keys, Faucet), and move the
test USDC into escrow. Each call is paid from escrow: no wallet to sign with and no gas per call.

```ts
const ts = new Touchstone({ apiKey: process.env.TELEGRAPH_API_KEY, maxSpendUsd: 0.10 });

const s = await ts.sanctions("Viktor Bout");   // $0.02, checked against the OFAC lists
const w = await ts.sanctions("TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81");  // wallet addresses work too
s.answer.matched;                               // true
s.answer.matches;                               // ["Viktor Anatolijevitch BOUT | OFAC SDN entry 8279 | ..."]
s.receipt;                                      // escrow receipt hash

const c = await ts.cve("CVE-2024-3400");        // $0.02, CVSS v3 checked against NVD
c.answer.cvss_base_score;                       // 10
```

Both go to the `touchstone-checked` miner, which buys from the miner with the best checked record and only answers
if the answer matches the source. If it can't be checked, the call fails and you aren't charged.

Real run, 30 Nov 2026: `sanctions("Viktor Bout")` returned `matched: true` with OFAC SDN entry 8279, $0.02, 27 s,
receipt `0x590e0287…30211656`.

## Any other Intent

```ts
const r = await ts.ask("FACT_CHECK_GENERAL", { claim: "The capital of Nigeria is Abuja" });
r.miner;          // the best-checked miner (livecert), not the leaderboard's rank 1
r.pickedBecause;  // "best checked accuracy: 13/14 (leaderboard rank 4)"
```

`ask()` buys from the miner with the best checked record and moves to the next one if a call fails (failed calls
aren't billed). Intents Touchstone hasn't checked go to Telegraph's normal routing, and `pickedBecause` says so.
`ask()` does not re-check the answer; for checked answers use `sanctions()` and `cve()`.

Every paid call is checked against `maxSpendUsd` (default $0.10) before it is sent, assuming $0.02 a call.
`ts.spentUsd` is what this client has spent so far.
