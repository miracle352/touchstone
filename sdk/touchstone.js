/**
 * Touchstone for TypeScript / JavaScript. No dependencies; uses the global fetch (Node 18+, Deno, Bun, browsers).
 *
 * Free, no key:
 *   pick(intent)         which miner has actually been right on this Intent, next to the leaderboard's rank 1
 *   intents()            every Intent Touchstone has checked
 *   tryIt(kind, q)       the public try box: recorded answers, the official source, receipts
 *
 * Paid, with your Anjoman API key (testnet test USDC from https://anjoman.ai/dashboard/faucet, paid from escrow,
 * no wallet and no gas per call):
 *   sanctions(name)      a checked sanctions screen from the touchstone-checked miner ($0.02)
 *   cve(cveId)           a checked CVSS v3 score from the touchstone-checked miner ($0.02)
 *   ask(intent, params)  any Intent: buys from the best-checked miner instead of rank 1, falls back to the next
 *
 * Every paid call is checked against maxSpendUsd before it is sent. Testnet only.
 */
export const DEFAULT_BACKEND = "https://backend.telegraphprotocol.com";
export const DEFAULT_SITE = "https://touchstone-main.vercel.app";
export const SANCTIONS = "SANCTIONS_SCREENING_MATCH_GENERAL";
export const VULN = "VULNERABILITY_TRIAGE_GENERAL";
const WORST_CASE_ASK_USD = 0.02;
export class TouchstoneError extends Error {
    status;
    body;
    constructor(message, status, body) {
        super(message);
        this.status = status;
        this.body = body;
        this.name = "TouchstoneError";
    }
}
export class Touchstone {
    spent = 0;
    apiKey;
    maxSpendUsd;
    backendUrl;
    siteUrl;
    timeoutMs;
    f;
    constructor(opts = {}) {
        this.apiKey = opts.apiKey;
        this.maxSpendUsd = opts.maxSpendUsd ?? 0.1;
        this.backendUrl = (opts.backendUrl ?? DEFAULT_BACKEND).replace(/\/$/, "");
        this.siteUrl = (opts.siteUrl ?? DEFAULT_SITE).replace(/\/$/, "");
        this.timeoutMs = opts.timeoutMs ?? 30_000;
        this.f = opts.fetch ?? globalThis.fetch.bind(globalThis);
    }
    /** Test USDC this client has spent so far (from receipts; worst case when a receipt has no amount). */
    get spentUsd() {
        return Math.round(this.spent * 1e6) / 1e6;
    }
    // ---------------------------------------------------------------- free
    async intents() {
        const body = await this.json("GET", `${this.siteUrl}/api/index.json`);
        return body.intents;
    }
    async pick(intent) {
        return (await this.json("GET", `${this.siteUrl}/api/pick/${encodeURIComponent(intent)}.json`));
    }
    async tryIt(kind, q) {
        return this.json("POST", `${this.siteUrl}/api/try`, { kind, q });
    }
    // ---------------------------------------------------------------- paid, checked by the touchstone-checked miner
    /** A sanctions screen that has been checked against the OFAC lists. Throws if it could not be checked. */
    async sanctions(name) {
        return this.askMiner("touchstone-checked", SANCTIONS, { name }, "checked by the touchstone-checked miner against the OFAC lists");
    }
    /** A CVSS v3 base score that has been checked against NVD. Throws if it could not be checked. */
    async cve(cveId) {
        return this.askMiner("touchstone-checked", VULN, { cve_id: cveId }, "checked by the touchstone-checked miner against NVD");
    }
    // ---------------------------------------------------------------- paid, any Intent
    /**
     * Buys from the miner with the best checked record for this Intent (not the leaderboard's rank 1).
     * On an HTTP error it moves to the next candidate (failed asks are not billed). Intents Touchstone has not
     * checked fall back to Telegraph's own routing, and pickedBecause says so. The answer itself is not re-checked
     * here: for checked answers use sanctions() / cve(), or verify against your own source.
     */
    async ask(intent, params, maxTries = 2) {
        let p = null;
        try {
            p = await this.pick(intent);
        }
        catch {
            p = null;
        }
        const ranked = (p?.candidates ?? []).filter((c) => c.wilson_low > 0).slice(0, maxTries);
        if (!ranked.length) {
            const r = await this.buy("", intent, params);
            return { ...r, pickedBecause: "Intent not checked by Touchstone: routed by Telegraph (rank 1)", tried: [] };
        }
        const tried = [];
        let last;
        for (const c of ranked) {
            try {
                const r = await this.buy(c.miner, intent, params);
                return { ...r, pickedBecause: `best checked accuracy: ${c.checked} (leaderboard rank ${c.leaderboard_rank})`, tried };
            }
            catch (e) {
                if (e instanceof TouchstoneError && e.message.startsWith("spend cap"))
                    throw e;
                tried.push({ miner: c.miner, result: e instanceof Error ? e.message : String(e) });
                last = e;
            }
        }
        throw last instanceof Error ? last : new TouchstoneError("every candidate failed");
    }
    // ---------------------------------------------------------------- plumbing
    async askMiner(miner, intent, params, why) {
        const r = await this.buy(miner, intent, params);
        return { ...r, pickedBecause: why, tried: [] };
    }
    async buy(miner, intent, params) {
        if (!this.apiKey)
            throw new TouchstoneError("paid calls need an Anjoman API key: new Touchstone({ apiKey })");
        if (this.spent + WORST_CASE_ASK_USD > this.maxSpendUsd + 1e-9)
            throw new TouchstoneError(`spend cap reached: $${this.spentUsd} of $${this.maxSpendUsd} (raise maxSpendUsd)`);
        const path = miner ? `/engine/ask/${encodeURIComponent(miner)}` : "/engine/ask";
        const body = (await this.json("POST", this.backendUrl + path, { intent, params }, true));
        const amt = Number(body?.receipt?.amount_uusdc);
        const cost = Number.isFinite(amt) ? amt / 1e6 : Number(body?.result?.cost_usd ?? WORST_CASE_ASK_USD);
        this.spent += cost;
        return {
            miner: miner || String(body?.result?.miner ?? body?.miner ?? "rank 1"),
            answer: body?.result?.result,
            receipt: body?.receipt?.receipt_hash ?? null,
            costUsd: cost,
            raw: body,
        };
    }
    async json(method, url, body, auth = false) {
        const ctl = new AbortController();
        const timer = setTimeout(() => ctl.abort(), this.timeoutMs);
        try {
            const res = await this.f(url, {
                method,
                signal: ctl.signal,
                headers: {
                    "Content-Type": "application/json",
                    ...(auth ? { Authorization: `Bearer ${this.apiKey}` } : {}),
                },
                body: body === undefined ? undefined : JSON.stringify(body),
            });
            const text = await res.text();
            let parsed = null;
            try {
                parsed = text ? JSON.parse(text) : null;
            }
            catch {
                parsed = { raw: text.slice(0, 500) };
            }
            if (!res.ok)
                throw new TouchstoneError(`HTTP ${res.status} from ${new URL(url).pathname}`, res.status, parsed);
            return parsed;
        }
        catch (e) {
            if (e instanceof TouchstoneError)
                throw e;
            throw new TouchstoneError(`request failed: ${e instanceof Error ? e.message : String(e)}`);
        }
        finally {
            clearTimeout(timer);
        }
    }
}
export default Touchstone;
