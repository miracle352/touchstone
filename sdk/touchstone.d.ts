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
export declare const DEFAULT_BACKEND = "https://backend.telegraphprotocol.com";
export declare const DEFAULT_SITE = "https://touchstone-main.vercel.app";
export declare const SANCTIONS = "SANCTIONS_SCREENING_MATCH_GENERAL";
export declare const VULN = "VULNERABILITY_TRIAGE_GENERAL";
export interface PickCandidate {
    miner: string;
    checked: string;
    accuracy_pct: number;
    wilson_low: number;
    leaderboard_rank: number | null;
}
export interface Pick {
    intent: string;
    covered: boolean;
    leaderboard_rank1: string | null;
    leaderboard_rank1_checked: string | null;
    candidates: PickCandidate[];
    built_utc: string;
    [k: string]: unknown;
}
export interface AskResult<T = unknown> {
    miner: string;
    answer: T;
    receipt: string | null;
    costUsd: number;
    pickedBecause: string;
    tried: {
        miner: string;
        result: string;
    }[];
    raw: unknown;
}
export interface TouchstoneOptions {
    apiKey?: string;
    maxSpendUsd?: number;
    backendUrl?: string;
    siteUrl?: string;
    timeoutMs?: number;
    fetch?: typeof fetch;
}
export declare class TouchstoneError extends Error {
    readonly status?: number | undefined;
    readonly body?: unknown;
    constructor(message: string, status?: number | undefined, body?: unknown);
}
export declare class Touchstone {
    private spent;
    private readonly apiKey?;
    private readonly maxSpendUsd;
    private readonly backendUrl;
    private readonly siteUrl;
    private readonly timeoutMs;
    private readonly f;
    constructor(opts?: TouchstoneOptions);
    /** Test USDC this client has spent so far (from receipts; worst case when a receipt has no amount). */
    get spentUsd(): number;
    intents(): Promise<{
        intent: string;
        pick: string;
        leaderboard_rank1: string;
    }[]>;
    pick(intent: string): Promise<Pick>;
    tryIt(kind: "sanctions" | "cve", q: string): Promise<unknown>;
    /** A sanctions screen that has been checked against the OFAC lists. Throws if it could not be checked. */
    sanctions(name: string): Promise<AskResult<{
        name: string;
        matched: boolean;
        matches: unknown;
        lists: unknown;
        match_score: unknown;
    }>>;
    /** A CVSS v3 base score that has been checked against NVD. Throws if it could not be checked. */
    cve(cveId: string): Promise<AskResult<{
        cvss_base_score: number;
    }>>;
    /**
     * Buys from the miner with the best checked record for this Intent (not the leaderboard's rank 1).
     * On an HTTP error it moves to the next candidate (failed asks are not billed). Intents Touchstone has not
     * checked fall back to Telegraph's own routing, and pickedBecause says so. The answer itself is not re-checked
     * here: for checked answers use sanctions() / cve(), or verify against your own source.
     */
    ask<T = unknown>(intent: string, params: Record<string, unknown>, maxTries?: number): Promise<AskResult<T>>;
    private askMiner;
    private buy;
    private json;
}
export default Touchstone;
