/**
 * Probe-based detection of the key-exchange group a URL reports for the
 * platform's default fetch/TLS stack.
 *
 * Pass a complete HTTPS URL, or omit it to probe Cloudflare's trace endpoint.
 * The URL must return Cloudflare-trace-style `key=value` lines, including
 * `kex=<negotiated group>` (and optionally `tls=<version>`).
 *
 * Status rules (never guess "compatible"):
 *   - "compatible"     only when the response reports X25519MLKEM768
 *   - "not-compatible" only when the response reports a known classical group
 *   - "unknown"        everything else (timeouts, errors, missing/unrecognized data, bad URL)
 */
type PqcStatus = 'compatible' | 'not-compatible' | 'unknown';
type UnknownReason = 'not-checked' | 'invalid-url' | 'insecure-url' | 'timeout' | 'network-error' | 'http-error' | 'no-probe-data' | 'unrecognized-group';
interface PqcConnectionInfo {
    /** The complete HTTPS URL that was probed (or will be when not checked). */
    readonly url: string;
    readonly status: PqcStatus;
    /** Negotiated key-exchange group reported by the probe, if any. */
    readonly kex: string | null;
    /** TLS version reported by the probe, if any. */
    readonly tls: string | null;
    /** ISO timestamp of the probe attempt; null when no check has run yet. */
    readonly checkedAt: string | null;
    /** Present when status is "unknown". */
    readonly reason?: UnknownReason;
    /** HTTP status of the probe response, when one was received. */
    readonly httpStatus?: number;
    /** Short diagnostic message for failed probes. */
    readonly error?: string;
}
interface FetchResponseLike {
    ok?: boolean;
    status?: number;
    text(): Promise<string>;
}
interface FetchInitLike {
    method?: string;
    headers?: Record<string, string>;
    signal?: AbortSignal;
}
type FetchLike = (input: string, init?: FetchInitLike) => Promise<FetchResponseLike>;
interface PqcCheckOptions {
    /** Probe timeout in milliseconds. Default: 10000. */
    timeoutMs?: number;
    /** Cache lifetime for compatible/not-compatible results. Default: 300000 (5 min). */
    cacheTtlMs?: number;
    /** Cache lifetime for unknown results. Default: 30000 (30 s). */
    unknownCacheTtlMs?: number;
    /** Custom fetch implementation (defaults to globalThis.fetch). */
    fetch?: FetchLike;
    /** Headers sent with every probe request. */
    headers?: Record<string, string>;
    /** Bypass fresh cached results and run a new probe. */
    force?: boolean;
    /** Do not read or write the cache (in-flight dedupe still applies unless force). */
    noCache?: boolean;
}
declare const DEFAULT_PROBE_URL = "https://www.cloudflare.com/cdn-cgi/trace";
declare const DEFAULT_TIMEOUT_MS = 10000;
declare const DEFAULT_CACHE_TTL_MS: number;
declare const DEFAULT_UNKNOWN_CACHE_TTL_MS = 30000;
/** Hybrid groups that count as "compatible". Deliberately strict. */
declare const COMPATIBLE_KEX_GROUPS: readonly string[];
/** Classical groups that count as "not-compatible" when reported by the probe. */
declare const CLASSICAL_KEX_GROUPS: readonly string[];
/** Parse Cloudflare's `/cdn-cgi/trace` `key=value` lines. */
declare function parseTrace(body: string): Record<string, string>;
/** Classify a reported key-exchange group. Unknown groups are never treated as compatible. */
declare function classifyKex(kex?: string | null): PqcStatus;
/** The state before any check has run. */
declare function initialPqcConnection(input?: string | null): PqcConnectionInfo;
/** Return a fresh cached result for the URL, or undefined when missing/expired. */
declare function getCachedPqcConnection(input?: string | null): PqcConnectionInfo | undefined;
/** Clear all cached results, or just the given URL's. */
declare function clearPqcCache(input?: string): void;
/**
 * Probe a complete HTTPS URL and return its PQC connection type.
 * Omit the URL to probe Cloudflare's trace endpoint.
 * Never rejects: failures resolve to status "unknown" with a reason.
 * Results are cached per URL.
 */
declare function checkPqcConnection(input?: string | null, options?: PqcCheckOptions): Promise<PqcConnectionInfo>;

interface UsePqcConnectionOptions extends PqcCheckOptions {
    /** When false, no probe runs and the result stays "unknown" (not-checked). Default: true. */
    enabled?: boolean;
}
interface UsePqcConnectionResult {
    status: PqcStatus;
    /** Full details: url, kex, tls, checkedAt, and the reason/error when unknown. */
    info: PqcConnectionInfo;
    isChecking: boolean;
    /** Bypass the cache and probe again. */
    refresh: () => void;
}
/**
 * React hook returning the PQC connection type reported by a trace URL.
 *
 * The URL must be complete (https://...) and return Cloudflare-trace-style
 * `kex=` lines. When omitted, it defaults to Cloudflare's trace endpoint.
 * Starts as "unknown" (never "compatible") until a probe confirms the group.
 * Results are cached per URL and deduped across components.
 */
declare function usePqcConnection(input?: string | null, options?: UsePqcConnectionOptions): UsePqcConnectionResult;

export { CLASSICAL_KEX_GROUPS, COMPATIBLE_KEX_GROUPS, DEFAULT_CACHE_TTL_MS, DEFAULT_PROBE_URL, DEFAULT_TIMEOUT_MS, DEFAULT_UNKNOWN_CACHE_TTL_MS, type FetchInitLike, type FetchLike, type FetchResponseLike, type PqcCheckOptions, type PqcConnectionInfo, type PqcStatus, type UnknownReason, type UsePqcConnectionOptions, type UsePqcConnectionResult, checkPqcConnection, classifyKex, clearPqcCache, getCachedPqcConnection, initialPqcConnection, parseTrace, usePqcConnection };
