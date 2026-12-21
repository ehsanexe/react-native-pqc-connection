/**
 * Probe-based detection of the key-exchange group a host negotiates with the
 * platform's default fetch/TLS stack.
 *
 * Status rules (never guess "compatible"):
 *   - "compatible"     only when the probe reports X25519MLKEM768
 *   - "not-compatible" only when the probe reports a known classical group
 *   - "unknown"        everything else (timeouts, errors, missing/unrecognized data, bad input)
 */
type PqcStatus = 'compatible' | 'not-compatible' | 'unknown';
type UnknownReason = 'not-checked' | 'invalid-input' | 'insecure-url' | 'timeout' | 'network-error' | 'http-error' | 'no-probe-data' | 'unrecognized-group';
interface PqcConnectionInfo {
    /** Normalized host (hostname, plus port when non-default). */
    readonly host: string;
    readonly status: PqcStatus;
    /** Negotiated key-exchange group reported by the probe, if any. */
    readonly kex: string | null;
    /** TLS version reported by the probe, if any. */
    readonly tls: string | null;
    /** ISO timestamp of the probe attempt; null when no check has run yet. */
    readonly checkedAt: string | null;
    /** Probe URL that produced this result; null when nothing was probed. */
    readonly source: string | null;
    /** Present when status is "unknown". */
    readonly reason?: UnknownReason;
    /** HTTP status of the probe response, when one was received. */
    readonly httpStatus?: number;
    /** Short diagnostic message for failed probes. */
    readonly error?: string;
}
interface ProbeInfo {
    kex?: string | null;
    tls?: string | null;
    http?: string | null;
    colo?: string | null;
}
interface ProbeParserContext {
    host: string;
    url: string;
    status: number;
}
type ProbeParser = (body: string, context: ProbeParserContext) => ProbeInfo | null | undefined;
interface PqcProbeConfig {
    /**
     * Custom probe URL. A string is used as-is; a function receives the
     * normalized host and returns the URL to probe. When omitted, the probe
     * URL is `https://<host><path>`.
     */
    url?: string | ((host: string) => string);
    /** Same-origin probe path. Default: "/cdn-cgi/trace". */
    path?: string;
    /** Parser for the probe response body. Default: Cloudflare trace (`key=value` lines). */
    parse?: ProbeParser;
    /** Extra headers to send with the probe request. */
    headers?: Record<string, string>;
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
    probe?: PqcProbeConfig;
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
declare const DEFAULT_PROBE_PATH = "/cdn-cgi/trace";
declare const DEFAULT_TIMEOUT_MS = 10000;
declare const DEFAULT_CACHE_TTL_MS: number;
declare const DEFAULT_UNKNOWN_CACHE_TTL_MS = 30000;
/** Hybrid groups that count as "compatible". Deliberately strict. */
declare const COMPATIBLE_KEX_GROUPS: readonly string[];
/** Classical groups that count as "not-compatible" when reported by the probe. */
declare const CLASSICAL_KEX_GROUPS: readonly string[];
/** Set process-wide defaults for all checks and hooks. Merges with previous config. */
declare function configurePqc(options: PqcCheckOptions): void;
/** Restore default configuration and drop cache. */
declare function resetPqcConfig(): void;
/** Parse Cloudflare's `/cdn-cgi/trace` `key=value` lines. */
declare function parseTrace(body: string): Record<string, string>;
/** Classify a reported key-exchange group. Unknown groups are never treated as compatible. */
declare function classifyKex(kex?: string | null): PqcStatus;
/**
 * Normalize a host or URL to `hostname[:port]`.
 * Returns null for invalid input. Non-https URLs are rejected by the checker.
 */
declare function resolveHost(input: string): string | null;
/** Resolve the probe URL for a host, merging the given probe config over the global default. */
declare function resolveProbeUrl(host: string, probe?: PqcProbeConfig): string;
/** The state before any check has run (or when a host was never probed). */
declare function initialPqcConnection(input: string): PqcConnectionInfo;
/** Return a fresh cached result for the host, or undefined when missing/expired. */
declare function getCachedPqcConnection(input: string, options?: PqcCheckOptions): PqcConnectionInfo | undefined;
/** Clear cached results, optionally only for one host (or URL). */
declare function clearPqcCache(hostOrUrl?: string): void;
/**
 * Probe a host and return its PQC connection type.
 * Never rejects: failures resolve to status "unknown" with a reason.
 * Results are cached per host + probe URL.
 */
declare function checkPqcConnection(input: string, options?: PqcCheckOptions): Promise<PqcConnectionInfo>;

interface UsePqcConnectionOptions extends PqcCheckOptions {
    /** When false, no probe runs and the result stays "unknown" (not-checked). Default: true. */
    enabled?: boolean;
}
interface UsePqcConnectionResult {
    status: PqcStatus;
    /** Full details: host, kex, tls, checkedAt, source, and the reason when unknown. */
    info: PqcConnectionInfo;
    isChecking: boolean;
    /** Bypass the cache and probe again. */
    refresh: () => void;
}
/**
 * React hook returning the PQC connection type for a host.
 *
 * Starts as "unknown" (never "compatible") until a probe confirms the
 * negotiated group. Results are cached per host and deduped across components.
 */
declare function usePqcConnection(input: string | null | undefined, options?: UsePqcConnectionOptions): UsePqcConnectionResult;

export { CLASSICAL_KEX_GROUPS, COMPATIBLE_KEX_GROUPS, DEFAULT_CACHE_TTL_MS, DEFAULT_PROBE_PATH, DEFAULT_TIMEOUT_MS, DEFAULT_UNKNOWN_CACHE_TTL_MS, type FetchInitLike, type FetchLike, type FetchResponseLike, type PqcCheckOptions, type PqcConnectionInfo, type PqcProbeConfig, type PqcStatus, type ProbeInfo, type ProbeParser, type ProbeParserContext, type UnknownReason, type UsePqcConnectionOptions, type UsePqcConnectionResult, checkPqcConnection, classifyKex, clearPqcCache, configurePqc, getCachedPqcConnection, initialPqcConnection, parseTrace, resetPqcConfig, resolveHost, resolveProbeUrl, usePqcConnection };
