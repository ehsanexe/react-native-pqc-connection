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

export type PqcStatus = 'compatible' | 'not-compatible' | 'unknown';

export type UnknownReason =
  | 'not-checked'
  | 'invalid-url'
  | 'insecure-url'
  | 'timeout'
  | 'network-error'
  | 'http-error'
  | 'no-probe-data'
  | 'unrecognized-group';

export interface PqcConnectionInfo {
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

export interface FetchResponseLike {
  ok?: boolean;
  status?: number;
  text(): Promise<string>;
}

export interface FetchInitLike {
  method?: string;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export type FetchLike = (input: string, init?: FetchInitLike) => Promise<FetchResponseLike>;

export interface PqcCheckOptions {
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

export const DEFAULT_PROBE_URL = 'https://www.cloudflare.com/cdn-cgi/trace';
export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_CACHE_TTL_MS = 5 * 60_000;
export const DEFAULT_UNKNOWN_CACHE_TTL_MS = 30_000;

/** Hybrid groups that count as "compatible". Deliberately strict. */
export const COMPATIBLE_KEX_GROUPS: readonly string[] = ['X25519MLKEM768'];

/** Classical groups that count as "not-compatible" when reported by the probe. */
export const CLASSICAL_KEX_GROUPS: readonly string[] = [
  'X25519',
  'X448',
  'P-256',
  'P-384',
  'P-521',
  'SECP256R1',
  'SECP384R1',
  'SECP521R1',
  'PRIME256V1',
];

const COMPATIBLE_SET = new Set(COMPATIBLE_KEX_GROUPS.map(g => g.toUpperCase()));
const CLASSICAL_SET = new Set(CLASSICAL_KEX_GROUPS.map(g => g.toUpperCase()));

/** Parse Cloudflare's `/cdn-cgi/trace` `key=value` lines. */
export function parseTrace(body: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    const i = line.indexOf('=');
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

function classifyInternal(kex?: string | null): { status: PqcStatus; reason?: UnknownReason } {
  if (!kex || !kex.trim()) return { status: 'unknown', reason: 'no-probe-data' };
  const group = kex.trim().toUpperCase();
  if (COMPATIBLE_SET.has(group)) return { status: 'compatible' };
  if (CLASSICAL_SET.has(group)) return { status: 'not-compatible' };
  return { status: 'unknown', reason: 'unrecognized-group' };
}

/** Classify a reported key-exchange group. Unknown groups are never treated as compatible. */
export function classifyKex(kex?: string | null): PqcStatus {
  return classifyInternal(kex).status;
}

type Target =
  | { ok: true; url: string }
  | { ok: false; url: string; reason: 'invalid-url' | 'insecure-url' };

/** Empty input means the default Cloudflare URL; other input must be a complete HTTPS URL. */
function parseUrl(input?: string | null): Target {
  const raw = input == null ? DEFAULT_PROBE_URL : input.trim() || DEFAULT_PROBE_URL;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, url: raw, reason: 'invalid-url' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, url: parsed.toString(), reason: 'insecure-url' };
  }
  return { ok: true, url: parsed.toString() };
}

function unknownInfo(
  url: string,
  reason: UnknownReason,
  extra: Partial<PqcConnectionInfo> = {},
): PqcConnectionInfo {
  return Object.freeze({
    url,
    status: 'unknown' as const,
    kex: null,
    tls: null,
    checkedAt: new Date().toISOString(),
    reason,
    ...extra,
  });
}

/** The state before any check has run. */
export function initialPqcConnection(input?: string | null): PqcConnectionInfo {
  const target = parseUrl(input);
  return Object.freeze({
    url: target.url,
    status: 'unknown' as const,
    kex: null,
    tls: null,
    checkedAt: null,
    reason: target.ok ? ('not-checked' as const) : target.reason,
  });
}

interface CacheEntry {
  info: PqcConnectionInfo;
  expiresAt: number;
}

const cache = new Map<string, CacheEntry>();
const inflight = new Map<string, Promise<PqcConnectionInfo>>();

/** Return a fresh cached result for the URL, or undefined when missing/expired. */
export function getCachedPqcConnection(input?: string | null): PqcConnectionInfo | undefined {
  const target = parseUrl(input);
  if (!target.ok) return undefined;
  const entry = cache.get(target.url);
  if (!entry) return undefined;
  if (entry.expiresAt <= Date.now()) {
    cache.delete(target.url);
    return undefined;
  }
  return entry.info;
}

/** Clear all cached results, or just the given URL's. */
export function clearPqcCache(input?: string): void {
  if (input === undefined) {
    cache.clear();
    return;
  }
  cache.delete(parseUrl(input).url);
}

function storeInCache(url: string, info: PqcConnectionInfo, opts: PqcCheckOptions): void {
  if (opts.noCache) return;
  const ttl = info.status === 'unknown'
    ? (opts.unknownCacheTtlMs ?? DEFAULT_UNKNOWN_CACHE_TTL_MS)
    : (opts.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS);
  if (!(ttl > 0)) return;
  cache.set(url, { info, expiresAt: Date.now() + ttl });
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

async function runProbe(url: string, opts: PqcCheckOptions): Promise<PqcConnectionInfo> {
  const fetchImpl: FetchLike | undefined = opts.fetch ?? (typeof fetch === 'function' ? (fetch as unknown as FetchLike) : undefined);
  if (!fetchImpl) {
    return unknownInfo(url, 'network-error', { error: 'No fetch implementation available' });
  }

  const controller = typeof AbortController !== 'undefined' ? new AbortController() : undefined;
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  if (controller) {
    const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
  }

  try {
    const headers: Record<string, string> = {
      'Cache-Control': 'no-cache',
      ...(opts.headers ?? {}),
    };
    const response = await fetchImpl(url, {
      method: 'GET',
      headers,
      signal: controller?.signal,
    });
    const status = typeof response.status === 'number'
      ? response.status
      : (response.ok === false ? 0 : 200);
    const ok = typeof response.ok === 'boolean' ? response.ok : status >= 200 && status < 300;
    if (!ok) {
      return unknownInfo(url, 'http-error', { httpStatus: status });
    }

    const body = await response.text();
    const parsed = parseTrace(body);
    const kex = parsed.kex && parsed.kex.trim() ? parsed.kex.trim() : null;
    const tls = parsed.tls && parsed.tls.trim() ? parsed.tls.trim() : null;

    if (!kex) {
      return unknownInfo(url, 'no-probe-data', { httpStatus: status, tls });
    }
    const classified = classifyInternal(kex);
    if (classified.status === 'unknown') {
      return unknownInfo(url, classified.reason ?? 'unrecognized-group', {
        httpStatus: status,
        kex,
        tls,
      });
    }
    return Object.freeze({
      url,
      status: classified.status,
      kex,
      tls,
      checkedAt: new Date().toISOString(),
      httpStatus: status,
    });
  } catch (error) {
    const name = error instanceof Error ? error.name : '';
    const message = errorMessage(error);
    const isTimeout = timedOut || name === 'AbortError' || name === 'TimeoutError';
    return unknownInfo(url, isTimeout ? 'timeout' : 'network-error', { error: message });
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Probe a complete HTTPS URL and return its PQC connection type.
 * Omit the URL to probe Cloudflare's trace endpoint.
 * Never rejects: failures resolve to status "unknown" with a reason.
 * Results are cached per URL.
 */
export async function checkPqcConnection(
  input?: string | null,
  options: PqcCheckOptions = {},
): Promise<PqcConnectionInfo> {
  const target = parseUrl(input);
  if (!target.ok) return initialPqcConnection(target.url);

  const url = target.url;

  if (!options.force && !options.noCache) {
    const entry = cache.get(url);
    if (entry) {
      if (entry.expiresAt > Date.now()) return entry.info;
      cache.delete(url);
    }
  }

  if (!options.force) {
    const pending = inflight.get(url);
    if (pending) return pending;
  }

  const promise = runProbe(url, options)
    .catch(error => unknownInfo(url, 'network-error', { error: errorMessage(error) }))
    .then(info => {
      storeInCache(url, info, options);
      return info;
    });

  inflight.set(url, promise);
  try {
    return await promise;
  } finally {
    if (inflight.get(url) === promise) inflight.delete(url);
  }
}
