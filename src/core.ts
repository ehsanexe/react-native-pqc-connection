/**
 * Probe-based detection of the key-exchange group a host negotiates with the
 * platform's default fetch/TLS stack.
 *
 * Status rules (never guess "compatible"):
 *   - "compatible"     only when the probe reports X25519MLKEM768
 *   - "not-compatible" only when the probe reports a known classical group
 *   - "unknown"        everything else (timeouts, errors, missing/unrecognized data, bad input)
 */

export type PqcStatus = 'compatible' | 'not-compatible' | 'unknown';

export type UnknownReason =
  | 'not-checked'
  | 'invalid-input'
  | 'insecure-url'
  | 'timeout'
  | 'network-error'
  | 'http-error'
  | 'no-probe-data'
  | 'unrecognized-group';

export interface PqcConnectionInfo {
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

export interface ProbeInfo {
  kex?: string | null;
  tls?: string | null;
  http?: string | null;
  colo?: string | null;
}

export interface ProbeParserContext {
  host: string;
  url: string;
  status: number;
}

export type ProbeParser = (body: string, context: ProbeParserContext) => ProbeInfo | null | undefined;

export interface PqcProbeConfig {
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

export const DEFAULT_PROBE_PATH = '/cdn-cgi/trace';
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

let config: PqcCheckOptions = {};

/** Set process-wide defaults for all checks and hooks. Merges with previous config. */
export function configurePqc(options: PqcCheckOptions): void {
  config = {
    ...config,
    ...options,
    probe: options.probe ? { ...config.probe, ...options.probe } : config.probe,
  };
}

/** Restore default configuration and drop cache. */
export function resetPqcConfig(): void {
  config = {};
  clearPqcCache();
}

function mergeOptions(options?: PqcCheckOptions): PqcCheckOptions {
  if (!options) return config;
  return {
    ...config,
    ...options,
    probe: options.probe ? { ...config.probe, ...options.probe } : config.probe,
  };
}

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
  | { ok: true; host: string }
  | { ok: false; host: string; reason: 'invalid-input' | 'insecure-url' };

/**
 * Normalize a host or URL to `hostname[:port]`.
 * Returns null for invalid input. Non-https URLs are rejected by the checker.
 */
export function resolveHost(input: string): string | null {
  const target = parseTarget(input);
  return target.ok ? target.host : null;
}

function parseTarget(input: unknown): Target {
  if (typeof input !== 'string') return { ok: false, host: '', reason: 'invalid-input' };
  const raw = input.trim();
  if (!raw) return { ok: false, host: '', reason: 'invalid-input' };
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    return { ok: false, host: '', reason: 'invalid-input' };
  }
  if (!url.host) return { ok: false, host: '', reason: 'invalid-input' };
  const host = url.host.toLowerCase();
  if (url.protocol !== 'https:') return { ok: false, host, reason: 'insecure-url' };
  return { ok: true, host };
}

/** Resolve the probe URL for a host, merging the given probe config over the global default. */
export function resolveProbeUrl(host: string, probe?: PqcProbeConfig): string {
  const cfg: PqcProbeConfig = probe ? { ...config.probe, ...probe } : (config.probe ?? {});
  if (cfg.url) return typeof cfg.url === 'function' ? cfg.url(host) : cfg.url;
  const path = cfg.path ?? DEFAULT_PROBE_PATH;
  const suffix = path.startsWith('/') ? path : `/${path}`;
  return `https://${host}${suffix}`;
}

function unknownInfo(
  host: string,
  reason: UnknownReason,
  extra: Partial<PqcConnectionInfo> = {},
): PqcConnectionInfo {
  const info: PqcConnectionInfo = {
    host,
    status: 'unknown',
    kex: null,
    tls: null,
    checkedAt: new Date().toISOString(),
    source: null,
    reason,
    ...extra,
  };
  return Object.freeze(info);
}

/** The state before any check has run (or when a host was never probed). */
export function initialPqcConnection(input: string): PqcConnectionInfo {
  const target = parseTarget(input);
  if (!target.ok) {
    return Object.freeze({
      host: target.host,
      status: 'unknown' as const,
      kex: null,
      tls: null,
      checkedAt: null,
      source: null,
      reason: target.reason,
    });
  }
  return Object.freeze({
    host: target.host,
    status: 'unknown' as const,
    kex: null,
    tls: null,
    checkedAt: null,
    source: null,
    reason: 'not-checked' as const,
  });
}

interface CacheEntry {
  info: PqcConnectionInfo;
  expiresAt: number;
}

const cache = new Map<string, CacheEntry>();
const inflight = new Map<string, Promise<PqcConnectionInfo>>();

function cacheKeyFor(host: string, source: string): string {
  return `${host}|${source}`;
}

/** Return a fresh cached result for the host, or undefined when missing/expired. */
export function getCachedPqcConnection(input: string, options?: PqcCheckOptions): PqcConnectionInfo | undefined {
  const target = parseTarget(input);
  if (!target.ok) return undefined;
  const opts = mergeOptions(options);
  const source = resolveProbeUrl(target.host, opts.probe);
  const entry = cache.get(cacheKeyFor(target.host, source));
  if (!entry) return undefined;
  if (entry.expiresAt <= Date.now()) {
    cache.delete(cacheKeyFor(target.host, source));
    return undefined;
  }
  return entry.info;
}

/** Clear cached results, optionally only for one host (or URL). */
export function clearPqcCache(hostOrUrl?: string): void {
  if (hostOrUrl === undefined) {
    cache.clear();
    return;
  }
  const target = parseTarget(hostOrUrl);
  const host = target.ok ? target.host : hostOrUrl.trim().toLowerCase();
  const prefix = `${host}|`;
  for (const key of [...cache.keys()]) {
    if (key.startsWith(prefix)) cache.delete(key);
  }
}

function storeInCache(key: string, info: PqcConnectionInfo, opts: PqcCheckOptions): void {
  if (opts.noCache) return;
  const ttl = info.status === 'unknown'
    ? (opts.unknownCacheTtlMs ?? DEFAULT_UNKNOWN_CACHE_TTL_MS)
    : (opts.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS);
  if (!(ttl > 0)) return;
  cache.set(key, { info, expiresAt: Date.now() + ttl });
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

async function runProbe(
  host: string,
  source: string,
  opts: PqcCheckOptions,
): Promise<PqcConnectionInfo> {
  const fetchImpl: FetchLike | undefined = opts.fetch ?? (typeof fetch === 'function' ? (fetch as unknown as FetchLike) : undefined);
  if (!fetchImpl) {
    return unknownInfo(host, 'network-error', { source, error: 'No fetch implementation available' });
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
      ...(opts.probe?.headers ?? {}),
    };
    const response = await fetchImpl(source, {
      method: 'GET',
      headers,
      signal: controller?.signal,
    });
    const status = typeof response.status === 'number'
      ? response.status
      : (response.ok === false ? 0 : 200);
    const ok = typeof response.ok === 'boolean' ? response.ok : status >= 200 && status < 300;
    if (!ok) {
      return unknownInfo(host, 'http-error', { source, httpStatus: status });
    }

    const body = await response.text();
    const parser = opts.probe?.parse ?? parseTrace;
    let parsed: ProbeInfo | null | undefined;
    try {
      parsed = parser(body, { host, url: source, status });
    } catch {
      parsed = null;
    }
    const kex = parsed?.kex != null && String(parsed.kex).trim() ? String(parsed.kex).trim() : null;
    const tls = parsed?.tls != null && String(parsed.tls).trim() ? String(parsed.tls).trim() : null;

    if (!kex) {
      return unknownInfo(host, 'no-probe-data', { source, httpStatus: status, tls });
    }
    const classified = classifyInternal(kex);
    if (classified.status === 'unknown') {
      return unknownInfo(host, classified.reason ?? 'unrecognized-group', {
        source,
        httpStatus: status,
        kex,
        tls,
      });
    }
    return Object.freeze({
      host,
      status: classified.status,
      kex,
      tls,
      checkedAt: new Date().toISOString(),
      source,
      httpStatus: status,
    });
  } catch (error) {
    const name = error instanceof Error ? error.name : '';
    const message = errorMessage(error);
    const isTimeout = timedOut || name === 'AbortError' || name === 'TimeoutError';
    return unknownInfo(host, isTimeout ? 'timeout' : 'network-error', {
      source,
      error: message,
    });
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Probe a host and return its PQC connection type.
 * Never rejects: failures resolve to status "unknown" with a reason.
 * Results are cached per host + probe URL.
 */
export async function checkPqcConnection(
  input: string,
  options?: PqcCheckOptions,
): Promise<PqcConnectionInfo> {
  const opts = mergeOptions(options);
  const target = parseTarget(input);
  if (!target.ok) {
    const info: PqcConnectionInfo = {
      host: target.host,
      status: 'unknown',
      kex: null,
      tls: null,
      checkedAt: new Date().toISOString(),
      source: null,
      reason: target.reason,
    };
    return Object.freeze(info);
  }

  const host = target.host;
  let source: string;
  try {
    source = resolveProbeUrl(host, opts.probe);
  } catch (error) {
    return unknownInfo(host, 'invalid-input', { error: errorMessage(error) });
  }

  let parsedSource: URL;
  try {
    parsedSource = new URL(source);
  } catch {
    return unknownInfo(host, 'invalid-input', { error: `Invalid probe URL: ${source}` });
  }
  if (parsedSource.protocol !== 'https:') {
    return unknownInfo(host, 'insecure-url', { source: null, error: `Probe URL must use https://: ${source}` });
  }

  const key = cacheKeyFor(host, source);

  if (!opts.force && !opts.noCache) {
    const entry = cache.get(key);
    if (entry) {
      if (entry.expiresAt > Date.now()) return entry.info;
      cache.delete(key);
    }
  }

  if (!opts.force) {
    const pending = inflight.get(key);
    if (pending) return pending;
  }

  const promise = runProbe(host, source, opts)
    .catch(error => unknownInfo(host, 'network-error', { source, error: errorMessage(error) }))
    .then(info => {
      storeInCache(key, info, opts);
      return info;
    });

  inflight.set(key, promise);
  try {
    return await promise;
  } finally {
    if (inflight.get(key) === promise) inflight.delete(key);
  }
}
