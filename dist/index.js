"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  CLASSICAL_KEX_GROUPS: () => CLASSICAL_KEX_GROUPS,
  COMPATIBLE_KEX_GROUPS: () => COMPATIBLE_KEX_GROUPS,
  DEFAULT_CACHE_TTL_MS: () => DEFAULT_CACHE_TTL_MS,
  DEFAULT_PROBE_PATH: () => DEFAULT_PROBE_PATH,
  DEFAULT_TIMEOUT_MS: () => DEFAULT_TIMEOUT_MS,
  DEFAULT_UNKNOWN_CACHE_TTL_MS: () => DEFAULT_UNKNOWN_CACHE_TTL_MS,
  checkPqcConnection: () => checkPqcConnection,
  classifyKex: () => classifyKex,
  clearPqcCache: () => clearPqcCache,
  configurePqc: () => configurePqc,
  getCachedPqcConnection: () => getCachedPqcConnection,
  initialPqcConnection: () => initialPqcConnection,
  parseTrace: () => parseTrace,
  resetPqcConfig: () => resetPqcConfig,
  resolveHost: () => resolveHost,
  resolveProbeUrl: () => resolveProbeUrl,
  usePqcConnection: () => usePqcConnection
});
module.exports = __toCommonJS(index_exports);

// src/core.ts
var DEFAULT_PROBE_PATH = "/cdn-cgi/trace";
var DEFAULT_TIMEOUT_MS = 1e4;
var DEFAULT_CACHE_TTL_MS = 5 * 6e4;
var DEFAULT_UNKNOWN_CACHE_TTL_MS = 3e4;
var COMPATIBLE_KEX_GROUPS = ["X25519MLKEM768"];
var CLASSICAL_KEX_GROUPS = [
  "X25519",
  "X448",
  "P-256",
  "P-384",
  "P-521",
  "SECP256R1",
  "SECP384R1",
  "SECP521R1",
  "PRIME256V1"
];
var COMPATIBLE_SET = new Set(COMPATIBLE_KEX_GROUPS.map((g) => g.toUpperCase()));
var CLASSICAL_SET = new Set(CLASSICAL_KEX_GROUPS.map((g) => g.toUpperCase()));
var config = {};
function configurePqc(options) {
  config = {
    ...config,
    ...options,
    probe: options.probe ? { ...config.probe, ...options.probe } : config.probe
  };
}
function resetPqcConfig() {
  config = {};
  clearPqcCache();
}
function mergeOptions(options) {
  if (!options) return config;
  return {
    ...config,
    ...options,
    probe: options.probe ? { ...config.probe, ...options.probe } : config.probe
  };
}
function parseTrace(body) {
  const out = {};
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    const i = line.indexOf("=");
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}
function classifyInternal(kex) {
  if (!kex || !kex.trim()) return { status: "unknown", reason: "no-probe-data" };
  const group = kex.trim().toUpperCase();
  if (COMPATIBLE_SET.has(group)) return { status: "compatible" };
  if (CLASSICAL_SET.has(group)) return { status: "not-compatible" };
  return { status: "unknown", reason: "unrecognized-group" };
}
function classifyKex(kex) {
  return classifyInternal(kex).status;
}
function resolveHost(input) {
  const target = parseTarget(input);
  return target.ok ? target.host : null;
}
function parseTarget(input) {
  if (typeof input !== "string") return { ok: false, host: "", reason: "invalid-input" };
  const raw = input.trim();
  if (!raw) return { ok: false, host: "", reason: "invalid-input" };
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  let url;
  try {
    url = new URL(candidate);
  } catch {
    return { ok: false, host: "", reason: "invalid-input" };
  }
  if (!url.host) return { ok: false, host: "", reason: "invalid-input" };
  const host = url.host.toLowerCase();
  if (url.protocol !== "https:") return { ok: false, host, reason: "insecure-url" };
  return { ok: true, host };
}
function resolveProbeUrl(host, probe) {
  const cfg = probe ? { ...config.probe, ...probe } : config.probe ?? {};
  if (cfg.url) return typeof cfg.url === "function" ? cfg.url(host) : cfg.url;
  const path = cfg.path ?? DEFAULT_PROBE_PATH;
  const suffix = path.startsWith("/") ? path : `/${path}`;
  return `https://${host}${suffix}`;
}
function unknownInfo(host, reason, extra = {}) {
  const info = {
    host,
    status: "unknown",
    kex: null,
    tls: null,
    checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
    source: null,
    reason,
    ...extra
  };
  return Object.freeze(info);
}
function initialPqcConnection(input) {
  const target = parseTarget(input);
  if (!target.ok) {
    return Object.freeze({
      host: target.host,
      status: "unknown",
      kex: null,
      tls: null,
      checkedAt: null,
      source: null,
      reason: target.reason
    });
  }
  return Object.freeze({
    host: target.host,
    status: "unknown",
    kex: null,
    tls: null,
    checkedAt: null,
    source: null,
    reason: "not-checked"
  });
}
var cache = /* @__PURE__ */ new Map();
var inflight = /* @__PURE__ */ new Map();
function cacheKeyFor(host, source) {
  return `${host}|${source}`;
}
function getCachedPqcConnection(input, options) {
  const target = parseTarget(input);
  if (!target.ok) return void 0;
  const opts = mergeOptions(options);
  const source = resolveProbeUrl(target.host, opts.probe);
  const entry = cache.get(cacheKeyFor(target.host, source));
  if (!entry) return void 0;
  if (entry.expiresAt <= Date.now()) {
    cache.delete(cacheKeyFor(target.host, source));
    return void 0;
  }
  return entry.info;
}
function clearPqcCache(hostOrUrl) {
  if (hostOrUrl === void 0) {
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
function storeInCache(key, info, opts) {
  if (opts.noCache) return;
  const ttl = info.status === "unknown" ? opts.unknownCacheTtlMs ?? DEFAULT_UNKNOWN_CACHE_TTL_MS : opts.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  if (!(ttl > 0)) return;
  cache.set(key, { info, expiresAt: Date.now() + ttl });
}
function errorMessage(error) {
  if (error instanceof Error) return error.message;
  return String(error);
}
async function runProbe(host, source, opts) {
  const fetchImpl = opts.fetch ?? (typeof fetch === "function" ? fetch : void 0);
  if (!fetchImpl) {
    return unknownInfo(host, "network-error", { source, error: "No fetch implementation available" });
  }
  const controller = typeof AbortController !== "undefined" ? new AbortController() : void 0;
  let timedOut = false;
  let timer;
  if (controller) {
    const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
  }
  try {
    const headers = {
      "Cache-Control": "no-cache",
      ...opts.headers ?? {},
      ...opts.probe?.headers ?? {}
    };
    const response = await fetchImpl(source, {
      method: "GET",
      headers,
      signal: controller?.signal
    });
    const status = typeof response.status === "number" ? response.status : response.ok === false ? 0 : 200;
    const ok = typeof response.ok === "boolean" ? response.ok : status >= 200 && status < 300;
    if (!ok) {
      return unknownInfo(host, "http-error", { source, httpStatus: status });
    }
    const body = await response.text();
    const parser = opts.probe?.parse ?? parseTrace;
    let parsed;
    try {
      parsed = parser(body, { host, url: source, status });
    } catch {
      parsed = null;
    }
    const kex = parsed?.kex != null && String(parsed.kex).trim() ? String(parsed.kex).trim() : null;
    const tls = parsed?.tls != null && String(parsed.tls).trim() ? String(parsed.tls).trim() : null;
    if (!kex) {
      return unknownInfo(host, "no-probe-data", { source, httpStatus: status, tls });
    }
    const classified = classifyInternal(kex);
    if (classified.status === "unknown") {
      return unknownInfo(host, classified.reason ?? "unrecognized-group", {
        source,
        httpStatus: status,
        kex,
        tls
      });
    }
    return Object.freeze({
      host,
      status: classified.status,
      kex,
      tls,
      checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
      source,
      httpStatus: status
    });
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    const message = errorMessage(error);
    const isTimeout = timedOut || name === "AbortError" || name === "TimeoutError";
    return unknownInfo(host, isTimeout ? "timeout" : "network-error", {
      source,
      error: message
    });
  } finally {
    if (timer !== void 0) clearTimeout(timer);
  }
}
async function checkPqcConnection(input, options) {
  const opts = mergeOptions(options);
  const target = parseTarget(input);
  if (!target.ok) {
    const info = {
      host: target.host,
      status: "unknown",
      kex: null,
      tls: null,
      checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
      source: null,
      reason: target.reason
    };
    return Object.freeze(info);
  }
  const host = target.host;
  let source;
  try {
    source = resolveProbeUrl(host, opts.probe);
  } catch (error) {
    return unknownInfo(host, "invalid-input", { error: errorMessage(error) });
  }
  let parsedSource;
  try {
    parsedSource = new URL(source);
  } catch {
    return unknownInfo(host, "invalid-input", { error: `Invalid probe URL: ${source}` });
  }
  if (parsedSource.protocol !== "https:") {
    return unknownInfo(host, "insecure-url", { source: null, error: `Probe URL must use https://: ${source}` });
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
  const promise = runProbe(host, source, opts).catch((error) => unknownInfo(host, "network-error", { source, error: errorMessage(error) })).then((info) => {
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

// src/react.ts
var import_react = require("react");
function usePqcConnection(input, options = {}) {
  const raw = input ?? "";
  const enabled = options.enabled !== false;
  const optionsRef = (0, import_react.useRef)(options);
  optionsRef.current = options;
  const probeUrl = options.probe?.url;
  const probePath = options.probe?.path;
  const probeHeaders = options.probe?.headers;
  const probeConfig = (0, import_react.useMemo)(() => {
    const probe = {};
    if (probeUrl !== void 0) probe.url = probeUrl;
    if (probePath !== void 0) probe.path = probePath;
    if (probeHeaders !== void 0) probe.headers = probeHeaders;
    return probe;
  }, [probeUrl, probePath, probeHeaders]);
  const initial = (0, import_react.useMemo)(() => initialPqcConnection(raw), [raw]);
  const source = initial.host && initial.reason !== "insecure-url" ? safeProbeUrl(initial.host, probeConfig) : null;
  const targetKey = `${enabled ? "1" : "0"}|${raw}|${initial.host}|${source ?? ""}`;
  const [state, setState] = (0, import_react.useState)(() => ({
    key: targetKey,
    info: initial,
    isChecking: enabled && source !== null
  }));
  const [tick, setTick] = (0, import_react.useState)(0);
  const forceNextRef = (0, import_react.useRef)(false);
  const current = state.key === targetKey ? state : null;
  let info;
  let isChecking;
  if (current) {
    info = current.info;
    isChecking = current.isChecking;
  } else if (!enabled || source === null) {
    info = initial;
    isChecking = false;
  } else {
    const cached = getCachedPqcConnection(raw, { probe: probeConfig, headers: options.headers });
    info = cached ?? initial;
    isChecking = !cached;
  }
  (0, import_react.useEffect)(() => {
    if (!enabled || source === null) {
      setState({ key: targetKey, info: initialPqcConnection(raw), isChecking: false });
      return;
    }
    const force = forceNextRef.current;
    forceNextRef.current = false;
    const opts = optionsRef.current;
    const merged = { ...opts, probe: { ...opts.probe, ...probeConfig } };
    if (!force) {
      const cached = getCachedPqcConnection(raw, merged);
      if (cached) {
        setState({ key: targetKey, info: cached, isChecking: false });
        return;
      }
    }
    let active = true;
    setState((prev) => ({
      key: targetKey,
      info: prev.key === targetKey ? prev.info : initialPqcConnection(raw),
      isChecking: true
    }));
    checkPqcConnection(raw, { ...merged, force }).then((result) => {
      if (active) setState({ key: targetKey, info: result, isChecking: false });
    });
    return () => {
      active = false;
    };
  }, [targetKey, tick, enabled, source, raw]);
  const refresh = (0, import_react.useCallback)(() => {
    forceNextRef.current = true;
    setTick((t) => t + 1);
  }, []);
  return { status: info.status, info, isChecking, refresh };
}
function safeProbeUrl(host, probe) {
  try {
    const url = resolveProbeUrl(host, probe);
    return new URL(url).protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  CLASSICAL_KEX_GROUPS,
  COMPATIBLE_KEX_GROUPS,
  DEFAULT_CACHE_TTL_MS,
  DEFAULT_PROBE_PATH,
  DEFAULT_TIMEOUT_MS,
  DEFAULT_UNKNOWN_CACHE_TTL_MS,
  checkPqcConnection,
  classifyKex,
  clearPqcCache,
  configurePqc,
  getCachedPqcConnection,
  initialPqcConnection,
  parseTrace,
  resetPqcConfig,
  resolveHost,
  resolveProbeUrl,
  usePqcConnection
});
//# sourceMappingURL=index.js.map