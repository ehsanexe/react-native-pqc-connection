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
  DEFAULT_PROBE_URL: () => DEFAULT_PROBE_URL,
  DEFAULT_TIMEOUT_MS: () => DEFAULT_TIMEOUT_MS,
  DEFAULT_UNKNOWN_CACHE_TTL_MS: () => DEFAULT_UNKNOWN_CACHE_TTL_MS,
  checkPqcConnection: () => checkPqcConnection,
  classifyKex: () => classifyKex,
  clearPqcCache: () => clearPqcCache,
  getCachedPqcConnection: () => getCachedPqcConnection,
  initialPqcConnection: () => initialPqcConnection,
  parseTrace: () => parseTrace,
  usePqcConnection: () => usePqcConnection
});
module.exports = __toCommonJS(index_exports);

// src/core.ts
var DEFAULT_PROBE_URL = "https://www.cloudflare.com/cdn-cgi/trace";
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
function parseUrl(input) {
  const raw = input == null ? DEFAULT_PROBE_URL : input.trim() || DEFAULT_PROBE_URL;
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, url: raw, reason: "invalid-url" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, url: parsed.toString(), reason: "insecure-url" };
  }
  return { ok: true, url: parsed.toString() };
}
function unknownInfo(url, reason, extra = {}) {
  return Object.freeze({
    url,
    status: "unknown",
    kex: null,
    tls: null,
    checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
    reason,
    ...extra
  });
}
function initialPqcConnection(input) {
  const target = parseUrl(input);
  return Object.freeze({
    url: target.url,
    status: "unknown",
    kex: null,
    tls: null,
    checkedAt: null,
    reason: target.ok ? "not-checked" : target.reason
  });
}
var cache = /* @__PURE__ */ new Map();
var inflight = /* @__PURE__ */ new Map();
function getCachedPqcConnection(input) {
  const target = parseUrl(input);
  if (!target.ok) return void 0;
  const entry = cache.get(target.url);
  if (!entry) return void 0;
  if (entry.expiresAt <= Date.now()) {
    cache.delete(target.url);
    return void 0;
  }
  return entry.info;
}
function clearPqcCache(input) {
  if (input === void 0) {
    cache.clear();
    return;
  }
  cache.delete(parseUrl(input).url);
}
function storeInCache(url, info, opts) {
  if (opts.noCache) return;
  const ttl = info.status === "unknown" ? opts.unknownCacheTtlMs ?? DEFAULT_UNKNOWN_CACHE_TTL_MS : opts.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  if (!(ttl > 0)) return;
  cache.set(url, { info, expiresAt: Date.now() + ttl });
}
function errorMessage(error) {
  if (error instanceof Error) return error.message;
  return String(error);
}
async function runProbe(url, opts) {
  const fetchImpl = opts.fetch ?? (typeof fetch === "function" ? fetch : void 0);
  if (!fetchImpl) {
    return unknownInfo(url, "network-error", { error: "No fetch implementation available" });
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
      ...opts.headers ?? {}
    };
    const response = await fetchImpl(url, {
      method: "GET",
      headers,
      signal: controller?.signal
    });
    const status = typeof response.status === "number" ? response.status : response.ok === false ? 0 : 200;
    const ok = typeof response.ok === "boolean" ? response.ok : status >= 200 && status < 300;
    if (!ok) {
      return unknownInfo(url, "http-error", { httpStatus: status });
    }
    const body = await response.text();
    const parsed = parseTrace(body);
    const kex = parsed.kex && parsed.kex.trim() ? parsed.kex.trim() : null;
    const tls = parsed.tls && parsed.tls.trim() ? parsed.tls.trim() : null;
    if (!kex) {
      return unknownInfo(url, "no-probe-data", { httpStatus: status, tls });
    }
    const classified = classifyInternal(kex);
    if (classified.status === "unknown") {
      return unknownInfo(url, classified.reason ?? "unrecognized-group", {
        httpStatus: status,
        kex,
        tls
      });
    }
    return Object.freeze({
      url,
      status: classified.status,
      kex,
      tls,
      checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
      httpStatus: status
    });
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    const message = errorMessage(error);
    const isTimeout = timedOut || name === "AbortError" || name === "TimeoutError";
    return unknownInfo(url, isTimeout ? "timeout" : "network-error", { error: message });
  } finally {
    if (timer !== void 0) clearTimeout(timer);
  }
}
async function checkPqcConnection(input, options = {}) {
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
  const promise = runProbe(url, options).catch((error) => unknownInfo(url, "network-error", { error: errorMessage(error) })).then((info) => {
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

// src/react.ts
var import_react = require("react");
function usePqcConnection(input = DEFAULT_PROBE_URL, options = {}) {
  const raw = (input ?? DEFAULT_PROBE_URL).trim() || DEFAULT_PROBE_URL;
  const enabled = options.enabled !== false;
  const optionsRef = (0, import_react.useRef)(options);
  optionsRef.current = options;
  const initial = (0, import_react.useMemo)(() => initialPqcConnection(raw), [raw]);
  const canProbe = enabled && initial.reason !== "invalid-url" && initial.reason !== "insecure-url";
  const key = `${canProbe ? "1" : "0"}|${initial.url}`;
  const [state, setState] = (0, import_react.useState)(() => ({
    key,
    info: initial,
    isChecking: canProbe
  }));
  const [tick, setTick] = (0, import_react.useState)(0);
  const forceNextRef = (0, import_react.useRef)(false);
  let info;
  let isChecking;
  if (state.key === key) {
    info = state.info;
    isChecking = state.isChecking;
  } else if (!canProbe) {
    info = initial;
    isChecking = false;
  } else {
    const cached = getCachedPqcConnection(initial.url);
    info = cached ?? initial;
    isChecking = !cached;
  }
  (0, import_react.useEffect)(() => {
    if (!canProbe) {
      setState({ key, info: initial, isChecking: false });
      return;
    }
    const force = forceNextRef.current;
    forceNextRef.current = false;
    const opts = optionsRef.current;
    if (!force) {
      const cached = getCachedPqcConnection(initial.url);
      if (cached) {
        setState({ key, info: cached, isChecking: false });
        return;
      }
    }
    let active = true;
    setState((prev) => ({
      key,
      info: prev.key === key ? prev.info : initial,
      isChecking: true
    }));
    checkPqcConnection(initial.url, { ...opts, force }).then((result) => {
      if (active) setState({ key, info: result, isChecking: false });
    });
    return () => {
      active = false;
    };
  }, [key, tick, canProbe, initial]);
  const refresh = (0, import_react.useCallback)(() => {
    forceNextRef.current = true;
    setTick((t) => t + 1);
  }, []);
  return { status: info.status, info, isChecking, refresh };
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  CLASSICAL_KEX_GROUPS,
  COMPATIBLE_KEX_GROUPS,
  DEFAULT_CACHE_TTL_MS,
  DEFAULT_PROBE_URL,
  DEFAULT_TIMEOUT_MS,
  DEFAULT_UNKNOWN_CACHE_TTL_MS,
  checkPqcConnection,
  classifyKex,
  clearPqcCache,
  getCachedPqcConnection,
  initialPqcConnection,
  parseTrace,
  usePqcConnection
});
//# sourceMappingURL=index.js.map