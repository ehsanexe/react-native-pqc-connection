import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  DEFAULT_PROBE_URL,
  checkPqcConnection,
  getCachedPqcConnection,
  initialPqcConnection,
  type PqcCheckOptions,
  type PqcConnectionInfo,
  type PqcStatus,
} from './core';

export interface UsePqcConnectionOptions extends PqcCheckOptions {
  /** When false, no probe runs and the result stays "unknown" (not-checked). Default: true. */
  enabled?: boolean;
}

export interface UsePqcConnectionResult {
  status: PqcStatus;
  /** Full details: url, kex, tls, checkedAt, and the reason/error when unknown. */
  info: PqcConnectionInfo;
  isChecking: boolean;
  /** Run the probe again, bypassing the cache. */
  recheck: () => void;
}

interface HookState {
  key: string;
  info: PqcConnectionInfo;
  isChecking: boolean;
}

/**
 * React hook returning the PQC connection type reported by a trace URL.
 *
 * The URL must be complete (https://...) and return Cloudflare-trace-style
 * `kex=` lines. When omitted, it defaults to Cloudflare's trace endpoint.
 * Starts as "unknown" (never "compatible") until a probe confirms the group.
 * Results are cached per URL and deduped across components.
 */
export function usePqcConnection(
  input: string | null = DEFAULT_PROBE_URL,
  options: UsePqcConnectionOptions = {},
): UsePqcConnectionResult {
  const raw = (input ?? DEFAULT_PROBE_URL).trim() || DEFAULT_PROBE_URL;
  const enabled = options.enabled !== false;

  const optionsRef = useRef(options);
  optionsRef.current = options;

  const initial = useMemo(() => initialPqcConnection(raw), [raw]);
  const canProbe = enabled && initial.reason !== 'invalid-url' && initial.reason !== 'insecure-url';
  const key = `${canProbe ? '1' : '0'}|${initial.url}`;

  const [state, setState] = useState<HookState>(() => ({
    key,
    info: initial,
    isChecking: canProbe,
  }));
  const [tick, setTick] = useState(0);
  const forceNextRef = useRef(false);

  // When the URL changes, show a fresh cached result immediately if one exists.
  let info: PqcConnectionInfo;
  let isChecking: boolean;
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

  useEffect(() => {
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
    setState(prev => ({
      key,
      info: prev.key === key ? prev.info : initial,
      isChecking: true,
    }));
    checkPqcConnection(initial.url, { ...opts, force }).then(result => {
      if (active) setState({ key, info: result, isChecking: false });
    });

    return () => {
      active = false;
    };
  }, [key, tick, canProbe, initial]);

  const recheck = useCallback(() => {
    forceNextRef.current = true;
    setTick(t => t + 1);
  }, []);

  return { status: info.status, info, isChecking, recheck };
}
