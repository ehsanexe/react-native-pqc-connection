import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  checkPqcConnection,
  getCachedPqcConnection,
  initialPqcConnection,
  resolveProbeUrl,
  type PqcCheckOptions,
  type PqcConnectionInfo,
  type PqcProbeConfig,
  type PqcStatus,
} from './core';

export interface UsePqcConnectionOptions extends PqcCheckOptions {
  /** When false, no probe runs and the result stays "unknown" (not-checked). Default: true. */
  enabled?: boolean;
}

export interface UsePqcConnectionResult {
  status: PqcStatus;
  /** Full details: host, kex, tls, checkedAt, source, and the reason when unknown. */
  info: PqcConnectionInfo;
  isChecking: boolean;
  /** Bypass the cache and probe again. */
  refresh: () => void;
}

interface HookState {
  key: string;
  info: PqcConnectionInfo;
  isChecking: boolean;
}

/**
 * React hook returning the PQC connection type for a host.
 *
 * Starts as "unknown" (never "compatible") until a probe confirms the
 * negotiated group. Results are cached per host and deduped across components.
 */
export function usePqcConnection(
  input: string | null | undefined,
  options: UsePqcConnectionOptions = {},
): UsePqcConnectionResult {
  const raw = input ?? '';
  const enabled = options.enabled !== false;

  const optionsRef = useRef(options);
  optionsRef.current = options;

  const probeUrl = options.probe?.url;
  const probePath = options.probe?.path;
  const probeHeaders = options.probe?.headers;

  // Only include defined keys so the global configurePqc() probe config is not overwritten.
  const probeConfig = useMemo(() => {
    const probe: PqcProbeConfig = {};
    if (probeUrl !== undefined) probe.url = probeUrl;
    if (probePath !== undefined) probe.path = probePath;
    if (probeHeaders !== undefined) probe.headers = probeHeaders;
    return probe;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [probeUrl, probePath, probeHeaders]);

  const initial = useMemo(() => initialPqcConnection(raw), [raw]);
  const source = initial.host && initial.reason !== 'insecure-url'
    ? safeProbeUrl(initial.host, probeConfig)
    : null;
  const targetKey = `${enabled ? '1' : '0'}|${raw}|${initial.host}|${source ?? ''}`;

  const [state, setState] = useState<HookState>(() => ({
    key: targetKey,
    info: initial,
    isChecking: enabled && source !== null,
  }));
  const [tick, setTick] = useState(0);
  const forceNextRef = useRef(false);

  // When the target changes, show a fresh cached result immediately if one exists.
  const current = state.key === targetKey ? state : null;
  let info: PqcConnectionInfo;
  let isChecking: boolean;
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

  useEffect(() => {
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
    setState(prev => ({
      key: targetKey,
      info: prev.key === targetKey ? prev.info : initialPqcConnection(raw),
      isChecking: true,
    }));
    checkPqcConnection(raw, { ...merged, force }).then(result => {
      if (active) setState({ key: targetKey, info: result, isChecking: false });
    });

    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetKey, tick, enabled, source, raw]);

  const refresh = useCallback(() => {
    forceNextRef.current = true;
    setTick(t => t + 1);
  }, []);

  return { status: info.status, info, isChecking, refresh };
}

function safeProbeUrl(host: string, probe: PqcProbeConfig): string | null {
  try {
    const url = resolveProbeUrl(host, probe);
    return new URL(url).protocol === 'https:' ? url : null;
  } catch {
    return null;
  }
}
