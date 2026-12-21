export {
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
} from './core';

export type {
  FetchInitLike,
  FetchLike,
  FetchResponseLike,
  PqcCheckOptions,
  PqcConnectionInfo,
  PqcProbeConfig,
  PqcStatus,
  ProbeInfo,
  ProbeParser,
  ProbeParserContext,
  UnknownReason,
} from './core';

export { usePqcConnection } from './react';
export type { UsePqcConnectionOptions, UsePqcConnectionResult } from './react';
