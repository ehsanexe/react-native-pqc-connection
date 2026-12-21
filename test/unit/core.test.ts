import {
  DEFAULT_PROBE_URL,
  checkPqcConnection,
  classifyKex,
  clearPqcCache,
  getCachedPqcConnection,
  initialPqcConnection,
  parseTrace,
  type FetchLike,
} from '../../src/core';

const trace = (kex: string, tls = 'TLSv1.3') =>
  `fl=123\nh=www.cloudflare.com\nip=203.0.113.9\nts=1\nvisit_scheme=https\ncolo=KHI\nhttp=http/2\nloc=PK\ntls=${tls}\nsni=www.cloudflare.com\nkex=${kex}\n`;

function jsonResponse(status: number, body: string) {
  return { ok: status >= 200 && status < 300, status, text: async () => body };
}

function mockFetch(body: string, status = 200) {
  const fn = jest.fn(async () => jsonResponse(status, body)) as unknown as jest.Mock & FetchLike;
  return fn;
}

beforeEach(() => {
  clearPqcCache();
});

describe('parseTrace', () => {
  it('parses key=value lines and ignores blank or malformed lines', () => {
    const parsed = parseTrace('kex=X25519MLKEM768\ntls=TLSv1.3\n\nbroken=nope\r\nnokey\ncolo=KHI\n');
    expect(parsed).toEqual({ kex: 'X25519MLKEM768', tls: 'TLSv1.3', broken: 'nope', colo: 'KHI' });
  });

  it('returns an empty object for HTML bodies', () => {
    expect(parseTrace('<!doctype html><html><body>Not found</body></html>')).toEqual({});
  });
});

describe('classifyKex', () => {
  it('is compatible only for X25519MLKEM768', () => {
    expect(classifyKex('X25519MLKEM768')).toBe('compatible');
    expect(classifyKex('x25519mlkem768')).toBe('compatible');
    expect(classifyKex('  X25519MLKEM768  ')).toBe('compatible');
  });

  it('is not-compatible for known classical groups', () => {
    for (const group of ['X25519', 'X448', 'P-256', 'P-384', 'P-521', 'secp256r1', 'secp384r1', 'secp521r1', 'prime256v1']) {
      expect(classifyKex(group)).toBe('not-compatible');
    }
  });

  it('is unknown for missing, empty, or unrecognized groups', () => {
    for (const group of [undefined, null, '', '   ', 'PQC', 'X25519MLKEM1024', 'SecP256r1MLKEM768', 'unknown']) {
      expect(classifyKex(group as string | undefined)).toBe('unknown');
    }
  });
});

describe('initialPqcConnection', () => {
  it('defaults to Cloudflare and starts unknown (never compatible)', () => {
    for (const info of [
      initialPqcConnection(),
      initialPqcConnection(null),
      initialPqcConnection(''),
      initialPqcConnection('   '),
    ]) {
      expect(info).toMatchObject({
        url: DEFAULT_PROBE_URL,
        status: 'unknown',
        reason: 'not-checked',
        checkedAt: null,
        kex: null,
        tls: null,
      });
    }
  });

  it('uses a complete URL as-is', () => {
    expect(initialPqcConnection('https://www.genius.com/cdn-cgi/trace')).toMatchObject({
      url: 'https://www.genius.com/cdn-cgi/trace',
      status: 'unknown',
      reason: 'not-checked',
      checkedAt: null,
    });
  });

  it('requires a complete HTTPS URL', () => {
    expect(initialPqcConnection('www.cloudflare.com/cdn-cgi/trace')).toMatchObject({
      status: 'unknown',
      reason: 'invalid-url',
    });
    expect(initialPqcConnection('http://www.cloudflare.com/cdn-cgi/trace')).toMatchObject({
      status: 'unknown',
      reason: 'insecure-url',
    });
  });
});

describe('checkPqcConnection', () => {
  it('probes Cloudflare by default when no URL is passed', async () => {
    const fetchImpl = mockFetch(trace('X25519MLKEM768'));
    const info = await checkPqcConnection(undefined, { fetch: fetchImpl });
    expect(info).toMatchObject({
      url: DEFAULT_PROBE_URL,
      status: 'compatible',
      kex: 'X25519MLKEM768',
      tls: 'TLSv1.3',
      httpStatus: 200,
    });
    expect(info.checkedAt).toEqual(expect.any(String));
    expect(info.reason).toBeUndefined();
    expect(fetchImpl).toHaveBeenCalledWith(
      DEFAULT_PROBE_URL,
      expect.objectContaining({
        method: 'GET',
        headers: expect.objectContaining({ 'Cache-Control': 'no-cache' }),
      }),
    );
  });

  it('probes the complete URL it is given', async () => {
    const fetchImpl = mockFetch(trace('X25519', 'TLSv1.2'));
    const url = 'https://www.genius.com/cdn-cgi/trace';
    const info = await checkPqcConnection(url, { fetch: fetchImpl });
    expect(info).toMatchObject({
      url,
      status: 'not-compatible',
      kex: 'X25519',
      tls: 'TLSv1.2',
      httpStatus: 200,
    });
    expect(fetchImpl).toHaveBeenCalledWith(url, expect.objectContaining({ method: 'GET' }));
  });

  it('reports unknown (no-probe-data) for non-trace bodies', async () => {
    const url = 'https://example.com/cdn-cgi/trace';
    const htmlInfo = await checkPqcConnection(url, {
      fetch: mockFetch('<!doctype html><html><body>hello</body></html>'),
    });
    expect(htmlInfo).toMatchObject({ url, status: 'unknown', reason: 'no-probe-data', kex: null });

    const emptyInfo = await checkPqcConnection(url, { fetch: mockFetch('') });
    expect(emptyInfo).toMatchObject({ url, status: 'unknown', reason: 'no-probe-data' });
  });

  it('reports unknown (http-error) for non-2xx probe responses', async () => {
    const info = await checkPqcConnection('https://example.com/cdn-cgi/trace', {
      fetch: mockFetch(trace('X25519MLKEM768'), 404),
    });
    expect(info).toMatchObject({ status: 'unknown', reason: 'http-error', httpStatus: 404 });
  });

  it('reports unknown (unrecognized-group) for an unknown group and keeps the raw value', async () => {
    const info = await checkPqcConnection('https://example.com/pqc', {
      fetch: mockFetch(trace('SecP256r1MLKEM768')),
    });
    expect(info).toMatchObject({
      status: 'unknown',
      reason: 'unrecognized-group',
      kex: 'SecP256r1MLKEM768',
      tls: 'TLSv1.3',
    });
  });

  it('reports unknown (network-error) when fetch rejects', async () => {
    const failing = jest.fn(async () => {
      throw new TypeError('Network request failed');
    }) as unknown as FetchLike;
    const info = await checkPqcConnection('https://unreachable.example/cdn-cgi/trace', { fetch: failing });
    expect(info).toMatchObject({ status: 'unknown', reason: 'network-error', error: 'Network request failed' });
    expect(info.checkedAt).toEqual(expect.any(String));
  });

  it('reports unknown (timeout) when the probe exceeds timeoutMs', async () => {
    const hanging: FetchLike = (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('Aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });
    const url = 'https://slow.example/cdn-cgi/trace';
    const info = await checkPqcConnection(url, { fetch: hanging, timeoutMs: 20 });
    expect(info).toMatchObject({ url, status: 'unknown', reason: 'timeout' });
  });

  it('rejects non-HTTPS and non-URL input without probing', async () => {
    const fetchImpl = jest.fn() as unknown as FetchLike;

    const insecure = await checkPqcConnection('http://example.com/cdn-cgi/trace', { fetch: fetchImpl });
    expect(insecure).toMatchObject({ status: 'unknown', reason: 'insecure-url' });

    const bareHost = await checkPqcConnection('example.com/cdn-cgi/trace', { fetch: fetchImpl });
    expect(bareHost).toMatchObject({ status: 'unknown', reason: 'invalid-url' });

    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('never rejects even if fetch throws synchronously', async () => {
    const throwsSync = (() => {
      throw new Error('sync blowup');
    }) as unknown as FetchLike;
    const info = await checkPqcConnection('https://example.com/cdn-cgi/trace', { fetch: throwsSync });
    expect(info).toMatchObject({ status: 'unknown', reason: 'network-error' });
  });

  it('sends custom headers to the exact URL', async () => {
    const fetchImpl = mockFetch(trace('X25519MLKEM768'));
    const url = 'https://api.example.com/custom/trace?x=1';
    const info = await checkPqcConnection(url, {
      fetch: fetchImpl,
      headers: { 'X-Probe': '1' },
    });
    expect(info).toMatchObject({ url, status: 'compatible', kex: 'X25519MLKEM768', tls: 'TLSv1.3' });
    expect(fetchImpl).toHaveBeenCalledWith(
      url,
      expect.objectContaining({ headers: expect.objectContaining({ 'X-Probe': '1' }) }),
    );
  });
});

describe('per-URL cache', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('caches per URL and reuses the result without re-probing', async () => {
    const fetchImpl = mockFetch(trace('X25519MLKEM768'));
    const a = 'https://a.example/cdn-cgi/trace';
    const first = await checkPqcConnection(a, { fetch: fetchImpl });
    const second = await checkPqcConnection(a, { fetch: fetchImpl });
    expect(second).toBe(first);
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    await checkPqcConnection('https://b.example/cdn-cgi/trace', { fetch: fetchImpl });
    expect(fetchImpl).toHaveBeenCalledTimes(2);

    expect(getCachedPqcConnection(a)).toBe(first);
  });

  it('honors force and noCache', async () => {
    const url = 'https://a.example/cdn-cgi/trace';
    const fetchImpl = mockFetch(trace('X25519'));
    const first = await checkPqcConnection(url, { fetch: fetchImpl });
    const forced = await checkPqcConnection(url, { fetch: fetchImpl, force: true });
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(forced).not.toBe(first);
    expect(forced.status).toBe('not-compatible');

    const uncachedUrl = 'https://c.example/cdn-cgi/trace';
    const noCacheFetch = mockFetch(trace('X25519MLKEM768'));
    const uncached = await checkPqcConnection(uncachedUrl, { fetch: noCacheFetch, noCache: true });
    expect(uncached.status).toBe('compatible');
    expect(getCachedPqcConnection(uncachedUrl)).toBeUndefined();
    await checkPqcConnection(uncachedUrl, { fetch: noCacheFetch, noCache: true });
    expect(noCacheFetch).toHaveBeenCalledTimes(2);
  });

  it('expires determined results after cacheTtlMs and unknown results after unknownCacheTtlMs', async () => {
    let now = 1_000_000;
    jest.spyOn(Date, 'now').mockImplementation(() => now);

    const hybridUrl = 'https://hybrid.example/cdn-cgi/trace';
    const hybrid = mockFetch(trace('X25519MLKEM768'));
    await checkPqcConnection(hybridUrl, { fetch: hybrid, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    now += 999;
    await checkPqcConnection(hybridUrl, { fetch: hybrid, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    expect(hybrid).toHaveBeenCalledTimes(1);
    now += 2;
    await checkPqcConnection(hybridUrl, { fetch: hybrid, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    expect(hybrid).toHaveBeenCalledTimes(2);

    const badUrl = 'https://bad.example/cdn-cgi/trace';
    const bad = mockFetch('nope', 500);
    await checkPqcConnection(badUrl, { fetch: bad, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    now += 99;
    await checkPqcConnection(badUrl, { fetch: bad, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    expect(bad).toHaveBeenCalledTimes(1);
    now += 2;
    await checkPqcConnection(badUrl, { fetch: bad, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    expect(bad).toHaveBeenCalledTimes(2);
  });

  it('dedupes concurrent checks for the same URL', async () => {
    let resolveFetch: (value: { ok: boolean; status: number; text: () => Promise<string> }) => void = () => {};
    const fetchImpl = jest.fn(
      () => new Promise<{ ok: boolean; status: number; text: () => Promise<string> }>(resolve => {
        resolveFetch = resolve;
      }),
    ) as unknown as jest.Mock & FetchLike;

    const url = 'https://same.example/cdn-cgi/trace';
    const p1 = checkPqcConnection(url, { fetch: fetchImpl });
    const p2 = checkPqcConnection(url, { fetch: fetchImpl });
    resolveFetch(jsonResponse(200, trace('X25519MLKEM768')));
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(r1.status).toBe('compatible');
    expect(r1).toBe(r2);
  });

  it('clearPqcCache clears one URL or everything', async () => {
    const fetchImpl = mockFetch(trace('X25519'));
    const a = 'https://a.example/cdn-cgi/trace';
    const b = 'https://b.example/cdn-cgi/trace';
    await checkPqcConnection(a, { fetch: fetchImpl });
    await checkPqcConnection(b, { fetch: fetchImpl });
    clearPqcCache(a);
    expect(getCachedPqcConnection(a)).toBeUndefined();
    expect(getCachedPqcConnection(b)).toBeDefined();
    clearPqcCache();
    expect(getCachedPqcConnection(b)).toBeUndefined();
  });

  it('treats different URLs for the same host as separate cache entries', async () => {
    const fetchImpl = mockFetch(trace('X25519MLKEM768'));
    const one = 'https://a.example/cdn-cgi/trace';
    const two = 'https://a.example/custom-trace';
    await checkPqcConnection(one, { fetch: fetchImpl });
    await checkPqcConnection(two, { fetch: fetchImpl });
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(getCachedPqcConnection(one)).toBeDefined();
    expect(getCachedPqcConnection(two)).toBeDefined();
  });
});
