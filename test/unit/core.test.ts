import {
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
  resetPqcConfig();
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

describe('resolveHost / resolveProbeUrl', () => {
  it('normalizes bare hosts, URLs, paths and ports', () => {
    expect(resolveHost('www.cloudflare.com')).toBe('www.cloudflare.com');
    expect(resolveHost('https://WWW.Cloudflare.com/cdn-cgi/trace')).toBe('www.cloudflare.com');
    expect(resolveHost('https://www.cloudflare.com:443/x')).toBe('www.cloudflare.com');
    expect(resolveHost('10.0.2.2:8443')).toBe('10.0.2.2:8443');
    expect(resolveHost('https://[::1]:8443/')).toBe('[::1]:8443');
    expect(resolveHost('')).toBeNull();
    expect(resolveHost('not a host')).toBeNull();
    expect(resolveHost('http://example.com')).toBeNull();
  });

  it('builds probe URLs from host, path and url options', () => {
    expect(resolveProbeUrl('www.cloudflare.com')).toBe('https://www.cloudflare.com/cdn-cgi/trace');
    expect(resolveProbeUrl('example.com', { path: '/pqc/group' })).toBe('https://example.com/pqc/group');
    expect(resolveProbeUrl('example.com', { path: 'pqc/group' })).toBe('https://example.com/pqc/group');
    expect(resolveProbeUrl('example.com', { url: 'https://probe.example.net/trace' })).toBe('https://probe.example.net/trace');
    expect(resolveProbeUrl('example.com', { url: host => `https://${host}/custom` })).toBe('https://example.com/custom');
  });
});

describe('initialPqcConnection', () => {
  it('starts unknown and never guesses compatible', () => {
    expect(initialPqcConnection('https://www.cloudflare.com')).toMatchObject({
      host: 'www.cloudflare.com',
      status: 'unknown',
      reason: 'not-checked',
      checkedAt: null,
      kex: null,
    });
    expect(initialPqcConnection('http://example.com')).toMatchObject({ status: 'unknown', reason: 'insecure-url' });
    expect(initialPqcConnection('')).toMatchObject({ status: 'unknown', reason: 'invalid-input' });
  });
});

describe('checkPqcConnection', () => {
  it('reports compatible for a hybrid trace', async () => {
    const fetchImpl = mockFetch(trace('X25519MLKEM768'));
    const info = await checkPqcConnection('https://www.cloudflare.com/some/path', { fetch: fetchImpl });
    expect(info).toMatchObject({
      host: 'www.cloudflare.com',
      status: 'compatible',
      kex: 'X25519MLKEM768',
      tls: 'TLSv1.3',
      source: 'https://www.cloudflare.com/cdn-cgi/trace',
      httpStatus: 200,
    });
    expect(info.checkedAt).toEqual(expect.any(String));
    expect(info.reason).toBeUndefined();
    expect(fetchImpl).toHaveBeenCalledWith(
      'https://www.cloudflare.com/cdn-cgi/trace',
      expect.objectContaining({
        method: 'GET',
        headers: expect.objectContaining({ 'Cache-Control': 'no-cache' }),
      }),
    );
  });

  it('reports not-compatible for a classical trace', async () => {
    const info = await checkPqcConnection('www.cloudflare.com', { fetch: mockFetch(trace('X25519')) });
    expect(info).toMatchObject({ status: 'not-compatible', kex: 'X25519' });
  });

  it('reports unknown (no-probe-data) for non-trace bodies', async () => {
    const html = mockFetch('<!doctype html><html><body>hello</body></html>');
    const htmlInfo = await checkPqcConnection('https://example.com', { fetch: html });
    expect(htmlInfo).toMatchObject({ status: 'unknown', reason: 'no-probe-data', kex: null, source: 'https://example.com/cdn-cgi/trace' });

    const empty = await checkPqcConnection('https://example.com', { fetch: mockFetch('') });
    expect(empty).toMatchObject({ status: 'unknown', reason: 'no-probe-data' });
  });

  it('reports unknown (http-error) for non-2xx probe responses', async () => {
    const info = await checkPqcConnection('https://example.com', {
      fetch: mockFetch(trace('X25519MLKEM768'), 404),
    });
    expect(info).toMatchObject({ status: 'unknown', reason: 'http-error', httpStatus: 404 });
  });

  it('reports unknown (unrecognized-group) for an unknown group and keeps the raw value', async () => {
    const info = await checkPqcConnection('https://example.com', {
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
    const info = await checkPqcConnection('https://unreachable.invalid', { fetch: failing });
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
    const info = await checkPqcConnection('https://slow.example', { fetch: hanging, timeoutMs: 20 });
    expect(info).toMatchObject({ status: 'unknown', reason: 'timeout', source: 'https://slow.example/cdn-cgi/trace' });
  });

  it('rejects non-https input and probe URLs without probing', async () => {
    const fetchImpl = jest.fn() as unknown as FetchLike;
    const insecure = await checkPqcConnection('http://example.com', { fetch: fetchImpl });
    expect(insecure).toMatchObject({ status: 'unknown', reason: 'insecure-url' });

    const insecureProbe = await checkPqcConnection('https://example.com', {
      fetch: fetchImpl,
      probe: { url: 'http://example.com/trace' },
    });
    expect(insecureProbe).toMatchObject({ status: 'unknown', reason: 'insecure-url' });

    const bad = await checkPqcConnection('   ', { fetch: fetchImpl });
    expect(bad).toMatchObject({ status: 'unknown', reason: 'invalid-input' });
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('never rejects even if a custom parser or fetch throws synchronously', async () => {
    const throwsSync = (() => {
      throw new Error('sync blowup');
    }) as unknown as FetchLike;
    const info = await checkPqcConnection('https://example.com', { fetch: throwsSync });
    expect(info).toMatchObject({ status: 'unknown', reason: 'network-error' });

    const badParser = await checkPqcConnection('https://example.com', {
      fetch: mockFetch('{"group":"X25519MLKEM768"}'),
      probe: {
        path: '/pqc',
        parse: () => {
          throw new Error('parser blew up');
        },
      },
    });
    expect(badParser).toMatchObject({ status: 'unknown', reason: 'no-probe-data' });
  });

  it('supports a custom probe path, parser and headers', async () => {
    const fetchImpl = mockFetch(JSON.stringify({ negotiated: 'X25519MLKEM768', version: 'TLSv1.3' }));
    const info = await checkPqcConnection('api.example.com', {
      fetch: fetchImpl,
      probe: {
        path: '/.well-known/pqc',
        headers: { 'X-Probe': '1' },
        parse: body => {
          const data = JSON.parse(body) as { negotiated: string; version: string };
          return { kex: data.negotiated, tls: data.version };
        },
      },
    });
    expect(info).toMatchObject({
      host: 'api.example.com',
      status: 'compatible',
      kex: 'X25519MLKEM768',
      tls: 'TLSv1.3',
      source: 'https://api.example.com/.well-known/pqc',
    });
    expect(fetchImpl).toHaveBeenCalledWith(
      'https://api.example.com/.well-known/pqc',
      expect.objectContaining({ headers: expect.objectContaining({ 'X-Probe': '1' }) }),
    );
  });
});

describe('per-host cache', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('caches per host and reuses the result without re-probing', async () => {
    const fetchImpl = mockFetch(trace('X25519MLKEM768'));
    const first = await checkPqcConnection('https://a.example/one', { fetch: fetchImpl });
    const second = await checkPqcConnection('a.example/another/path', { fetch: fetchImpl });
    expect(second).toBe(first);
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    await checkPqcConnection('https://b.example', { fetch: fetchImpl });
    expect(fetchImpl).toHaveBeenCalledTimes(2);

    expect(getCachedPqcConnection('https://a.example/x', { fetch: fetchImpl })).toBe(first);
  });

  it('honors force and noCache', async () => {
    const fetchImpl = mockFetch(trace('X25519'));
    const first = await checkPqcConnection('https://a.example', { fetch: fetchImpl });
    const forced = await checkPqcConnection('https://a.example', { fetch: fetchImpl, force: true });
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(forced).not.toBe(first);
    expect(forced.status).toBe('not-compatible');

    const noCacheFetch = mockFetch(trace('X25519MLKEM768'));
    const uncached = await checkPqcConnection('https://c.example', { fetch: noCacheFetch, noCache: true });
    expect(uncached.status).toBe('compatible');
    expect(getCachedPqcConnection('https://c.example')).toBeUndefined();
    await checkPqcConnection('https://c.example', { fetch: noCacheFetch, noCache: true });
    expect(noCacheFetch).toHaveBeenCalledTimes(2);
  });

  it('expires determined results after cacheTtlMs and unknown results after unknownCacheTtlMs', async () => {
    let now = 1_000_000;
    jest.spyOn(Date, 'now').mockImplementation(() => now);

    const hybrid = mockFetch(trace('X25519MLKEM768'));
    await checkPqcConnection('https://hybrid.example', { fetch: hybrid, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    now += 999;
    await checkPqcConnection('https://hybrid.example', { fetch: hybrid, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    expect(hybrid).toHaveBeenCalledTimes(1);
    now += 2;
    await checkPqcConnection('https://hybrid.example', { fetch: hybrid, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    expect(hybrid).toHaveBeenCalledTimes(2);

    const bad = mockFetch('nope', 500);
    await checkPqcConnection('https://bad.example', { fetch: bad, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    now += 99;
    await checkPqcConnection('https://bad.example', { fetch: bad, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    expect(bad).toHaveBeenCalledTimes(1);
    now += 2;
    await checkPqcConnection('https://bad.example', { fetch: bad, cacheTtlMs: 1000, unknownCacheTtlMs: 100 });
    expect(bad).toHaveBeenCalledTimes(2);
  });

  it('dedupes concurrent checks for the same host', async () => {
    let resolveFetch: (value: { ok: boolean; status: number; text: () => Promise<string> }) => void = () => {};
    const fetchImpl = jest.fn(
      () => new Promise<{ ok: boolean; status: number; text: () => Promise<string> }>(resolve => {
        resolveFetch = resolve;
      }),
    ) as unknown as jest.Mock & FetchLike;

    const p1 = checkPqcConnection('https://same.example', { fetch: fetchImpl });
    const p2 = checkPqcConnection('same.example/other', { fetch: fetchImpl });
    resolveFetch(jsonResponse(200, trace('X25519MLKEM768')));
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(r1.status).toBe('compatible');
    expect(r1).toBe(r2);
  });

  it('clearPqcCache clears one host or everything', async () => {
    const fetchImpl = mockFetch(trace('X25519'));
    await checkPqcConnection('https://a.example', { fetch: fetchImpl });
    await checkPqcConnection('https://b.example', { fetch: fetchImpl });
    clearPqcCache('a.example');
    expect(getCachedPqcConnection('https://a.example')).toBeUndefined();
    expect(getCachedPqcConnection('https://b.example')).toBeDefined();
    clearPqcCache();
    expect(getCachedPqcConnection('https://b.example')).toBeUndefined();
  });

  it('treats different probe URLs for the same host as separate cache entries', async () => {
    const fetchImpl = mockFetch(trace('X25519MLKEM768'));
    await checkPqcConnection('https://a.example', { fetch: fetchImpl });
    await checkPqcConnection('https://a.example', { fetch: fetchImpl, probe: { path: '/custom-trace' } });
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(getCachedPqcConnection('https://a.example')).toBeDefined();
    expect(getCachedPqcConnection('https://a.example', { probe: { path: '/custom-trace' } })).toBeDefined();
  });
});

describe('configurePqc', () => {
  it('applies global defaults and merges with per-call options', async () => {
    const fetchImpl = mockFetch(JSON.stringify({ group: 'X25519' }));
    configurePqc({
      fetch: fetchImpl,
      headers: { 'X-Global': 'yes' },
      probe: {
        path: '/pqc',
        parse: body => ({ kex: (JSON.parse(body) as { group: string }).group }),
      },
    });
    const info = await checkPqcConnection('https://configured.example');
    expect(info.status).toBe('not-compatible');
    expect(info.source).toBe('https://configured.example/pqc');
    expect(fetchImpl).toHaveBeenCalledWith(
      'https://configured.example/pqc',
      expect.objectContaining({ headers: expect.objectContaining({ 'X-Global': 'yes' }) }),
    );
  });
});
