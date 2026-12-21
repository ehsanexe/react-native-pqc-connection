import {
  checkPqcConnection,
  clearPqcCache,
  resetPqcConfig,
} from '../../src/core';

jest.setTimeout(30_000);

beforeEach(() => {
  resetPqcConfig();
  clearPqcCache();
});

describe('real public endpoints', () => {
  it('reports compatible for a hybrid-capable public host', async () => {
    const info = await checkPqcConnection('https://www.cloudflare.com/cdn-cgi/trace');
    // The result must never be a guess: compatible requires the server to echo X25519MLKEM768.
    expect(info.status).toBe('compatible');
    expect(info.kex).toBe('X25519MLKEM768');
    expect(info.tls).toBe('TLSv1.3');
    expect(info.source).toBe('https://www.cloudflare.com/cdn-cgi/trace');
    expect(info.checkedAt).toEqual(expect.any(String));
  });

  it('reports not-compatible for a public host that serves TLS 1.2 only', async () => {
    // www.genius.com (Cloudflare) refuses TLS 1.3 and negotiates classical X25519,
    // even though Node's fetch stack offers hybrid groups.
    const info = await checkPqcConnection('https://www.genius.com', { timeoutMs: 15_000 });
    expect(info).toMatchObject({
      host: 'www.genius.com',
      status: 'not-compatible',
      kex: 'X25519',
      tls: 'TLSv1.2',
      source: 'https://www.genius.com/cdn-cgi/trace',
      httpStatus: 200,
    });
  });

  it('reports unknown for a host without a trace-compatible endpoint', async () => {
    // github.com answers /cdn-cgi/trace with a 404 HTML page, so no kex can be read.
    const info = await checkPqcConnection('https://github.com', { timeoutMs: 15_000 });
    expect(info.status).toBe('unknown');
    expect(['no-probe-data', 'http-error']).toContain(info.reason);
    expect(info.kex).toBeNull();
  });

  it('reports unknown when the probe path is missing on a public host', async () => {
    const info = await checkPqcConnection('https://www.genius.com', {
      timeoutMs: 15_000,
      probe: { path: `/pqc-probe-missing-${Date.now()}` },
    });
    expect(info.status).toBe('unknown');
    expect(['http-error', 'no-probe-data']).toContain(info.reason);
  });

  it('reports unknown (network-error) for an unreachable endpoint', async () => {
    const info = await checkPqcConnection('https://does-not-exist.invalid', { timeoutMs: 10_000 });
    expect(info.status).toBe('unknown');
    expect(['network-error', 'timeout']).toContain(info.reason);
  });
});
