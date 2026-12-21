import {
  DEFAULT_PROBE_URL,
  checkPqcConnection,
  clearPqcCache,
} from '../../src/core';

jest.setTimeout(30_000);

beforeEach(() => {
  clearPqcCache();
});

describe('real public URLs', () => {
  it('probes Cloudflare by default and reports compatible', async () => {
    const info = await checkPqcConnection();
    // The result must never be a guess: compatible requires the server to echo X25519MLKEM768.
    expect(info.status).toBe('compatible');
    expect(info.kex).toBe('X25519MLKEM768');
    expect(info.tls).toBe('TLSv1.3');
    expect(info.url).toBe(DEFAULT_PROBE_URL);
    expect(info.checkedAt).toEqual(expect.any(String));
  });

  it('reports not-compatible for a public URL that serves TLS 1.2 only', async () => {
    // www.genius.com (Cloudflare) refuses TLS 1.3 and negotiates classical X25519,
    // even though Node's fetch stack offers hybrid groups.
    const url = 'https://www.genius.com/cdn-cgi/trace';
    const info = await checkPqcConnection(url, { timeoutMs: 15_000 });
    expect(info).toMatchObject({
      url,
      status: 'not-compatible',
      kex: 'X25519',
      tls: 'TLSv1.2',
      httpStatus: 200,
    });
  });

  it('reports unknown for a URL that has no trace data', async () => {
    // github.com answers /cdn-cgi/trace with a 404 HTML page, so no kex can be read.
    const info = await checkPqcConnection('https://github.com/cdn-cgi/trace', { timeoutMs: 15_000 });
    expect(info.status).toBe('unknown');
    expect(['no-probe-data', 'http-error']).toContain(info.reason);
    expect(info.kex).toBeNull();
  });

  it('reports unknown when a public URL is missing', async () => {
    const info = await checkPqcConnection(`https://www.genius.com/pqc-probe-missing-${Date.now()}`, {
      timeoutMs: 15_000,
    });
    expect(info.status).toBe('unknown');
    expect(['http-error', 'no-probe-data']).toContain(info.reason);
  });

  it('reports unknown (network-error) for an unreachable endpoint', async () => {
    const info = await checkPqcConnection('https://does-not-exist.invalid/cdn-cgi/trace', { timeoutMs: 10_000 });
    expect(info.status).toBe('unknown');
    expect(['network-error', 'timeout']).toContain(info.reason);
  });
});
