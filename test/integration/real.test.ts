import { execFileSync } from 'node:child_process';
import net from 'node:net';
import {
  checkPqcConnection,
  clearPqcCache,
  resetPqcConfig,
} from '../../src/core';
import {
  createNodeFetch,
  findOpenssl,
  generateCerts,
  startClassicalProbeServer,
  type LocalClassicalServer,
} from '../helpers/classicalServer';

jest.setTimeout(30_000);

beforeEach(() => {
  resetPqcConfig();
  clearPqcCache();
});

describe('real network: public Cloudflare trace', () => {
  it('reports compatible over the hybrid-capable Node fetch stack', async () => {
    const info = await checkPqcConnection('https://www.cloudflare.com/cdn-cgi/trace');
    // The result must never be a guess: compatible requires the server to echo X25519MLKEM768.
    expect(info.status).toBe('compatible');
    expect(info.kex).toBe('X25519MLKEM768');
    expect(info.tls).toBe('TLSv1.3');
    expect(info.source).toBe('https://www.cloudflare.com/cdn-cgi/trace');
    expect(info.checkedAt).toEqual(expect.any(String));
  });

  it('reports unknown for a host without a trace-compatible endpoint', async () => {
    // github.com answers /cdn-cgi/trace with a 404 HTML page, so no kex can be read.
    const info = await checkPqcConnection('https://github.com', { timeoutMs: 15_000 });
    expect(info.status).toBe('unknown');
    expect(['no-probe-data', 'http-error']).toContain(info.reason);
    expect(info.kex).toBeNull();
  });

  it('reports unknown (network-error) for an unreachable local port', async () => {
    const closed = await new Promise<number>(resolve => {
      const srv = net.createServer();
      srv.listen(0, '127.0.0.1', () => {
        const address = srv.address();
        const port = typeof address === 'object' && address ? address.port : 0;
        srv.close(() => resolve(port));
      });
    });
    const info = await checkPqcConnection(`https://127.0.0.1:${closed}`, { timeoutMs: 3000 });
    expect(info.status).toBe('unknown');
    expect(['network-error', 'timeout']).toContain(info.reason);
  });
});

describe('real TLS: local classical-only probe server', () => {
  let server: LocalClassicalServer;

  beforeAll(async () => {
    server = await startClassicalProbeServer();
  });

  afterAll(async () => {
    await server.close();
  });

  it('reports not-compatible after a real X25519-only handshake', async () => {
    const fetchImpl = createNodeFetch({ rejectUnauthorized: false });
    const info = await checkPqcConnection(server.url, { fetch: fetchImpl });
    expect(info).toMatchObject({
      host: `127.0.0.1:${server.port}`,
      status: 'not-compatible',
      kex: 'X25519',
      tls: 'TLSv1.3',
      source: server.traceUrl,
      httpStatus: 200,
    });
  });

  it('server truly refuses a hybrid-only client (it is a classical-only endpoint)', () => {
    const openssl = findOpenssl();
    let failed = false;
    try {
      execFileSync(
        openssl,
        ['s_client', '-connect', `${server.host}:${server.port}`, '-tls1_3', '-groups', 'X25519MLKEM768'],
        { input: '', stdio: ['pipe', 'pipe', 'pipe'], timeout: 5000 },
      );
    } catch {
      failed = true;
    }
    expect(failed).toBe(true);
  });

  it('unknown when the probe endpoint is missing on the host', async () => {
    const fetchImpl = createNodeFetch({ rejectUnauthorized: false });
    const info = await checkPqcConnection(server.url, {
      fetch: fetchImpl,
      probe: { path: '/does-not-exist' },
    });
    expect(info.status).toBe('unknown');
    expect(['http-error', 'no-probe-data']).toContain(info.reason);
  });
});

describe('real TLS: certificate helper', () => {
  it('generates certs that openssl can parse', () => {
    const dir = `${process.env.TMPDIR ?? '/tmp'}/pqc-cert-test-${Date.now()}`;
    const certs = generateCerts(dir);
    const text = execFileSync(findOpenssl(), ['x509', '-in', certs.serverCertPath, '-noout', '-text'], { encoding: 'utf8' });
    expect(text).toContain('DNS:localhost');
    expect(text).toContain('IP Address:10.0.2.2');
  });
});
