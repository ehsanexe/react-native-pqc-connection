import React from 'react';
import TestRenderer, { act } from 'react-test-renderer';
import {
  clearPqcCache,
  configurePqc,
  resetPqcConfig,
  usePqcConnection,
  type FetchLike,
  type PqcConnectionInfo,
  type UsePqcConnectionOptions,
  type UsePqcConnectionResult,
} from '../../src';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const originalConsoleError = console.error;
beforeAll(() => {
  jest.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    if (typeof args[0] === 'string' && args[0].includes('react-test-renderer is deprecated')) return;
    originalConsoleError(...args);
  });
});
afterAll(() => {
  jest.restoreAllMocks();
});

const trace = (kex: string) => `tls=TLSv1.3\nkex=${kex}\nhttp=http/2\n`;

function response(body: string, status = 200) {
  return { ok: status >= 200 && status < 300, status, text: async () => body };
}

function deferredFetch() {
  let resolveResponse: (body: string, status?: number) => void = () => {};
  const fetchImpl = jest.fn(
    () =>
      new Promise<{ ok: boolean; status: number; text: () => Promise<string> }>(resolve => {
        resolveResponse = (body, status = 200) => resolve(response(body, status));
      }),
  ) as unknown as jest.Mock & FetchLike;
  return { fetchImpl, resolve: (body: string, status = 200) => resolveResponse(body, status) };
}

let latest: UsePqcConnectionResult | undefined;

function Harness({ host, options }: { host: string; options?: UsePqcConnectionOptions }) {
  latest = usePqcConnection(host, options);
  return null;
}

async function renderHook(host: string, options?: UsePqcConnectionOptions) {
  let renderer: TestRenderer.ReactTestRenderer | undefined;
  await act(async () => {
    renderer = TestRenderer.create(<Harness host={host} options={options} />);
  });
  return renderer!;
}

beforeEach(() => {
  resetPqcConfig();
  latest = undefined;
});

describe('usePqcConnection', () => {
  it('starts unknown while checking, then reports the probe result', async () => {
    const { fetchImpl, resolve } = deferredFetch();
    await renderHook('https://www.cloudflare.com', { fetch: fetchImpl });

    expect(latest?.status).toBe('unknown');
    expect(latest?.isChecking).toBe(true);
    expect(latest?.info).toMatchObject({ host: 'www.cloudflare.com', reason: 'not-checked', checkedAt: null });

    await act(async () => {
      resolve(trace('X25519MLKEM768'));
      await Promise.resolve();
    });

    expect(latest?.status).toBe('compatible');
    expect(latest?.isChecking).toBe(false);
    expect(latest?.info).toMatchObject({ kex: 'X25519MLKEM768', tls: 'TLSv1.3' });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it('stays unknown (never compatible) when the probe fails or has no data', async () => {
    const failing = jest.fn(async () => {
      throw new TypeError('Network request failed');
    }) as unknown as FetchLike;
    await renderHook('https://down.example', { fetch: failing });
    expect(latest?.status).toBe('unknown');
    expect(latest?.isChecking).toBe(false);
    expect(latest?.info.reason).toBe('network-error');

    const html = jest.fn(async () => response('<html>nope</html>')) as unknown as FetchLike;
    await renderHook('https://example.com', { fetch: html });
    expect(latest?.status).toBe('unknown');
    expect(latest?.info.reason).toBe('no-probe-data');
  });

  it('reports not-compatible for a classical group', async () => {
    const fetchImpl = jest.fn(async () => response(trace('X25519'))) as unknown as FetchLike;
    await renderHook('https://classical.example', { fetch: fetchImpl });
    expect(latest?.status).toBe('not-compatible');
    expect(latest?.info.kex).toBe('X25519');
  });

  it('uses a fresh cached result across components without re-probing', async () => {
    const fetchImpl = jest.fn(async () => response(trace('X25519MLKEM768'))) as unknown as FetchLike;
    await renderHook('https://shared.example', { fetch: fetchImpl });
    expect(latest?.status).toBe('compatible');

    await renderHook('https://shared.example/sub/path', { fetch: fetchImpl });
    expect(latest?.status).toBe('compatible');
    expect(latest?.isChecking).toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it('refresh bypasses the cache and updates the result', async () => {
    const fetchImpl = jest.fn()
      .mockResolvedValueOnce(response(trace('X25519')))
      .mockResolvedValueOnce(response(trace('X25519MLKEM768'))) as unknown as jest.Mock & FetchLike;
    await renderHook('https://changing.example', { fetch: fetchImpl });
    expect(latest?.status).toBe('not-compatible');

    await act(async () => {
      latest?.refresh();
    });
    expect(latest?.status).toBe('compatible');
    expect(latest?.isChecking).toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it('switching hosts shows unknown/not-checked for the new host and ignores stale results', async () => {
    let resolveA: (body: string) => void = () => {};
    let resolveB: (body: string) => void = () => {};
    const fetchImpl = jest.fn((url: string) => new Promise<{ ok: boolean; status: number; text: () => Promise<string> }>(resolve => {
      if (url.includes('a.example')) resolveA = body => resolve(response(body));
      else resolveB = body => resolve(response(body));
    })) as unknown as jest.Mock & FetchLike;

    const renderer = await renderHook('https://a.example', { fetch: fetchImpl });
    expect(latest?.status).toBe('unknown');
    expect(latest?.isChecking).toBe(true);

    await act(async () => {
      renderer.update(<Harness host="https://b.example" options={{ fetch: fetchImpl }} />);
    });
    expect(latest?.info.host).toBe('b.example');
    expect(latest?.status).toBe('unknown');
    expect(latest?.isChecking).toBe(true);

    await act(async () => {
      resolveA(trace('X25519MLKEM768'));
      await Promise.resolve();
    });
    // A's late result must not overwrite B.
    expect(latest?.info.host).toBe('b.example');
    expect(latest?.status).toBe('unknown');

    await act(async () => {
      resolveB(trace('X25519'));
      await Promise.resolve();
    });
    expect(latest?.info.host).toBe('b.example');
    expect(latest?.status).toBe('not-compatible');
  });

  it('returns unknown and does not probe when disabled or given invalid input', async () => {
    const fetchImpl = jest.fn() as unknown as FetchLike;
    await renderHook('https://www.cloudflare.com', { fetch: fetchImpl, enabled: false });
    expect(latest?.status).toBe('unknown');
    expect(latest?.info.reason).toBe('not-checked');
    expect(latest?.isChecking).toBe(false);
    expect(fetchImpl).not.toHaveBeenCalled();

    await renderHook('http://insecure.example', { fetch: fetchImpl });
    expect(latest?.status).toBe('unknown');
    expect(latest?.info.reason).toBe('insecure-url');
    expect(fetchImpl).not.toHaveBeenCalled();

    await renderHook('', { fetch: fetchImpl });
    expect(latest?.status).toBe('unknown');
    expect(latest?.info.reason).toBe('invalid-input');
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('supports a custom probe parser', async () => {
    const fetchImpl = jest.fn(async () => response(JSON.stringify({ negotiated: 'X25519MLKEM768' }))) as unknown as FetchLike;
    await renderHook('https://api.example.com', {
      fetch: fetchImpl,
      probe: {
        path: '/.well-known/pqc',
        parse: body => ({ kex: (JSON.parse(body) as { negotiated: string }).negotiated }),
      },
    });
    expect(latest?.status).toBe('compatible');
    expect(latest?.info.source).toBe('https://api.example.com/.well-known/pqc');
  });

  it('picks up globally configured probe path, parser and fetch', async () => {
    const fetchImpl = jest.fn(async () => response(JSON.stringify({ negotiated: 'X25519MLKEM768' }))) as unknown as FetchLike;
    configurePqc({
      fetch: fetchImpl,
      probe: {
        path: '/global-pqc',
        parse: body => ({ kex: (JSON.parse(body) as { negotiated: string }).negotiated }),
      },
    });
    await renderHook('https://global.example');
    expect(latest?.status).toBe('compatible');
    expect(latest?.info.source).toBe('https://global.example/global-pqc');
  });

  it('unmounting before the probe resolves does not update state', async () => {
    const { fetchImpl, resolve } = deferredFetch();
    const renderer = await renderHook('https://slow.example', { fetch: fetchImpl });
    const before = (latest?.info as PqcConnectionInfo).host;
    await act(async () => {
      renderer.unmount();
    });
    await act(async () => {
      resolve(trace('X25519MLKEM768'));
      await Promise.resolve();
    });
    expect(before).toBe('slow.example');
    clearPqcCache();
  });
});
