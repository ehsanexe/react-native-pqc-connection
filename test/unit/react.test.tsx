import React from 'react';
import TestRenderer, { act } from 'react-test-renderer';
import {
  DEFAULT_PROBE_URL,
  usePqcConnection,
  type FetchLike,
  type PqcConnectionInfo,
  type UsePqcConnectionOptions,
  type UsePqcConnectionResult,
} from '../../src';
import { clearPqcCache } from '../../src/core';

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

const trace = (kex: string, tls = 'TLSv1.3') => `tls=${tls}\nkex=${kex}\nhttp=http/2\n`;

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

function Harness({ url, options }: { url?: string | null; options?: UsePqcConnectionOptions }) {
  latest = usePqcConnection(url, options);
  return null;
}

async function renderHook(url?: string | null, options?: UsePqcConnectionOptions) {
  let renderer: TestRenderer.ReactTestRenderer | undefined;
  await act(async () => {
    renderer = TestRenderer.create(<Harness url={url} options={options} />);
  });
  return renderer!;
}

beforeEach(() => {
  clearPqcCache();
  latest = undefined;
});

describe('usePqcConnection', () => {
  it('probes Cloudflare by default and starts unknown while checking', async () => {
    const { fetchImpl, resolve } = deferredFetch();
    await renderHook(undefined, { fetch: fetchImpl });

    expect(latest?.status).toBe('unknown');
    expect(latest?.isChecking).toBe(true);
    expect(latest?.info).toMatchObject({
      url: DEFAULT_PROBE_URL,
      reason: 'not-checked',
      checkedAt: null,
    });

    await act(async () => {
      resolve(trace('X25519MLKEM768'));
      await Promise.resolve();
    });

    expect(latest?.status).toBe('compatible');
    expect(latest?.isChecking).toBe(false);
    expect(latest?.info).toMatchObject({ kex: 'X25519MLKEM768', tls: 'TLSv1.3' });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl).toHaveBeenCalledWith(DEFAULT_PROBE_URL, expect.objectContaining({ method: 'GET' }));
  });

  it('probes the complete custom URL it is given', async () => {
    const fetchImpl = jest.fn(async () => response(trace('X25519', 'TLSv1.2'))) as unknown as FetchLike;
    const url = 'https://www.genius.com/cdn-cgi/trace';
    await renderHook(url, { fetch: fetchImpl });
    expect(latest?.status).toBe('not-compatible');
    expect(latest?.info.kex).toBe('X25519');
    expect(latest?.info.tls).toBe('TLSv1.2');
    expect(latest?.info.url).toBe(url);
    expect(fetchImpl).toHaveBeenCalledWith(url, expect.objectContaining({ method: 'GET' }));
  });

  it('stays unknown (never compatible) when the probe fails or has no data', async () => {
    const failing = jest.fn(async () => {
      throw new TypeError('Network request failed');
    }) as unknown as FetchLike;
    await renderHook('https://down.example/cdn-cgi/trace', { fetch: failing });
    expect(latest?.status).toBe('unknown');
    expect(latest?.isChecking).toBe(false);
    expect(latest?.info.reason).toBe('network-error');

    const html = jest.fn(async () => response('<html>nope</html>')) as unknown as FetchLike;
    await renderHook('https://example.com/cdn-cgi/trace', { fetch: html });
    expect(latest?.status).toBe('unknown');
    expect(latest?.info.reason).toBe('no-probe-data');
  });

  it('uses a fresh cached result across components without re-probing', async () => {
    const fetchImpl = jest.fn(async () => response(trace('X25519MLKEM768'))) as unknown as FetchLike;
    const url = 'https://shared.example/cdn-cgi/trace';
    await renderHook(url, { fetch: fetchImpl });
    expect(latest?.status).toBe('compatible');

    await renderHook(url, { fetch: fetchImpl });
    expect(latest?.status).toBe('compatible');
    expect(latest?.isChecking).toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it('recheck bypasses the cache and updates the result', async () => {
    const fetchImpl = jest.fn()
      .mockResolvedValueOnce(response(trace('X25519')))
      .mockResolvedValueOnce(response(trace('X25519MLKEM768'))) as unknown as jest.Mock & FetchLike;
    await renderHook('https://changing.example/cdn-cgi/trace', { fetch: fetchImpl });
    expect(latest?.status).toBe('not-compatible');

    await act(async () => {
      latest?.recheck();
    });
    expect(latest?.status).toBe('compatible');
    expect(latest?.isChecking).toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it('switching URLs shows unknown/not-checked for the new URL and ignores stale results', async () => {
    let resolveA: (body: string) => void = () => {};
    let resolveB: (body: string) => void = () => {};
    const fetchImpl = jest.fn((url: string) => new Promise<{ ok: boolean; status: number; text: () => Promise<string> }>(resolve => {
      if (url.includes('a.example')) resolveA = body => resolve(response(body));
      else resolveB = body => resolve(response(body));
    })) as unknown as jest.Mock & FetchLike;
    const urlA = 'https://a.example/cdn-cgi/trace';
    const urlB = 'https://b.example/cdn-cgi/trace';

    const renderer = await renderHook(urlA, { fetch: fetchImpl });
    expect(latest?.status).toBe('unknown');
    expect(latest?.isChecking).toBe(true);

    await act(async () => {
      renderer.update(<Harness url={urlB} options={{ fetch: fetchImpl }} />);
    });
    expect(latest?.info.url).toBe(urlB);
    expect(latest?.status).toBe('unknown');
    expect(latest?.isChecking).toBe(true);

    await act(async () => {
      resolveA(trace('X25519MLKEM768'));
      await Promise.resolve();
    });
    // A's late result must not overwrite B.
    expect(latest?.info.url).toBe(urlB);
    expect(latest?.status).toBe('unknown');

    await act(async () => {
      resolveB(trace('X25519'));
      await Promise.resolve();
    });
    expect(latest?.info.url).toBe(urlB);
    expect(latest?.status).toBe('not-compatible');
  });

  it('returns unknown and does not probe when disabled or given an invalid URL', async () => {
    const fetchImpl = jest.fn() as unknown as FetchLike;
    await renderHook(undefined, { fetch: fetchImpl, enabled: false });
    expect(latest?.status).toBe('unknown');
    expect(latest?.info.reason).toBe('not-checked');
    expect(latest?.info.url).toBe(DEFAULT_PROBE_URL);
    expect(latest?.isChecking).toBe(false);
    expect(fetchImpl).not.toHaveBeenCalled();

    await renderHook('http://insecure.example/cdn-cgi/trace', { fetch: fetchImpl });
    expect(latest?.status).toBe('unknown');
    expect(latest?.info.reason).toBe('insecure-url');
    expect(fetchImpl).not.toHaveBeenCalled();

    await renderHook('www.cloudflare.com/cdn-cgi/trace', { fetch: fetchImpl });
    expect(latest?.status).toBe('unknown');
    expect(latest?.info.reason).toBe('invalid-url');
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('unmounting before the probe resolves does not update state', async () => {
    const { fetchImpl, resolve } = deferredFetch();
    const url = 'https://slow.example/cdn-cgi/trace';
    const renderer = await renderHook(url, { fetch: fetchImpl });
    const before = (latest?.info as PqcConnectionInfo).url;
    await act(async () => {
      renderer.unmount();
    });
    await act(async () => {
      resolve(trace('X25519MLKEM768'));
      await Promise.resolve();
    });
    expect(before).toBe(url);
  });
});
