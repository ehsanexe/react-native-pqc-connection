import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { FetchLike } from '../../src/core';

export function findOpenssl(): string {
  const candidates = [
    process.env.OPENSSL_BIN,
    '/opt/homebrew/opt/openssl@3/bin/openssl',
    '/usr/local/opt/openssl@3/bin/openssl',
    'openssl',
  ].filter((value): value is string => Boolean(value));

  for (const candidate of candidates) {
    try {
      const version = execFileSync(candidate, ['version'], { encoding: 'utf8' }).trim();
      const match = /OpenSSL (\d+)\.(\d+)/.exec(version);
      if (!match) continue;
      const major = Number(match[1]);
      const minor = Number(match[2]);
      if (major > 3 || (major === 3 && minor >= 0) || (major === 1 && minor >= 1)) return candidate;
    } catch {
      // try next candidate
    }
  }
  throw new Error('OpenSSL >= 1.1.1 is required for the classical-only test server');
}

export interface LocalClassicalServer {
  port: number;
  host: string;
  url: string;
  traceUrl: string;
  caPath: string;
  serverCertPath: string;
  serverKeyPath: string;
  close(): Promise<void>;
}

export interface ClassicalServerOptions {
  dir?: string;
  port?: number;
  host?: string;
  kex?: string;
  openssl?: string;
  /** When false, keep generated certificates in `dir`. Default: true (temp dir). */
  cleanup?: boolean;
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const address = srv.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForPort(port: number, host: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const connected = await new Promise<boolean>(resolve => {
      const socket = net.connect({ port, host }, () => {
        socket.end();
        resolve(true);
      });
      socket.once('error', () => resolve(false));
      socket.setTimeout(500, () => {
        socket.destroy();
        resolve(false);
      });
    });
    if (connected) return;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error(`Server on ${host}:${port} did not start within ${timeoutMs}ms`);
}

export interface GeneratedCerts {
  caPath: string;
  serverCertPath: string;
  serverKeyPath: string;
}

/** Generate a local dev CA and a server certificate for localhost, 127.0.0.1 and 10.0.2.2. */
export function generateCerts(dir: string, openssl = findOpenssl(), extraSans: string[] = []): GeneratedCerts {
  fs.mkdirSync(dir, { recursive: true });
  const caKey = path.join(dir, 'ca.key');
  const caPath = path.join(dir, 'ca.pem');
  const serverKey = path.join(dir, 'server.key');
  const serverCsr = path.join(dir, 'server.csr');
  const serverCertPath = path.join(dir, 'server.pem');
  const extPath = path.join(dir, 'server.ext');

  if (fs.existsSync(caPath) && fs.existsSync(serverCertPath) && fs.existsSync(serverKey)) {
    return { caPath, serverCertPath, serverKeyPath: serverKey };
  }

  const run = (args: string[]) => execFileSync(openssl, args, { stdio: 'pipe' });

  run([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-keyout', caKey, '-out', caPath, '-days', '365',
    '-subj', '/CN=PQC Local Test CA',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
  ]);

  run([
    'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-keyout', serverKey, '-out', serverCsr, '-subj', '/CN=localhost',
  ]);

  const sans = ['DNS:localhost', 'IP:127.0.0.1', 'IP:10.0.2.2', ...extraSans];
  fs.writeFileSync(
    extPath,
    [
      'basicConstraints=CA:FALSE',
      'keyUsage=digitalSignature',
      'extendedKeyUsage=serverAuth',
      `subjectAltName=${sans.join(',')}`,
      '',
    ].join('\n'),
  );

  run([
    'x509', '-req', '-in', serverCsr, '-CA', caPath, '-CAkey', caKey, '-CAcreateserial',
    '-out', serverCertPath, '-days', '365', '-extfile', extPath,
  ]);

  return { caPath, serverCertPath, serverKeyPath: serverKey };
}

function traceBody(kex: string): string {
  return [
    'tls=TLSv1.3',
    `kex=${kex}`,
    'http=http/1.1',
    'colo=LOCAL',
    '# local classical-only probe server: hybrid groups are disabled',
    '',
  ].join('\n');
}

/**
 * Start an HTTPS server that only offers classical X25519 (`openssl s_server -groups X25519 -WWW`).
 * It serves a Cloudflare-trace-shaped body at /cdn-cgi/trace reporting the group it actually
 * negotiated (X25519, because no hybrid group is enabled on the server).
 */
export async function startClassicalProbeServer(options: ClassicalServerOptions = {}): Promise<LocalClassicalServer> {
  const dir = options.dir ?? fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-classical-'));
  const openssl = options.openssl ?? findOpenssl();
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? (await freePort());
  const kex = options.kex ?? 'X25519';
  const certs = generateCerts(dir, openssl);

  const wwwDir = path.join(dir, 'www');
  const traceDir = path.join(wwwDir, 'cdn-cgi');
  fs.mkdirSync(traceDir, { recursive: true });
  fs.writeFileSync(path.join(traceDir, 'trace'), traceBody(kex));

  const child: ChildProcess = spawn(
    openssl,
    [
      's_server', '-quiet',
      '-accept', `${host}:${port}`,
      '-cert', certs.serverCertPath,
      '-key', certs.serverKeyPath,
      '-groups', kex,
      '-WWW',
    ],
    { cwd: wwwDir, stdio: 'ignore' },
  );

  let exited: Error | null = null;
  child.once('exit', code => {
    if (code !== null && code !== 0) exited = new Error(`openssl s_server exited with code ${code}`);
  });

  try {
    await waitForPort(port, host);
  } catch (error) {
    child.kill();
    throw exited ?? error;
  }

  return {
    port,
    host,
    url: `https://${host}:${port}`,
    traceUrl: `https://${host}:${port}/cdn-cgi/trace`,
    caPath: certs.caPath,
    serverCertPath: certs.serverCertPath,
    serverKeyPath: certs.serverKeyPath,
    close: async () => {
      await new Promise<void>(resolve => {
        if (child.exitCode !== null) {
          resolve();
          return;
        }
        child.once('exit', () => resolve());
        child.kill();
        setTimeout(() => {
          child.kill('SIGKILL');
          resolve();
        }, 1000);
      });
      if (options.cleanup !== false && !options.dir) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  };
}

export interface NodeFetchOptions {
  rejectUnauthorized?: boolean;
}

/** Minimal fetch built on node:https, so tests can talk to the self-signed local server. */
export function createNodeFetch(options: NodeFetchOptions = {}): FetchLike {
  return (url, init) =>
    new Promise((resolve, reject) => {
      const req = https.request(
        url,
        {
          method: init?.method ?? 'GET',
          headers: init?.headers,
          rejectUnauthorized: options.rejectUnauthorized ?? false,
          signal: init?.signal,
        },
        res => {
          let body = '';
          res.setEncoding('utf8');
          res.on('data', chunk => {
            body += chunk;
          });
          res.on('end', () => {
            const status = res.statusCode ?? 0;
            resolve({
              ok: status >= 200 && status < 300,
              status,
              text: async () => body,
            });
          });
        },
      );
      req.on('error', reject);
      req.end();
    });
}
