#!/usr/bin/env node
/**
 * Classical-only probe server for demos and manual testing.
 *
 * Runs `openssl s_server` restricted to the classical X25519 group (hybrid ML-KEM
 * groups disabled) and serves a Cloudflare-trace-shaped response at
 * /cdn-cgi/trace that reports kex=X25519. A client that supports hybrid key
 * exchange will therefore genuinely fall back to classical X25519 here.
 *
 * Usage:
 *   node examples/classical-probe-server/start.mjs [--port 8443] [--host 0.0.0.0]
 *
 * Android emulator reaches the host machine at 10.0.2.2:
 *   probe URL: https://10.0.2.2:8443/cdn-cgi/trace
 *   trust:     copy certs/ca.pem into the app's debug resources (see README)
 * iOS simulator reaches the host machine at localhost:
 *   trust:     xcrun simctl keychain booted add-root-cert certs/ca.pem
 */
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const certsDir = path.join(here, 'certs');
const wwwDir = path.join(here, '.www');

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--port' || key === '--host') args[key.slice(2)] = argv[++i];
  }
  return args;
}

function findOpenssl() {
  const candidates = [
    process.env.OPENSSL_BIN,
    '/opt/homebrew/opt/openssl@3/bin/openssl',
    '/usr/local/opt/openssl@3/bin/openssl',
    'openssl',
  ].filter(Boolean);
  for (const candidate of candidates) {
    try {
      const version = execFileSync(candidate, ['version'], { encoding: 'utf8' }).trim();
      const match = /OpenSSL (\d+)\.(\d+)/.exec(version);
      if (!match) continue;
      const major = Number(match[1]);
      const minor = Number(match[2]);
      if (major > 3 || (major === 3 && minor >= 0) || (major === 1 && minor >= 1)) {
        return { bin: candidate, version };
      }
    } catch {
      // try next
    }
  }
  throw new Error('OpenSSL >= 1.1.1 was not found (set OPENSSL_BIN to override)');
}

function generateCerts(openssl) {
  const caKey = path.join(certsDir, 'ca.key');
  const caPem = path.join(certsDir, 'ca.pem');
  const serverKey = path.join(certsDir, 'server.key');
  const serverCsr = path.join(certsDir, 'server.csr');
  const serverPem = path.join(certsDir, 'server.pem');
  const ext = path.join(certsDir, 'server.ext');

  if (fs.existsSync(caPem) && fs.existsSync(serverPem) && fs.existsSync(serverKey)) {
    return { caPem, serverPem, serverKey };
  }

  fs.mkdirSync(certsDir, { recursive: true });
  const run = args => execFileSync(openssl, args, { stdio: 'pipe' });

  run([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-keyout', caKey, '-out', caPem, '-days', '365',
    '-subj', '/CN=PQC Local Probe CA',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
  ]);
  run([
    'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-keyout', serverKey, '-out', serverCsr, '-subj', '/CN=PQC Classical Probe',
  ]);
  fs.writeFileSync(
    ext,
    [
      'basicConstraints=CA:FALSE',
      'keyUsage=digitalSignature',
      'extendedKeyUsage=serverAuth',
      'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:10.0.2.2',
      '',
    ].join('\n'),
  );
  run([
    'x509', '-req', '-in', serverCsr, '-CA', caPem, '-CAkey', caKey, '-CAcreateserial',
    '-out', serverPem, '-days', '365', '-extfile', ext,
  ]);
  return { caPem, serverPem, serverKey };
}

const args = parseArgs(process.argv.slice(2));
const host = args.host ?? '0.0.0.0';
const port = Number(args.port ?? process.env.PORT ?? 8443);

const { bin: openssl, version } = findOpenssl();
const { caPem, serverPem, serverKey } = generateCerts(openssl);

fs.mkdirSync(path.join(wwwDir, 'cdn-cgi'), { recursive: true });
fs.writeFileSync(
  path.join(wwwDir, 'cdn-cgi', 'trace'),
  ['tls=TLSv1.3', 'kex=X25519', 'http=http/1.1', 'colo=LOCAL', ''].join('\n'),
);

console.log(`Using ${version} (${openssl})`);
console.log(`Trust anchor: ${caPem}`);
console.log(`Starting classical-only probe server (groups: X25519, hybrid disabled) on https://${host}:${port}`);
console.log(`Probe URL from Android emulator: https://10.0.2.2:${port}/cdn-cgi/trace`);
console.log(`Probe URL from iOS simulator:    https://localhost:${port}/cdn-cgi/trace`);
if (host === '0.0.0.0' || host === '127.0.0.1' || host === '10.0.2.2') {
  console.log('');
} else {
  console.log('NOTE: the generated certificate only covers localhost, 127.0.0.1 and 10.0.2.2.');
}

const child = spawn(
  openssl,
  [
    's_server', '-quiet', '-tls1_3',
    '-accept', `${host}:${port}`,
    '-cert', serverPem,
    '-key', serverKey,
    '-groups', 'X25519',
    '-WWW',
  ],
  { cwd: wwwDir, stdio: 'inherit' },
);

child.on('exit', code => process.exit(code ?? 0));
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    child.kill(signal);
  });
}
