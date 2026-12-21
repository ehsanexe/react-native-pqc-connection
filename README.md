# react-native-pqc-connection

Tell a React Native app whether a host negotiates **hybrid post-quantum key exchange** (`X25519MLKEM768`), fell back to **classical** key exchange, or **couldn't be determined** — per host, as a hook or an async function.

```ts
import { usePqcConnection } from 'react-native-pqc-connection';

const { status, info, isChecking, refresh } = usePqcConnection('https://api.example.com');
// status: 'compatible' | 'not-compatible' | 'unknown'
```

| `status` | Meaning |
| --- | --- |
| `'compatible'` | The probe reported `X25519MLKEM768` (hybrid key exchange negotiated). |
| `'not-compatible'` | The probe reported a known classical group (`X25519`, `X448`, `P-256`, `P-384`, `P-521`). |
| `'unknown'` | Couldn't be determined: not checked yet, timeout, network/HTTP error, no trace data, unrecognized group, insecure/non-HTTPS input. **Never returned as a guess for `compatible`.** |

`info` also carries `host`, `kex`, `tls`, `checkedAt`, `source` (probe URL), `httpStatus`, and when unknown a `reason` (`not-checked`, `invalid-input`, `insecure-url`, `timeout`, `network-error`, `http-error`, `no-probe-data`, `unrecognized-group`).

## How it works

The library is pure JavaScript, no native module. It probes the host with the platform's default `fetch` stack and reads the key-exchange group the server reports for that TLS connection:

- Default probe: `GET https://<host>/cdn-cgi/trace` (Cloudflare's trace endpoint, which echoes `kex=...`).
- `kex=X25519MLKEM768` → `compatible`.
- A known classical group → `not-compatible`.
- Anything else → `unknown`.

Because the server has to report the negotiated group, the default probe only works on hosts that serve a trace-compatible endpoint. For other backends, point the library at your own endpoint that echoes `kex=<negotiated group>` (Cloudflare trace format or a custom parser):

```ts
import { configurePqc, checkPqcConnection } from 'react-native-pqc-connection';

configurePqc({
  probe: {
    path: '/.well-known/pqc', // GET https://<host>/.well-known/pqc
    parse: (body) => ({ kex: JSON.parse(body).negotiated_group }),
  },
});

const info = await checkPqcConnection('https://api.example.com');
```

Or pass `probe: { url | path | parse | headers }` per call / per hook. Results are cached per `host + probe URL` (5 min for determined results, 30 s for `unknown` by default), deduped across components and in-flight requests, and can be bypassed with `refresh()` or `force: true`. Use `clearPqcCache()` to reset. Results are never rejected promises: failures resolve to `unknown` with a reason.

### API

```ts
usePqcConnection(hostOrUrl, options?) // hook
  -> { status, info, isChecking, refresh }

checkPqcConnection(hostOrUrl, options?) // async probe; never rejects
getCachedPqcConnection(hostOrUrl, options?)
clearPqcCache(hostOrUrl?)
configurePqc(options)                   // global defaults
resetPqcConfig()
resolveHost(input), classifyKex(kex), parseTrace(body), resolveProbeUrl(host, probe?)
```

Options: `probe`, `timeoutMs` (10000), `cacheTtlMs` (300000), `unknownCacheTtlMs` (30000), `fetch`, `headers`, `force`, `noCache`; the hook adds `enabled`.

## Setup

```sh
npm install github:ehsanexe/react-native-pqc-connection
# or from a checkout / tarball:
npm install ../react-native-pqc-connection/react-native-pqc-connection-0.1.0.tgz
```

No autolinking, no native code, no pod/gradle changes. `react >= 18` is a peer dependency.

### Android: enable hybrid groups in `MainApplication.kt`

By default Android's Conscrypt provider only enables classical named groups. To make the app offer `X25519MLKEM768`, set the system property **before** React Native (or any other TLS use) initializes:

```kotlin
override fun onCreate() {
  super.onCreate()
  System.setProperty(
      "jdk.tls.namedGroups",
      "X25519MLKEM768,X25519,secp256r1,secp384r1"
  )
  loadReactNative(this)
}
```

- The list is in preference order: hybrid first, then classical fallbacks (`X25519`, P-256, P-384) so older servers still connect.
- It is a JVM process-wide property; there is no per-host configuration. It only enables/orders groups the installed Conscrypt provider actually implements. It does not affect WebViews or TLS stacks that do not use Conscrypt/OkHttp.
- If a group name is unsupported by the installed provider, update Conscrypt via a Play system update; otherwise the platform falls back to classical (the library will report `not-compatible`).

### iOS

No setup code. Network.framework negotiates `X25519MLKEM768` when the OS supports it.

## Minimum OS (measured)

Measured with the sample app on 2026-12-21 against Cloudflare's trace endpoint and a local classical-only server:

| Platform | Result | Notes |
| --- | --- | --- |
| iOS 18.0 simulator | `not-compatible` (`X25519`) | Platform does not offer ML-KEM → real classical fallback. |
| iOS 26.5 simulator | `compatible` (`X25519MLKEM768`) | Hybrid enabled. |
| iOS 27.0 simulator | `compatible` (`X25519MLKEM768`) | Hybrid enabled. |
| Android 16 (API 36) emulator, Conscrypt `360527520`, property set | `not-compatible` (`X25519`) | This Conscrypt build has no ML-KEM named group, even with `jdk.tls.namedGroups`. |

- **iOS minimum: 26+** for hybrid; older iOS falls back to classical.
- **Android: depends on the Conscrypt APEX version, not only the OS version.** Upstream Conscrypt added `X25519MLKEM768` in 2.6.0 (opt-in via `jdk.tls.namedGroups`) and enables it by default in 2.7.0. Whether a device/app has it depends on the Conscrypt module delivered by Play system updates. Verify on the actual device; treat older Conscrypt builds as classical-only. The library reports what is actually negotiated, so no code changes are needed when the device gets a newer provider.

## Known limits

- **Probe endpoint required.** The library can only report a group the server echoes. Hosts without `/cdn-cgi/trace` (or a configured equivalent) always return `unknown`. `unknown` is expected for arbitrary third-party hosts.
- **Per-host probe, not traffic inspection.** The result describes the TLS connection the platform's default `fetch` stack makes to the probe URL on that host at check time. It does not inspect the app's existing connection pool, other HTTP clients, or the actual request you send later. CDN edges, VPN/proxy changes, connection reuse, or config changes can differ.
- **Certificate pinning.** The probe uses the platform's default trust store and default `fetch`. Apps that pin certificates/SPKI (OkHttp `CertificatePinner`, NSURLSession auth challenges, `react-native-ssl-pinning`, etc.) do not apply pinning to the probe, and the probe does not tell you what a pinned client negotiates. A pinned/custom client may connect to a different edge or fail while the probe succeeds.
- **WebViews.** `react-native-webview`, `WKWebView` and Android `WebView` use their own TLS stack, proxy and DNS settings. A result from this library does not describe WebView traffic.
- **SDK traffic.** Third-party SDKs (analytics, crash reporting, ads, push, custom native networking) open their own connections, may pin certificates, or may bundle a different TLS provider. Per-host results from the app's `fetch` stack do not cover them (including `jdk.tls.namedGroups`, which only affects the default JVM/Conscrypt TLS stack).
- **Platform support varies by OS/provider.** See Minimum OS. `X25519MLKEM768` reported by the server is required; other hybrid groups are reported as `unknown` (not `compatible`).
- **Not for browsers / web.** React Native's `fetch` is not subject to CORS; browsers are, and a browser's TLS stack is separate from the app. This package targets React Native.
- **Diagnostic fields.** `error` is the raw short error message from the failed probe (could include host/URL); avoid sending it to third parties without review.

## Sample app and local classical-only server

See the sample app: <https://github.com/ehsanexe/pqc-connection-sample> (all three states rendered from the hook, with screenshots). To exercise a real classical-only fallback locally, the package includes:

```sh
node examples/classical-probe-server/start.mjs --port 8443
```

It runs `openssl s_server -groups X25519 -WWW`, so the server genuinely refuses `X25519MLKEM768` and serves `kex=X25519` at `/cdn-cgi/trace`. The generated dev CA is at `examples/classical-probe-server/certs/ca.pem`; trust it only in debug builds (Android debug network security config, or `xcrun simctl keychain booted add-root-cert certs/ca.pem` for the iOS simulator). Requires OpenSSL 1.1.1+ on your PATH (or set `OPENSSL_BIN`).

## Development

```sh
npm install
npm run build
npm test                 # 35 unit tests (classification, cache, hook, errors)
npm run test:integration # 7 real-network/real-TLS tests; requires OpenSSL 1.1.1+
```

Integration tests make live requests to `https://www.cloudflare.com`, `https://github.com`, and a local `openssl s_server` on an ephemeral port.
