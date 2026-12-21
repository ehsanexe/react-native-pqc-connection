# react-native-pqc-connection

Tell a React Native app whether a connection negotiated **hybrid post-quantum key exchange** (`X25519MLKEM768`), fell back to **classical** key exchange, or **couldn't be determined**.

```ts
import { usePqcConnection } from 'react-native-pqc-connection';

const { status, info, isChecking, refresh } = usePqcConnection();
// probes https://www.cloudflare.com/cdn-cgi/trace by default
// status: 'compatible' | 'not-compatible' | 'unknown'

const other = usePqcConnection('https://www.genius.com/cdn-cgi/trace');
// calls that exact URL
```

| `status` | Meaning |
| --- | --- |
| `'compatible'` | The response reported `X25519MLKEM768` (hybrid key exchange negotiated). |
| `'not-compatible'` | The response reported a known classical group (`X25519`, `X448`, `P-256`, `P-384`, `P-521`). |
| `'unknown'` | Couldn't be determined: not checked yet, timeout, network/HTTP error, no trace data, unrecognized group, invalid/non-HTTPS URL. **Never returned as a guess for `compatible`.** |

`info` carries `url` (the complete URL probed), `status`, `kex`, `tls`, `checkedAt`, `httpStatus`, and when unknown a `reason` (`not-checked`, `invalid-url`, `insecure-url`, `timeout`, `network-error`, `http-error`, `no-probe-data`, `unrecognized-group`) plus an `error` for failed probes.

## How it works

Pass a **complete HTTPS URL**. If you omit it, the library probes Cloudflare's trace endpoint (`DEFAULT_PROBE_URL = https://www.cloudflare.com/cdn-cgi/trace`). If you pass another URL, it fetches that exact URL — nothing is appended or rewritten.

The endpoint must return Cloudflare-trace-style `key=value` lines, including `kex=<negotiated group>` (and optionally `tls=<version>`):

```text
tls=TLSv1.3
kex=X25519MLKEM768
```

- `kex=X25519MLKEM768` → `compatible`
- A known classical group → `not-compatible`
- Anything else → `unknown`

Cloudflare's `/cdn-cgi/trace` works on any Cloudflare-proxied host. For another backend, point at any HTTPS endpoint that returns the same `kex=` line (for example `https://api.example.com/.well-known/pqc`).

Results are cached per URL (5 min for determined results, 30 s for `unknown` by default), deduped across components and in-flight requests, and can be bypassed with `refresh()` or `force: true`. Use `clearPqcCache()` to reset. Failures never reject; they resolve to `unknown` with a reason.

### API

```ts
usePqcConnection(url?, options?) // hook -> { status, info, isChecking, refresh }
checkPqcConnection(url?, options?) // async probe; never rejects
getCachedPqcConnection(url?)
clearPqcCache(url?)
classifyKex(kex), parseTrace(body)
DEFAULT_PROBE_URL
```

Options: `timeoutMs` (10000), `cacheTtlMs` (300000), `unknownCacheTtlMs` (30000), `fetch`, `headers`, `force`, `noCache`; the hook adds `enabled`.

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
- It is a JVM process-wide property; there is no per-URL configuration. It only enables/orders groups the installed Conscrypt provider actually implements. It does not affect WebViews or TLS stacks that do not use Conscrypt/OkHttp.
- If a group name is unsupported by the installed provider, update Conscrypt via a Play system update; otherwise the platform falls back to classical (the library will report `not-compatible`).

### iOS

No setup code. Network.framework negotiates `X25519MLKEM768` when the OS supports it.

## Minimum OS (measured)

Measured with the sample app on 2026-12-21 against public hosts (Cloudflare's trace URL and a public TLS 1.2-only host):

| Platform | Result | Notes |
| --- | --- | --- |
| iOS 18.0 simulator | `not-compatible` (`X25519`) | Platform does not offer ML-KEM → real classical fallback. |
| iOS 26.5 simulator | `compatible` (`X25519MLKEM768`) | Hybrid enabled. |
| iOS 27.0 simulator | `compatible` (`X25519MLKEM768`) | Hybrid enabled. |
| Android 17 (API 37) emulator, Conscrypt `370399999`, property set | `compatible` (`X25519MLKEM768`) | Hybrid negotiated after setting `jdk.tls.namedGroups` before `loadReactNative(this)`. |

- **iOS minimum: 26+** for hybrid; older iOS falls back to classical.
- **Android: depends on the Conscrypt APEX version and the `jdk.tls.namedGroups` property, not only the OS version.** Upstream Conscrypt added `X25519MLKEM768` in 2.6.0 (opt-in via `jdk.tls.namedGroups`) and enables it by default in 2.7.0. Whether a device/app has it depends on the Conscrypt module delivered by Play system updates; the Android 17 emulator measured above negotiates hybrid with the property set, while older Conscrypt builds without the group fall back to classical. Verify on the actual device. The library reports what is actually negotiated, so no code changes are needed when the device gets a newer provider.

## Known limits

- **The URL must report `kex`.** The library only reports a group the endpoint echoes. A URL without trace data (no `kex=` line) returns `unknown`. `unknown` is expected for arbitrary hosts.
- **Per-URL probe, not traffic inspection.** The result describes the TLS connection the platform's default `fetch` stack makes to that URL at check time. It does not inspect the app's existing connection pool, other HTTP clients, or the actual request you send later. CDN edges, VPN/proxy changes, connection reuse, or config changes can differ.
- **Certificate pinning.** The probe uses the platform's default trust store and default `fetch`. Apps that pin certificates/SPKI (OkHttp `CertificatePinner`, NSURLSession auth challenges, `react-native-ssl-pinning`, etc.) do not apply pinning to the probe, and the probe does not tell you what a pinned client negotiates. A pinned/custom client may connect to a different edge or fail while the probe succeeds.
- **WebViews.** `react-native-webview`, `WKWebView` and Android `WebView` use their own TLS stack, proxy and DNS settings. A result from this library does not describe WebView traffic.
- **SDK traffic.** Third-party SDKs (analytics, crash reporting, ads, push, custom native networking) open their own connections, may pin certificates, or may bundle a different TLS provider. Results from the app's `fetch` stack do not cover them (including `jdk.tls.namedGroups`, which only affects the default JVM/Conscrypt TLS stack).
- **Platform support varies by OS/provider.** See Minimum OS. `X25519MLKEM768` reported by the endpoint is required; other hybrid groups are reported as `unknown` (not `compatible`).
- **Not for browsers / web.** React Native's `fetch` is not subject to CORS; browsers are, and a browser's TLS stack is separate from the app. This package targets React Native.
- **Diagnostic fields.** `error` is the raw short error message from the failed probe (could include the URL); avoid sending it to third parties without review.

## Sample app

See the sample app: <https://github.com/ehsanexe/pqc-connection-sample> (all three states rendered from the hook, with screenshots). It calls public URLs only — no local server or custom CA:

- No URL (default) → `https://www.cloudflare.com/cdn-cgi/trace` — `compatible` on hybrid-capable platforms, real classical fallback on older ones.
- `https://www.genius.com/cdn-cgi/trace` — a public Cloudflare-proxied host that still serves TLS 1.2 only, so it genuinely yields `not-compatible` (`X25519`) even on hybrid-capable devices.
- `https://github.com/cdn-cgi/trace` — no trace data, so `unknown` (`http-error`).

## Development

```sh
npm install
npm run build
npm test                 # 32 unit tests (classification, cache, hook, errors)
npm run test:integration # 5 real-network tests against public URLs
```

Integration tests make live requests to Cloudflare's default trace URL, `https://www.genius.com`, `https://github.com`, and an unreachable `.invalid` host. No local server or OpenSSL is needed.
