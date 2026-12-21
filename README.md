# react-native-pqc-connection

Tell a React Native app whether a connection negotiated **hybrid post-quantum key exchange** (`X25519MLKEM768`), fell back to **classical** key exchange, or **couldn't be determined**.

```ts
import { usePqcConnection } from 'react-native-pqc-connection';

const { status, info, isChecking, recheck } = usePqcConnection();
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

Results are cached per URL (5 min for determined results, 30 s for `unknown` by default), deduped across components and in-flight requests, and can be bypassed with `recheck()` or `force: true`. Failures never reject; they resolve to `unknown` with a reason.

### API

```ts
usePqcConnection(url?, options?) // hook -> { status, info, isChecking, recheck }
checkPqcConnection(url?, options?) // async probe; never rejects
DEFAULT_PROBE_URL
```

Options: `timeoutMs` (10000), `cacheTtlMs` (300000), `unknownCacheTtlMs` (30000), `fetch`, `headers`, `force`, `noCache`; the hook adds `enabled`.

## Setup

```sh
npm install github:ehsanexe/react-native-pqc-connection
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

## Sample app

See the sample app: <https://github.com/ehsanexe/pqc-connection-sample> (all three states rendered from the hook, with screenshots). It calls public URLs only — no local server or custom CA:

- No URL (default) → `https://www.cloudflare.com/cdn-cgi/trace` — `compatible` on hybrid-capable platforms, real classical fallback on older ones.
- `https://www.genius.com/cdn-cgi/trace` — a public Cloudflare-proxied host that still serves TLS 1.2 only, so it genuinely yields `not-compatible` (`X25519`) even on hybrid-capable devices.
- `https://github.com/cdn-cgi/trace` — no trace data, so `unknown` (`http-error`).
