# libfoxcore — core_api 2 contract

Status: implemented on branch `m4-guardian-core` (not released). Normative for
`FoxApiLevel() == 2`. Source of truth: `internal/host/host.go`; tests:
`internal/host/*_test.go`.

## 1. Compatibility with core_api 1

core_api 2 is a **superset** of core_api 1:

* The five api-1 entry points keep their signatures and meaning.
* Every valid api-1 start config is a valid api-2 config and means
  `"mode":"direct"` (loopback RFC 1929 SOCKS5 that egresses directly).
* Every api-1 reply field keeps its meaning; api 2 only adds fields.
* `FoxApiLevel()` returns `2`. An app that only accepts `core_api == 1` in the
  manifest will (correctly) refuse a core_api-2 core; an app that accepts
  `{1,2}` can load it and keep using direct mode unchanged.

## 2. Entry points

| C export | JNI (`com.chakcaad.aethone.fox.FoxNative`) | Returns |
|---|---|---|
| `FoxVersion()` | `nativeVersion(): String` | version string |
| `FoxApiLevel()` | `nativeApiLevel(): Int` | `2` |
| `FoxStart(cfg)` | `nativeStart(String): String` | Status JSON. **Blocks** until running or failed (guardian: up to `start_timeout_ms`). |
| `FoxStop()` | `nativeStop(): String` | Status JSON. Idempotent. Cancels a `FoxStart` in progress (that call then returns `E_STATE`). Drops every credential held. |
| `FoxStatus()` | `nativeStatus(): String` | Status JSON. Never blocks on the network (safe from a UI tick while `FoxStart` runs: shows `"state":"starting"`). |
| `FoxRefresh(req)` *(new)* | `nativeRefresh(String): String` | Status JSON. Guardian only. |
| `FoxTakeCredential()` *(new)* | `nativeTakeCredential(): String` | Credential JSON — **the only reply that contains a secret**. |
| `FoxFree(p)` | (jni.c calls it) | frees a returned string |

Call from one thread at a time per entry point is not required (the host is
mutex-protected), but the app should serialise Start/Stop/Refresh.

## 3. Start config

Unknown fields are rejected everywhere (`E_CONFIG`).

```json
{
  "listen_host": "127.0.0.1",
  "listen_port": 1823,
  "socks_username": "<1..255 bytes; AETHONE sends its loopback-gate user>",
  "socks_password": "<per-session random, 16..255 bytes>",
  "mode": "guardian",
  "guardian": {
    "credential": { "refresh_token": "<FxA OAuth refresh token>" },
    "endpoint": "https://vpn.mozilla.org",
    "server": "",
    "country": "",
    "transports": ["h2", "h1"],
    "dns": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://9.9.9.9/dns-query"],
    "dns_system_fallback": false,
    "doubled_path_retry": false,
    "start_timeout_ms": 60000,
    "connect_timeout_ms": 12000
  }
}
```

| Field | Rule |
|---|---|
| `listen_host` | must be `127.0.0.1` |
| `listen_port` | `0..65535`; `0` = ephemeral, the actual port is reported in `listen` |
| `socks_username` / `socks_password` | mandatory RFC 1929 credentials, never echoed. `socks_username` 1..255 bytes (an identifier, not a secret; relaxed from 8..255 in M4.1 so the core can join AETHONE's loopback gate, user `aethone`). `socks_password` 16..255 bytes carries the per-session entropy |
| `mode` | `"direct"` (default when absent) or `"guardian"`. `guardian` object forbidden in direct mode, required in guardian mode |
| `guardian.credential` | exactly one of `refresh_token` or `session_token` (16..4096 printable ASCII). Optional `access_token` + `access_expires_at` (Unix s) only with `refresh_token`, as a head start. A `session_token` (from the WebView sign-in) is exchanged once at FxA (`fxa-credentials` grant) for an OAuth refresh+access token; the app should then call `FoxTakeCredential` and store the refresh token instead. |
| `guardian.endpoint` | Guardian base URL, `https://` only; default `https://vpn.mozilla.org` |
| `guardian.server` | `host:port` of one Mozilla proxy; empty = Mozilla's Remote Settings server list (`vpn-serverlist`), location below |
| `guardian.country` | 2-letter code; empty = Mozilla's recommended location ("REC") |
| `guardian.transports` | ordered subset of `h2`, `h1` (HTTP/2 CONNECT, HTTP/1.1 CONNECT); default `["h2","h1"]` (H2 first, H1 only when H2 itself fails — upstream policy). `h3` is rejected in api 2 |
| `guardian.dns` | resolvers for the core's own control-plane names (FxA, Guardian, Remote Settings, proxy host). Absent = upstream "Automatic" DoH list above; `[]` = system resolver. Never used for SOCKS targets (Mozilla resolves those) |
| `guardian.dns_system_fallback` | also ask the system resolver when the DoH servers fail |
| `guardian.doubled_path_retry` | upstream's retry of a Guardian 451 with `//api/...` (edge-rule workaround). **Off by default** (owner decision F-5) |
| `guardian.start_timeout_ms` | 0..180000, default 60000: bound of the whole start |
| `guardian.connect_timeout_ms` | 0..60000, default 12000: dial+TLS budget of one upstream session |

The core keeps credentials **in memory only**: never written to disk, never
logged (the upstream log is routed to `io.Discard`; a test also captures it and
checks it holds no secret), and redacted out of every error message.

## 4. Status reply (Start/Stop/Status/Refresh)

```json
{
  "ok": true,
  "state": "running",
  "engine": "fox",
  "version": "0.2.0-m4.dev",
  "api": 2,
  "mode": "guardian",
  "listen": "127.0.0.1:41823",
  "tcp_only": true,
  "udp": false,
  "allowed_tcp_ports": [80, 443, 8080, 8443],
  "upstream": {"kind": "mozilla", "transport": "h2", "server": "de.m1.example:443", "country": "DE", "accepting": true},
  "quota": {"known": true, "unlimited": false, "limit_bytes": 53687091200, "remaining_bytes": 42949672960, "reset_at": "2027-01-05T17:33:00Z"},
  "pass": {"expires_at": "2026-12-26T18:33:00Z", "expires_in_s": 3540},
  "last_error": null,
  "credential_seq": 1,
  "stats": {"Accepted": 3, "AuthFailed": 0, "Connects": 2, "Rejected": 1}
}
```

| Field | Meaning |
|---|---|
| `ok` | the call succeeded |
| `error`, `error_code` | only when `ok:false`: redacted message and code (§6) |
| `state` | `stopped` \| `starting` \| `running` |
| `mode` | mode of the running (or last started) session |
| `listen` | actual bound address (also with `listen_port:0`) |
| `tcp_only`, `udp` | always `true` / `false` in api 2 (UDP ASSOCIATE → REP `0x07`) |
| `allowed_tcp_ports` | guardian: ports Mozilla's proxy carries; CONNECT to any other port → REP `0x02` without contacting Mozilla |
| `upstream` | direct: `{"kind":"direct","transport":"direct"}`; guardian: transport in use (`h2`/`h1`), server, its country |
| `quota` | as Guardian last reported (`X-Quota-*`). `known:false` = no headers yet. Also present on a failed Start with `E_QUOTA` |
| `pass` | ProxyPass lifetime only (never the pass) |
| `last_error` | `{code, detail, message, at}` of the last failure (failed Start, failed Refresh, or a failed background renewal); `null` when healthy. `detail` is upstream's finer code (`no_network`, `unreachable`, `refused`, `sign_in`, `quota`, `region`, `not_entitled`, `server`, …) |
| `credential_seq` | increases whenever the core holds a refresh token different from the previous one (initial one, session-token exchange, FxA rotation, `FoxRefresh` credential). When it differs from the value the app stored with its last saved token → call `FoxTakeCredential` |

SOCKS replies in guardian mode: success `0x00`; port not carried / CONNECT
refused by Mozilla (403/407/502) / account problem → `0x02`; no network →
`0x03`; unreachable/timeout → `0x04`; anything else → `0x01`.
ATYP `0x03` (domain) is forwarded **unresolved** in the CONNECT authority, so
Mozilla resolves it (no local DNS for targets). ATYP `0x01`/`0x04` literals are
forwarded as literals.

## 5. Refresh request

```json
{"credential": {"refresh_token": "..."}}   // swap credential, keep open tunnels, fetch a pass with it
{"renew": true}                             // fetch a new ProxyPass now, apply it in place
{"network_changed": true}                   // new upstream session with the current pass (old network's tunnels die)
```
Fields can be combined (`network_changed` runs first). Requires a running
guardian session (`E_STATE` otherwise). The engine also renews the pass on its
own before expiry and refreshes the OAuth access token with the refresh token
(upstream renewal loop); tunnels are kept across both.

## 6. Error codes

| Code | When |
|---|---|
| `E_CONFIG` | malformed/unknown config field, bad credential shape, bind failure (port in use) |
| `E_AUTH` | FxA refused the credential (`invalid_grant`, 400/401/403 → re-sign-in), Guardian 401 after a refresh, Guardian 403 not entitled after activation |
| `E_QUOTA` | Guardian 429 or a pass with `X-Quota-Remaining: 0` (the reply carries `quota`, incl. `reset_at`) |
| `E_REGION` | Guardian/FxA HTTP 451 (`unavailable_in_region`) |
| `E_UPSTREAM` | network/TLS/proxy failures, server list empty, 5xx, timeouts |
| `E_STATE` | call-order problem: Start while running/starting, Refresh without a guardian session, Start cancelled by Stop, TakeCredential with nothing held |

## 7. TakeCredential reply

```json
{"ok": true, "seq": 2, "refresh_token": "<secret>"}
{"ok": false, "error": "no credential held", "error_code": "E_STATE", "seq": 2}
```
Idempotent (returns the newest token every time). The app must store it in
the Keystore vault and must never log this reply. `FoxStop` clears it.

## 8. Example sequences

* WebView sign-in → `FoxStart{mode:guardian, credential:{session_token}}` →
  `credential_seq:1` → `FoxTakeCredential` → Keystore → (`session_token` may be
  destroyed by the app/FxA).
* Daily start: `FoxStart{credential:{refresh_token}}`.
* `last_error.code == "E_AUTH"` while running → app re-signs-in →
  `FoxRefresh{credential:{...}}` (tunnels stay up).
* Network callback (Android `ConnectivityManager`) → `FoxRefresh{network_changed:true}`.
