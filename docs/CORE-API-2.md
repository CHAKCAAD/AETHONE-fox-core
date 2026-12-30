# libfoxcore — core_api 2 contract

Status: implemented on branch `m4-guardian-core` (not released); revision
**2.1** (capability `credential_ack`, §9) on branch `m4.2-credential`.
Normative for `FoxApiLevel() == 2`. Source of truth: `internal/host/host.go`; tests:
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
| `FoxStop()` | `nativeStop(): String` | Status JSON. Idempotent. Cancels a `FoxStart` in progress (that call then returns `E_STATE`). **Keeps** the held refresh token (rev. 2.1, §9.3); ignores any credential the stopped engine reports later. |
| `FoxStatus()` | `nativeStatus(): String` | Status JSON. Never blocks on the network (safe from a UI tick while `FoxStart` runs: shows `"state":"starting"`). |
| `FoxRefresh(req)` *(new)* | `nativeRefresh(String): String` | Status JSON. Guardian only. |
| `FoxTakeCredential()` *(new)* | `nativeTakeCredential(): String` | Credential JSON — **the only reply that contains a secret**. |
| `FoxAckCredential(req)` *(rev. 2.1)* | `nativeAckCredential(String): String` | Ack JSON (§9.6), never a secret. |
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
| `guardian.country` | exactly two ASCII letters `[A-Za-z]{2}` (rev. 2.1; `"1!"` etc. → `E_CONFIG`), upper-cased; empty = Mozilla's recommended location ("REC") |
| `guardian.credential_ack` | rev. 2.1, optional bool, default `false`: rotation deferral, §9.7. Send only when `capabilities` ∋ `credential_ack` |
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
| `credential_seq` | = `credential.gen` (§9.2): increases whenever the held refresh token becomes a different string. **Per process**: compare only together with `instance` (rev. 2.1); a value stored by an earlier process means nothing |
| `instance`, `capabilities`, `credential` | rev. 2.1, §9.4 |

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
| `E_REGION` | Guardian/FxA HTTP 451 (`unavailable_in_region`); `detail:"region"` (FxA 451 fixed in rev. 2.1, was `E_UPSTREAM`) |
| `E_UPSTREAM` | network/TLS/proxy failures, server list empty, 5xx, timeouts |
| `E_STATE` | call-order problem: Start while running/starting, Refresh without a guardian session, Start cancelled by Stop, TakeCredential with nothing held; rev. 2.1: ACK problems (`detail`), and a refresh deferred for want of an ACK (`detail:"credential_unacked"`, §9.7) |

## 7. TakeCredential reply

See §9.5 (rev. 2.1 adds `instance`, `gen`, `acked`; `seq` = `gen`).
Idempotent (returns the newest token every time). The app must store it in
its vault, then ACK (§9.6), and must never log this reply. `FoxStop` no longer
clears it (rev. 2.1); `FoxAckCredential{...,"drop":true}` does.

## 8. Example sequences

* WebView sign-in → `FoxStart{mode:guardian, credential:{session_token}, credential_ack:true}` →
  `credential:{gen:1, unacked:true}` → `FoxTakeCredential` → vault commit →
  `FoxAckCredential{instance, gen:1}` → (`session_token` may be destroyed by
  the app/FxA).
* Daily start: `FoxStart{credential:{refresh_token}}`.
* `last_error.code == "E_AUTH"` while running → app re-signs-in →
  `FoxRefresh{credential:{...}}` (tunnels stay up).
* Network callback (Android `ConnectivityManager`) → `FoxRefresh{network_changed:true}`.

## 9. Durable credential contract — capability `credential_ack` (revision 2.1)

> Status: implemented on `m4.2-credential` (`internal/host/credential.go`,
> tests `internal/host/credential_test.go` + `runtime_harness_test.go`).
> Where anything above disagrees with this section, this section wins.

### 9.1 Version decision

**Still `core_api 2`; no manifest bump.** Everything here is additive:
new reply fields, one new export, one new optional start-config field. A
reader of revision 2.0 keeps working (it ignores the new fields, never calls
the new export, never sets the new field). No core_api-2 core was ever
released (the app's `fox-core.lock` pins the core_api-1 PoC), so there is no
deployed 2.0 core to stay compatible with; bumping to 3 would only make the
current app (`SUPPORTED_CORE_APIS = {1, 2}`) refuse the core for no gain.

The app discovers the revision **at runtime**, from the `capabilities` array
present in every Status reply (also `STATUS` before `START`, which never
blocks): `"capabilities": ["credential_ack"]`. A core without it is a 2.0
core: the app must not call `FoxAckCredential` and must not send
`guardian.credential_ack` (2.0 rejects unknown fields with `E_CONFIG`).

### 9.2 Terms

* **instance** — 16 lowercase hex chars (64 random bits from the OS CSPRNG),
  drawn once when `libfoxcore.so` is loaded into a process. A new `:fox`
  process (crash, LMK, OS kill, relaunch) has a new instance. Fits the app
  vault's 8-byte `coreInstance` field
  (`java.lang.Long.parseUnsignedLong(instance, 16)`).
* **gen** — generation of the refresh token the core holds; monotonic within
  one instance, starts at 0 (nothing held), +1 each time the held refresh
  token becomes a *different* string (FxA session-token exchange, FxA
  rotation, or an app-supplied token that the core adopts after it was
  proven valid). Same token again → no increment. `gen` is meaningless
  across instances: always compare the pair `(instance, gen)`.
* **acked** — the app told the core (ACK) that the token of that gen is
  durable in its vault. A token the app itself passed in (`Start` or
  `Refresh` credential) is acked by construction.
* `credential_seq` (2.0 field) is kept and always equals `credential.gen`.

### 9.3 What the core keeps (in memory only, never on disk)

* `newest` = `(gen, token)` — the most recent refresh token: the app's start
  token after a successful Start, or any FxA output (exchange/rotation),
  **including a rotation that happened during a Start or Refresh that then
  failed** (FxA may already have revoked the previous token).
* `acked` = `(acked_gen, token)` — the last token the app acknowledged.
* Both survive `FoxStop` and failed `FoxStart` within the process. `FoxStop`
  never discards an unacknowledged token. They are dropped only by
  `FoxAckCredential{..., "drop": true}` (sign-out) or by process death.
* A failed Start never makes its start token `newest` (it is not proven
  valid); a refused Refresh credential is never stored.
* Credentials reported by an engine after its session ended (late
  callback after `FoxStop`, after a cancelled Start, or after the engine was
  closed) are ignored.

### 9.4 Status reply additions (every Start/Stop/Status/Refresh reply)

```json
{
  "instance": "9f3c2a71d04be655",
  "capabilities": ["credential_ack"],
  "credential_seq": 3,
  "credential": {
    "held": true,
    "gen": 3,
    "acked_gen": 2,
    "unacked": true,
    "rotation_deferred": false
  }
}
```

| Field | Meaning |
|---|---|
| `instance` | see §9.2; identical in every reply of one process |
| `credential.held` | the core holds a refresh token (TAKE would succeed) |
| `credential.gen` | gen of `newest` (0 = never held one in this instance) |
| `credential.acked_gen` | highest gen the app acknowledged (0 = none) |
| `credential.unacked` | `held && gen > acked_gen` → the app must TAKE, persist, ACK |
| `credential.rotation_deferred` | only with `guardian.credential_ack:true`: the engine needed an FxA refresh but postponed it because the token it would spend is not acked yet (§9.7). Clears after ACK |

### 9.5 TAKE — `FoxTakeCredential()` (JNI `nativeTakeCredential(): String`)

```json
{"ok": true, "instance": "9f3c2a71d04be655", "gen": 3, "seq": 3, "acked": false, "refresh_token": "<secret>"}
{"ok": false, "error": "no credential held", "error_code": "E_STATE", "instance": "9f3c2a71d04be655", "gen": 0, "seq": 0, "acked": false}
```
Returns `newest`. Idempotent; works while stopped (after Stop / failed
Start) as long as a token is held. `seq` = `gen` (2.0 readers). `instance`
and `gen` come from the same atomic snapshot as the token (app rec. C4).

### 9.6 ACK — `FoxAckCredential(req)` (new export)

| C export | JNI (`com.chakcaad.aethone.fox.FoxNative`) | Returns |
|---|---|---|
| `char *FoxAckCredential(char *req)` | `nativeAckCredential(String): String` → `Java_com_chakcaad_aethone_fox_FoxNative_nativeAckCredential` | Ack reply JSON (never a secret) |

Request (unknown fields → `E_CONFIG`):
```json
{"instance": "9f3c2a71d04be655", "gen": 3}
{"instance": "9f3c2a71d04be655", "gen": 3, "drop": true}
```
Reply:
```json
{"ok": true,  "instance": "9f3c2a71d04be655", "gen": 3, "acked_gen": 3, "unacked": false, "held": true}
{"ok": false, "error": "...", "error_code": "E_STATE", "detail": "instance_mismatch", "instance": "<current>", "gen": 3, "acked_gen": 2, "unacked": true, "held": true}
```

Rules:
* `instance` must equal the current instance, else `E_STATE`/`instance_mismatch`
  (the app is acking a token of a dead process: nothing to do, the new
  process holds nothing it did not get from the app).
* `gen` ≥ 1 and ≤ current `gen`, else `E_STATE`/`gen_unknown`
  (`E_CONFIG` for a non-integer / missing field).
* `gen` < `acked_gen` → `ok:true`, no change (idempotent, late duplicate).
* Otherwise `acked_gen = gen`. If `gen == newest.gen`, `newest` is now acked.
  An ACK of an older gen (`acked_gen < gen < newest.gen`) records that gen as
  acked and leaves `newest` unacked.
* `drop:true` additionally requires `gen == newest.gen` (else `E_STATE`/
  `gen_not_newest`) and then forgets every held token (`held:false`;
  TAKE → `E_STATE`). For sign-out, after `FoxStop`. A running session keeps
  working with the token inside the engine; only the core's copy for TAKE is
  dropped.
* ACK never blocks on the network and starts nothing by itself: a deferred
  refresh (§9.7) runs at the engine's next renewal retry (≥ 30 s, upstream
  backoff) or at once when the app sends `FoxRefresh{"renew":true}` after the
  ACK (recommended when `rotation_deferred` was true).

### 9.7 Rotation deferral — `guardian.credential_ack` (start config, optional)

```json
"guardian": { "...": "...", "credential_ack": true }
```
Default `false` (2.0 behaviour). Send it only when `capabilities` contains
`credential_ack`. When `true`, **the core never spends an unacknowledged
refresh token at FxA**: before every `refresh_token` grant (access-token
refresh by the renewal loop, the quota check, Guardian-401 recovery), the
token about to be spent must be acked (a token the app passed in, or one it
ACKed). Otherwise the refresh is postponed: the renewal attempt fails with
`last_error {code:"E_STATE", detail:"credential_unacked"}`,
`credential.rotation_deferred:true`, FxA is **not** contacted, and the engine
retries on its normal schedule (an ACK clears the flag; `renew` retries at
once). Open tunnels and the current
ProxyPass are untouched; nothing is lost while the pass is still valid.

Why: FxA can rotate the refresh token on every refresh and (unknown U8) may
invalidate the previous one. With deferral, at any moment the token the
core spends is one the app has durably stored, so at most **one** FxA output
can ever be outstanding (not yet in the vault). Without deferral two or more
rotations can pile up between app polls.

Implementation note (engine investigation): the vendored engine refreshes
only in `refreshRuntimeAuth` (`third_party/.../proxy/auth.go`), reached from
`FreshRuntimeAuth`, `ensureOAuthToken` (renewal/quota loop) and
`recoverGuardianRejection`. A one-hook AETHONE patch there makes every
refresh pass the gate; the engine cannot ask FxA *not* to rotate, it can
only choose *when* to refresh.

### 9.8 App protocol (fits `FoxCredentialRotation`, vault doc §4, C1–C5)

1. After every reply: if `credential.unacked` →
   TAKE → vault `beginRotation`/`commit` (only if the token differs; the
   vault's generation stays the durable order) → ACK `{instance, gen}` from
   the TAKE reply. ACK **only after** `commit` returned.
2. Before STOP: no TAKE is needed any more for safety — STOP keeps unacked
   tokens. Do step 1 after STOP when convenient (C1/C5 are covered: STOP
   cannot destroy an unacked token).
3. Start with `credential_ack:true`. Before START, if a STATUS shows
   `credential.unacked`, do step 1 first and start with the newest token.
4. Sign-out: STOP, then ACK `{instance, gen, "drop":true}` (or just let the
   process die), then vault `wipe()`.
5. A vault failure (`VaultFailed`): do **not** ACK. The core keeps the token
   and (with deferral) will not rotate past it.

### 9.9 Process death of `:fox` (residual risk, documented)

* All core state is in memory; a new process has a new `instance`, `gen 0`,
  nothing held. **An FxA output that was not yet TAKEn and committed is
  lost.** The vault still holds the previous token.
* If FxA invalidated the previous token on rotation (U8), the next START
  fails `E_AUTH` → app re-checks → user signs in again. With deferral the
  loss is bounded to exactly one rotation (the token the app holds is the
  one that was spent), without deferral it can be more.
* Window: from the FxA token response until the app's ACK (one status poll
  + vault fsync). The core cannot close it; only a push from `:fox` to the
  app (rec. C3) shrinks it.

* Other residual risks: (R2) an FxA refresh already in flight when `FoxStop`
  lands may rotate the token at FxA after the core stopped listening; that
  answer is discarded by design (stale session) and the effect is as above
  (test `TestLateCredentialAfterStopIsIgnored` shows the window; it needs an
  FxA answer slower than the Stop). (R3) U8 is unverified: whether FxA
  revokes the previous token on rotation decides how bad any loss is. (R4)
  The token the app passes in is treated as already durable; if the app
  starts with a token it has not committed, deferral protects nothing.
  (R5) `drop` forgets the core's copy only; Go strings cannot be wiped.

### 9.10 Error codes added

| Where | Code / detail |
|---|---|
| ACK | `E_CONFIG` malformed request; `E_STATE` + `detail` ∈ `instance_mismatch`, `gen_unknown`, `gen_not_newest` (drop only) |
| `last_error` while running | `E_STATE` + `detail:"credential_unacked"` (deferral, §9.7) |

### 9.11 App compatibility

| App | Core 2.1 behaviour |
|---|---|
| accepts `{1,2}`, 2.0 logic (TAKE on seq change, TAKE before STOP, no ACK) | works unchanged: new fields ignored; STOP no longer empties TAKE (harmless: same token → vault `Unchanged`); no deferral because the app never sets `credential_ack` |
| 2.1-aware | gate ACK and `credential_ack` on `capabilities` ∋ `credential_ack`; declare `external fun nativeAckCredential(req: String): String` (safe on older libraries as long as it is not called); keep refusing ACK on core_api 1 |
| `FoxLink`/IPC | needs a new message (e.g. `MSG_ACK_CREDENTIAL = 9`, extend `isKnownRequest`), non-secret reply, allowed only when the loaded core reports the capability |

## 10. Session exchange — capability `session_exchange` (revision 2.2, M4.6)

> Status: implemented on branch `m4.6-session-exchange` (NOT released, NOT
> in any attested build; the app's release lock still pins
> v0.2.0-guardian.1, which lacks it). Source `internal/host/exchange.go`,
> `third_party/arman/core/aethonebridge/session.go` (AETHONE-original,
> UPSTREAM.json status `added`; no vendored file changed); tests
> `internal/host/exchange_test.go` against the offline fixture. Additive:
> still `core_api 2`, no manifest bump, same reasoning as §9.1.

### 10.1 Why
AETHONE's browser sign-in (app design `docs/M4.6-AUTH-ARCHITECTURE.md`)
captures an FxA **session token** from Mozilla's sign-in page. Rev. 2.0 could
consume it only inside `FoxStart` (`guardian.credential.session_token`),
which (a) couples the sign-in to a VPN start, (b) exchanges at once — FxA
refuses the grant (errno 138/104) while the page still waits for an
email/authenticator code — and (c) never ends the session at FxA (it stays
in the account's connected services). §10 removes all three without changing
the §9 TAKE/ACK contract.

### 10.2 Entry point
| C export | JNI | Returns |
|---|---|---|
| `char *FoxExchangeSession(char *req)` | `nativeExchangeSession(String): String` | Exchange reply (never a secret). **Blocks** up to `wait_ms` (+ one grant, + ≤10 s session end). |

Request (unknown fields → `E_CONFIG`):
```json
{"session_token": "<64 lowercase hex>", "wait_ms": 0, "destroy_session": true, "dns": [...], "dns_system_fallback": false}
```
| Field | Rule |
|---|---|
| `session_token` | exactly 64 lowercase hex (FxA session token shape) |
| `wait_ms` | 0..900000; 0 = one status check; otherwise the core re-checks every 3 s until confirmed or the wait ends |
| `destroy_session` | default `true`: after the refresh token is held, `POST /v1/session/destroy` (best effort) |
| `dns`, `dns_system_fallback` | as `guardian.dns` (§3); the exchange never uses the system resolver unless asked |

### 10.3 Behaviour
1. Refused with `E_STATE`/`busy` while a Start, a running session or another
   exchange exists; `FoxStart` is refused while an exchange runs.
2. `GET /v1/recovery_email/status` (Hawk) until `verified:true` or `wait_ms`
   ends. Not confirmed → `E_AUTH`/`session_unverified` (retryable: the app
   asks again after the person entered the code). Any FxA 4xx errno other
   than 104/138 → `E_AUTH`/`session_invalid` (never retried).
3. `fxa-credentials` grant (vendored `fxa.OAuthToken`); a 104/138 answer right
   after "verified" is retried up to 5× (3 s apart).
4. The refresh token becomes `newest` (new `gen`, **unacked**). The app TAKEs,
   commits to its vault, ACKs — §9.5/§9.6/§9.8 unchanged. Nothing on disk.
5. Session ended at FxA (`session_destroyed` reports it).
6. `FoxStop` cancels an exchange in progress (`E_STATE`/`cancelled`); a
   cancelled exchange never reaches the grant if cancelled while waiting.

### 10.4 Reply
```json
{"ok": true, "instance": "…", "gen": 1, "acked_gen": 0, "unacked": true, "held": true,
 "verified": true, "session_destroyed": true, "checks": 2}
```
Errors add `error` (redacted), `error_code`, `detail`.

### 10.5 Details
`session_unverified`, `session_invalid`, `cancelled`, `busy`; network/5xx →
`E_UPSTREAM`; HTTP 451 → `E_REGION`.

### 10.6 Residual risks
* Same process-death window as §9.9 between the grant and the app's ACK: an
  exchanged token not yet TAKEn is lost; the session was already destroyed,
  so the person signs in again (one page visit; nothing else lost).
* The core does not verify the account identity (email/uid) the page claimed;
  the app must not key anything on the page's email beyond display (design
  doc §5).
* Real FxA behaviour of every step is NOT TESTED (no Mozilla traffic by rule);
  only the offline fixture exercised it.

## 11. Two-phase sign-in — capability `session_end` (revision 2.3 DRAFT, M4.6.1)

> Status: **local branch `m4.6.1-auth` only.** Not pushed, not released, not
> in any attested build. The app's release lock still pins
> v0.2.0-guardian.1 (rev 2.1, neither `session_exchange` nor `session_end`).
> Additive: still `core_api 2`.

### 11.1 Why
§10.6 left a loss window: the exchange destroyed the FxA session right after
the grant, so a `:fox` death between the grant and the app's ACK lost the
refresh token **and** the session — the person had to sign in again. With
the session kept alive until the app has the token durably, the app can
simply exchange the same session again in the new `:fox` process.

### 11.2 Changes
| What | Rule |
|---|---|
| `FoxExchangeSession` reply `account_email` | the email FxA's own `/recovery_email/status` answer names for the session's account (same single request as before; `internal/fxa/aethone_session_account.go`, added). Personal data, not a secret. The app binds the sign-in to it instead of to the page's claim. |
| `FoxExchangeSession` idempotent | a repeat for a session this instance already exchanged (session token sha256 kept in memory, not the token), while its refresh token is still held, answers `ok` with the same `instance`/`gen` and `already_exchanged:true` **without any request** |
| `FoxEndSession(req)` (new export, JNI `nativeEndSession`) | `{"session_token":"<64 hex>"}` → `POST /v1/session/destroy`, bounded 10 s. `E_STATE`/`busy` while an exchange runs; FxA refusal → `E_AUTH`/`session_invalid`; network → `E_UPSTREAM`. Never touches the held credential; never returns a secret. |
| capability `session_end` | advertised in every Status |

### 11.3 App protocol (two-phase)
1. `FoxExchangeSession{..., "destroy_session": false}`.
2. TAKE → the TAKE's `(instance, gen)` must equal the exchange reply's → vault commit → ACK.
3. `FoxEndSession{session_token}`; then forget the session token.
4. `:fox` died before 2 finished (ACK `instance_mismatch`, TAKE `E_STATE`, or the binder died): repeat 1 with the same session token on the new process. The main process holds the session token only in memory; if the **main** process dies too, the session stays alive at FxA (visible in the account's connected services) until it expires — the person signs in again.
5. Abandon (user cancelled after a grant): TAKE → ACK `drop:true` → `FoxEndSession`. The refresh token issued by that grant cannot be revoked by the core (no revoke call exists in the core); it stays valid at FxA unused. Residual, documented.

### 11.4 Tests
`internal/host/exchange2pc_test.go` (offline fixture, 7 tests) and
`internal/harness/harness_test.go` `TestHarnessTwoPhaseSignInExchange`
(real loopback HTTPS to `fakemozilla` through the harness transport; request
set recorded: status ×3, fxa-credentials grant ×1, session destroy ×1,
unexpected 0). Real FxA behaviour: NOT TESTED (no Mozilla traffic by rule).
