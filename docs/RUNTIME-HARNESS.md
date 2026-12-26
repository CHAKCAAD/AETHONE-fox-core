# Runtime harness — core_api 2 against a fake Mozilla

Status: test-only, branch `m4.1-runtime-harness`; all known bugs fixed and
the harness strict on `m4.2-credential`. Nothing here is linked into
`libfoxcore.so`; no real Mozilla account and no real Mozilla traffic is used.

## 1. What runs

`internal/host/runtime_harness_test.go` drives the **real** core in-process:

| Layer | Code exercised | Fake? |
|---|---|---|
| core host (Start/Stop/Status/Refresh/TakeCredential) | `internal/host/host.go` | real |
| loopback RFC 1929 SOCKS5 listener | `internal/socks5/server.go` | real |
| Guardian engine (FxA auth, ProxyPass, renewal/quota loops, H2/H1 CONNECT sessions) | `third_party/arman/core/aethonebridge` + vendored upstream `internal/{proxy,fxa,guardian,…}` | real |
| FxA OAuth, Guardian `/api/v1/fpn/token` | `internal/fixture/mozilla.go` via `bridge.SetControlPlaneTransport` (in-process `http.RoundTripper`) | **fake** |
| Mozilla CONNECT proxy (TLS, HTTP/2 + HTTP/1.1) | `httptest` TLS server on 127.0.0.1, trusted via `bridge.SetUpstreamRoots` | **fake** |
| destination | loopback echo server behind the fake proxy (`echo.fixture.invalid`, never resolved locally) | **fake** |

Fixture knobs added for the harness: `RotateRefresh` / `RevokeOnRotate` (FxA
refresh-token rotation), `OAuthStatus` (force an FxA HTTP status),
`ProxyStatus` (force a CONNECT status), `Rotated()`; M4.2: `AccessTTL`
(access-token lifetime, to force refreshes), `OAuthDelay` (an FxA answer that
arrives late, after Stop), `DenyAll`.

Network safety (M4.2): `internal/host` has a `TestMain` that installs
`fixture.DenyAll` as the control-plane transport before any test runs, and the
fixture's cleanup re-installs `DenyAll` instead of the real transport, so an
engine goroutine that outlives its test cannot reach a real Mozilla host. A
non-default transport also disables upstream's direct-HTTP/2 OAuth retry,
the renewal tunnel and Guardian's alternate token routes (all gated on
`controlplane.UsesDefaultTransport()`). Every guardian test passes
`endpoint=https://guardian.fixture.invalid` and `server=<fixture proxy>`, so
the Remote Settings server list is never fetched.

Run: `go test -count=1 -run Harness -v ./internal/host/`
(CI runs it as part of `go test -race ./...` in `release-core.yml` → `test`).

M4.2: the "KNOWN BUG" soft path and `FOX_HARNESS_STRICT` are gone; every
§3 finding is fixed and asserted strictly (§3 keeps the history). The
credential-contract tests are in `internal/host/credential_test.go`.

## 2. Coverage (beyond `guardian_test.go`, which is not duplicated)

| Test | Proves |
|---|---|
| `TestHarnessGateStartGuardianStatus` | guardian START with gate creds `aethone` + 64-hex password; every Status field's value (state, mode, api, listen, tcp_only/udp, allowed ports, upstream, quota incl. reset_at, pass, last_error, credential_seq, stats); echo round trip; no secret in replies |
| `TestHarnessSocksAuthGate` | RFC 1929: wrong/case-changed/prefix/suffix password, wrong/case user, PLEN 0, no-auth-only (0xFF), GSSAPI-only, SOCKS4 all refused and closed; no-auth+userpass picks userpass; rejected clients never reach Mozilla; `AuthFailed` counts |
| `TestHarnessDataPlaneBulkConcurrent` | 4 concurrent tunnels × 1 MiB random data, SHA-256-exact round trip, over HTTP/2 and HTTP/1.1 CONNECT; authority sent unresolved |
| `TestHarnessRefreshShapes` | same-token refresh (seq unchanged, tunnel kept), combined `network_changed+renew`, malformed requests → `E_CONFIG` without touching the session |
| `TestHarnessCredentialSeqRotationAndStopStart` | gen counts FxA outputs (the app's own start token is not newest once FxA rotated it); TakeCredential returns the rotated token, idempotent; swap + rotation; **Stop keeps the unacked token**; revoked token → `E_AUTH` and a failed Start changes nothing held; ACK; same-process restart with the same token does not bump gen |
| `TestHarnessCredentialSeqAcrossSimulatedProcessRestart` | resets package state as a fresh `dlopen` would (new instance, gen 0); ACK to the dead instance → `instance_mismatch`; `(instance, gen)` disambiguates the gen collision of §3.3 |
| `TestHarnessRefreshWithRejectedCredential` | refused Refresh credential → `E_AUTH`, session and open tunnel survive, held token unchanged (§3.1), the next renew works with the previous credential and new tunnels open (§3.2) |
| `TestHarnessStartErrorMapping` | FxA 401 → `E_AUTH`; FxA 500 / session-exchange 503 → `E_UPSTREAM`; Guardian persistent 401 → `E_AUTH`; Guardian 500/503 → `E_UPSTREAM` (after ~15.5 s of upstream retries); pass with `X-Quota-Remaining: 0` → `E_QUOTA` with quota; no CONNECT on control-plane failure |
| `TestHarnessFxA451Region` | FxA 451 → `E_REGION`, detail `region` (§3.4) |
| `TestHarnessRuntimeErrorMappingAndRecovery` | renewal while running: Guardian 429/451/403/500 → `E_QUOTA`/`E_REGION`/`E_AUTH`/`E_UPSTREAM`, session keeps running, open tunnel keeps working, `last_error` set then cleared by a good renewal |
| `TestHarnessConnectRefusalReplies` | proxy 403/407/502 → SOCKS REP `0x02` (contract), 503 → `0x02` (observed; contract only says "not success"); session survives |
| `TestHarnessStartTimeout` | `start_timeout_ms=1500` against a TCP blackhole returns in ~1.5 s, `E_UPSTREAM` (detail `unreachable`), not stuck in `starting`, no goroutine leak once the abandoned dial ends |
| `TestHarnessShutdownReleasesEverything` | fixed `listen_port`; Stop closes tunnels, idle and half-open clients; port re-bindable; goroutines back to baseline; 15 start/stop cycles on the same port without growth |
| `TestHarnessBindFailureIsConfigError` | busy port → `E_CONFIG`, engine opened before the bind is closed (no leak); nothing held afterwards (§3.5) |

## 3. Findings (characterized by the M4.1 harness; all FIXED in M4.2)

Fixes on `m4.2-credential`: 1 → `Refresh` stages the app credential and
stores it only when `UpdateCredential` adopted it; 2 → `ReplaceAuth` fetches
the pass with the new auth before assigning `c.auth`; 3 → per-process
`instance` + `gen` (CORE-API-2 §9); 4 → `bridge.Classify`/`FailureCode` map
FxA 451 to `E_REGION`/`region`; 5 → the start token is staged and stored only
on success. Also: gen no longer increments on a Start with the held token,
`guardian.country` must be two ASCII letters, `redact` never splits UTF-8.

1. **Refresh stores an unverified credential.** `host.go` `Refresh` calls
   `setCredential` (line 631) before `engine.UpdateCredential` (line 633). When
   FxA refuses the new token (`E_AUTH`), `credential_seq` has already advanced
   and `TakeCredential` returns the **refused** token. An app that re-takes on
   every seq change overwrites its good Keystore token with a dead one.
2. **Engine renews with the refused credential.** Vendored
   `internal/proxy/aethone_memauth.go:73` `ReplaceAuth` assigns `c.auth` before
   the pass fetch succeeds, so after a refused swap the next renewal fails
   `E_AUTH` although the previous credential was valid (open tunnels keep the
   old pass until it expires).
3. **credential_seq is per process; the contract compares it across
   processes.** `host.go:200` `credSeq` starts at 0 on every load;
   `CORE-API-2.md:118` tells the app to compare with "the value the app stored
   with its last saved token", which came from an earlier process. Process 1:
   seq 2 holds B (saved). Process 2 starts with B, FxA rotates to C: seq is 2
   again → app sees no change and never takes C. Safe protocol today: call
   `TakeCredential` once after every successful Start and compare later
   statuses with that seq. Core fix options: a random per-process epoch in the
   Status/Credential replies, or seq seeded from the app.
4. **FxA HTTP 451 → `E_UPSTREAM`, contract says `E_REGION`**
   (`CORE-API-2.md:146`). `aethonebridge/bridge.go` `Classify` (line 486) only
   recognizes `guardian.ErrRegionUnavailable`; the vendored fxa client has no
   451 sentinel. Guardian 451 is correct.
5. **A failed Start keeps its start credential** (`host.go:502-503` run before
   `engineStart`; no `clearCredential` on the error paths). After `E_AUTH` or a
   bind failure `TakeCredential` is `ok:true` with the start token and seq is
   bumped. Low impact (it is the token the app just gave), but it breaks the
   expectation that a failed Start leaves nothing held, and bumps seq for nothing.

Observations (not bugs): Guardian 5xx at start costs ~15.5 s of upstream
retries before `E_UPSTREAM` (inside `start_timeout_ms`); a proxy 503 maps to
REP `0x02`; PLEN 0 is dropped without an RFC 1929 status byte (PLEN 0 is
outside RFC 1929, connection is closed — acceptable).

## 4. What in-process cannot prove

* Real process death: `simulateProcessRestart` resets package globals; it does
  not prove anything about `dlopen`, JNI string handling, `FoxFree`, Go runtime
  re-initialisation, or the kernel reclaiming sockets of a killed `:fox`
  process (an in-process Stop is a graceful close, not a SIGKILL).
* `-race` coverage of the cgo/JNI boundary, Android's DNS, `SO_MARK`/VPN
  routing, Doze/app-standby, and real TLS fingerprints against Fastly.
* Anything about real Guardian/FxA behaviour (rotation policy, real 451, real
  quota headers): **real Guardian upstream: NOT TESTED** by design.

## 5. Android-side harness (design only; AETHONE repo not modified)

Goal: run the shipped `libfoxcore.so` in the `:fox` process through
`com.chakcaad.aethone.fox.FoxNative` and prove start/auth/data plane/stop on a
device or emulator without a Mozilla account.

**5.1 Direct mode (no fake needed — can be built now).** Instrumented test
(`androidTest`, `@RunWith(AndroidJUnit4)`) bound to a test service declared
with `android:process=":fox"`, so it loads the library in the same process
layout as production. Steps: `nativeApiLevel()==2`; `nativeStart` with
`{"listen_port":0,"socks_username":"aethone","socks_password":<64-hex SecureRandom>}`;
parse `listen`; Kotlin RFC 1929 client: wrong password / no-auth refused;
CONNECT (ATYP 1) to an in-test `ServerSocket` echo on 127.0.0.1; byte-exact
1 MiB round trip; `nativeStop`; re-bind the port; repeat 20 cycles and read
`/proc/self/fd` count and `/proc/self/status` Threads before/after.

**5.2 Guardian mode needs a fake Mozilla the .so can reach.** The production
library has no hook for this, deliberately: FxA's OAuth URL is fixed, the
control plane uses DoH/system DNS, and the upstream TLS uses system roots.
`guardian.endpoint` and `guardian.server` are configurable, FxA is not, and a
fake proxy's certificate would not be trusted. Options, best first:

1. **Harness build of the core** (`go build -tags foxharness`, separate
   artifact name e.g. `libfoxcore-harness.so`, never signed with the release
   key, never in a manifest): a build-tagged file adds `FoxHarnessConfig(json)`
   that calls `bridge.SetControlPlaneTransport` (pointing FxA + Guardian at a
   base URL) and `bridge.SetUpstreamRoots` (a test CA PEM). The release build
   must be checked (`tools/elfcheck`) to not export `FoxHarnessConfig`.
2. The fake Mozilla runs **on the host** (this repo's `internal/fixture`
   wrapped in a tiny `cmd/fakemozilla` binary: TLS H2/H1 CONNECT proxy + FxA +
   Guardian over HTTPS with a generated CA) reached via `adb reverse
   tcp:PORT tcp:PORT`, or **on the device** as a Go test binary pushed with
   `adb push` (no app change).
3. The instrumented test then runs the same matrix as §2 through JNI:
   START guardian with gate creds, Status fields, SOCKS accept/reject,
   CONNECT to `echo.fixture.invalid:443` with byte-exact echo, `nativeRefresh`
   (renew / network_changed / credential), `nativeTakeCredential` + seq across
   rotation, then **real process restart**: `Process.killProcess` of `:fox`
   (or `am kill`), rebind the service, assert seq restarts (§3.3) and the port
   is free; error knobs set over a control endpoint of the fake.
4. Evidence to collect: JSON replies (redacted), logcat of `:fox` scanned for
   secrets, fd/thread counts, and `dumpsys meminfo` for the `:fox` process.

Not acceptable: installing a user CA or redirecting DNS on a real device (does
not exercise the production trust path honestly and leaks into other apps).
