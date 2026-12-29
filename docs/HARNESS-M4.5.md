# M4.5 emulator harness — a TEST build of the core against a loopback fake Mozilla

Status: test-only, branch `m4.5-harness` (from the attested source commit
`2ebf39d` = tag `v0.2.0-guardian.1`). Nothing on this branch changes the
release build: no file of the release graph is modified, the release
workflow passes no build tags, and the published `v0.2.0-guardian.1` assets
stay the only cores AETHONE packages for users.

## Why

The released core has no hook for a fake Mozilla on Android (by design: FxA's
OAuth URL is fixed, the control plane uses DoH, the upstream proxy TLS uses
system roots). AETHONE's M4.5 emulator rows need a full guardian SUCCESS path
(FxA refresh + rotation, Guardian ProxyPass, CONNECT proxy over TLS, data
through the SOCKS listener and the TUN) without any request to the real
Mozilla services. This is option 1 of RUNTIME-HARNESS.md §5.2.

## What is added (all new files)

| File | Built into | Purpose |
|---|---|---|
| `internal/harness/harness.go` | harness `.so` only (imported by the tagged file) | `Install(ca, cp)`: control-plane transport that sends EVERY FxA/Guardian/Remote-Settings request to ONE loopback address over TLS verified against the run's test CA (original host recorded in `X-Harness-Original-Host`); upstream proxy roots = ONLY the test CA; capability `test_harness`. Fails closed (deny-all control plane, empty upstream roots) on a non-loopback address or a missing CA. |
| `cmd/libfoxcore/harness_foxharness.go` | `go build -tags foxharness` only | `init()` → `harness.InstallFromBuild(main.harnessCA, main.harnessCP)` (values stamped by `-ldflags -X`). |
| `internal/fakemozilla/fakemozilla.go`, `cmd/fakemozilla/main.go` | separate test binary | loopback fake: FxA token endpoints (`refresh_token` with optional rotation/revocation, `fxa-credentials`, `authorization_code` + PKCE S256), Guardian `/api/v1/fpn/{token,status,activate}`, a TLS CONNECT proxy (h2 + http/1.1) that answers every tunnel itself (HTTP → `FAKEMOZILLA-OK …`, else echo) and never dials out, a plain-HTTP control endpoint (`/state`, `/knob`, `/signin`, `/authorize`, `/health`). Records hold token fingerprints, never values. `-gen DIR` writes a per-run CA + leaf (CA key never written). |
| `internal/harness/harness_test.go` | tests | end-to-end in one process over real loopback sockets: start with a mock sign-in token, rotation during START, TAKE = newest token, ACK, SOCKS→CONNECT→`FAKEMOZILLA-OK`, second rotation on renew, every request recorded with the host the core meant (`api.accounts.firefox.com/v1/oauth/token`, the Guardian endpoint `/api/v1/fpn/token`), zero unexpected requests, no token in Status; fail-closed Install; **`go list -deps ./cmd/libfoxcore` without tags does not contain `internal/harness`, with `-tags foxharness` it does.** |
| `scripts/build-harness-android.sh` | — | builds `dist-harness/<abi>/libfoxcore.so` (tag `foxharness`, CA + loopback cp stamped, same NDK flags and `tools/elfcheck` gate as release) and the static `fakemozilla` for the device shell. Refuses a non-loopback cp and a PEM that contains a private key. |

## Safety properties

* Release graph untouched: `cmd/libfoxcore/{main.go,jni.c}`, `internal/host`,
  `third_party/` unchanged; the harness file is excluded without the tag.
* The harness `.so` reports version `0.2.0-guardian.1` (so AETHONE's load
  contract accepts it in a DEBUGGABLE test build) **plus** capability
  `test_harness`; AETHONE refuses that capability in a non-debuggable build,
  and its packaging gate only accepts a harness core in the dispatch-only
  emulator job (`FOX_CORE_LOCK_MODE=harness`, debug variant only).
* No real Mozilla host can be reached through the harness: the transport
  dials only the configured loopback address; the upstream roots are only the
  per-run CA; the CA's key is never written to disk.

## Run

```
go test -count=1 ./internal/harness/ ./internal/fakemozilla/
fakemozilla -gen /tmp/fm && ANDROID_NDK_HOME=… scripts/build-harness-android.sh x86_64 /tmp/fm/ca.pem 127.0.0.1:18443
```
