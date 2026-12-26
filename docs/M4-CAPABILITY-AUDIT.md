# M4 capability audit — PoC libfoxcore vs Arman/Fox upstream (and what M4 adds)

Date: 2026-12-26. Branch `m4-guardian-core` (local, unpushed).
Evidence keys:

* **P:** `AETHONE-fox-core` at `a2be007` (the core_api-1 PoC), path:line.
* **A:** Arman VPN client at `dbceb19e` (v1.0.24; tree `3f5272ad…`, identical to
  `d42be75`), path:line. The same files are vendored byte-identical under
  `third_party/arman/core/` (see `UPSTREAM.json`).
* **M4:** this branch, path:line or test name.

"UNKNOWN" = not provable from source or from a local run (no Mozilla account,
no device, no live traffic was used).

## 1. Table

| # | Capability | (a) PoC libfoxcore (core_api 1) | (b) Arman / Fox upstream | M4 (core_api 2, this branch) |
|---|---|---|---|---|
| 1 | **Talks to Mozilla at all** | No. CONNECT is dialled directly with `net.Dialer` (P:internal/socks5/server.go:106). | Yes: FxA → Guardian ProxyPass → Fastly CONNECT proxy (A:core/internal/fxa/fxa.go:23, guardian/guardian.go:21,55-60, proxy/controller.go:153). | Yes, mode `guardian` (M4:internal/host/host.go `Start`, third_party/arman/core/aethonebridge/bridge.go `Start`). Mode `direct` = PoC behaviour. |
| 2 | **HTTP/1.1 CONNECT** | n/a | Yes, one TLS connection per tunnel; used when H2 itself fails (A:core/internal/proxy/upstream_h1.go:24-34, transport.go:11-27). | Yes (vendored). Test `TestGuardianHTTP1Transport`, `TestGuardianH2FallsBackToH1`. |
| 3 | **HTTP/2 CONNECT** | n/a | Default (A:core/internal/proxy/transport.go:28,41-55; upstream_h2.go:79-120). | Yes, default (`TestGuardianEndToEndH2`). |
| 4 | **HTTP/3 (QUIC) CONNECT** | n/a | Experimental, only when chosen, never auto-tried (A:core/internal/proxy/transport.go:18-21; upstream_h3.go:30-67). | Not exposed: `transports` accepts only `h2`,`h1` (bridge.go `ValidateTransports`); the code is linked (proxy package) but unreachable. |
| 5 | **MASQUE CONNECT-UDP (RFC 9298)** | No (UDP ASSOCIATE → `0x07`, P:internal/socks5/server.go:309). | Yes, over **HTTP/2 extended CONNECT** (RFC 8441) with DATAGRAM capsules (RFC 9297), own H2 client, path `/.well-known/masque/udp/<host>/<port>/` (A:core/internal/proxy/udp_h2.go:24-35, 839). Not over H3 (no datagram code in upstream_h3.go). | **Not implemented** (`"udp":false`, UDP ASSOCIATE → `0x07`). The upstream UDP code is vendored but not wired (see §3). |
| 6 | **TCP ports allowed** | Any (direct). | Mozilla carries only **80, 443, 8080, 8443**; others answered 502 (measured 2026-10-10) (A:core/internal/proxy/session.go:74-82). Upstream refuses nothing locally. | Same set; other ports refused **locally** with SOCKS `0x02` before contacting Mozilla (`allowed_tcp_ports` in status; `TestGuardianPortPolicyAndUDP`). |
| 7 | **UDP ports allowed** | None. | 80, 443, 3478, 8080, 8443, 49152-65534; refused e.g. 53, 123, 500, 1194, 4500, 19302, 1024-49151 (measured 2026-10-30) (A:core/internal/proxy/udp.go:48-54). | None (TCP only). |
| 8 | **DNS — control plane** | System resolver (Go `net`) for direct dials. | DoH `1.1.1.1/8.8.8.8/9.9.9.9` "Automatic", optional system fallback (A:core/internal/config/config.go:434-442; resolver/resolver.go:98-115). | Same default list, configurable (`guardian.dns`, `dns_system_fallback`). |
| 9 | **DNS — client port 53** | SOCKS domain targets resolved locally by `net.Dialer` (direct). | Mozilla does not carry 53; client UDP/53 answered locally by DoH through Mozilla (A:core/internal/proxy/udp.go:351-353, 428-431; dns.go). | No UDP. SOCKS ATYP domain is forwarded unresolved in the CONNECT authority ⇒ Mozilla resolves it (`TestGuardianEndToEndH2` asserts the proxy saw `echo.fixture.invalid:443`). AETHONE's zeptun fake-IP DNS + domain CONNECT covers port 53. |
| 10 | **IPv4 / IPv6** | Listener `tcp4` on 127.0.0.1 (P:internal/socks5/server.go:109); IPv6 literal targets dialled directly. | Upstream connections: `ip_version` auto/dual/ipv6_first/ipv4/ipv6 (A:core/internal/proxy/ipversion.go:18-28). Whether Mozilla's proxy CONNECTs to IPv6 destinations: **UNKNOWN**. | Listener unchanged (`tcp4`, 127.0.0.1). IPv6 literal targets are forwarded as `[v6]:port` (untested against Mozilla: UNKNOWN). Upstream `ip_version` left at its default ("auto"); not configurable in api 2. |
| 11 | **TUN** | None (SOCKS only). | sing-tun/gvisor stack on desktop (A:core/internal/tunstack/*), hev-socks5-tunnel on Android (A:core/mobile/mobile.go:26,34-53). | None by design: AETHONE's zeptun TUN → this SOCKS5. TUN packages not vendored (UPSTREAM.json `excluded`). |
| 12 | **Auth — browser sign-in session token** | None. | WebView captures `sessionToken` from the FxA WebChannel `fxaccounts:login` (A:app/lib/ui/browser_signin.dart:157-198), exchanged with Hawk at `/oauth/token` grant `fxa-credentials` (A:core/internal/fxa/fxa.go:431-487). | Core accepts `guardian.credential.session_token` and exchanges it (`fxa.OAuthToken`); refresh token returned via `FoxTakeCredential` (`TestGuardianSessionTokenExchangeAndTakeCredential`). WebView UI = Android side. |
| 13 | **Auth — password + email code / TOTP / unblock / CAPTCHA** | None. | `fxaLogin` (fxa.go:239-316), `fxaVerifySession` (:318), `VerifyTOTP` (signin.go:106), unblock (signin.go:73-91), Fastly PoW + human CAPTCHA solver (signin.go:153-167, challenge.go). | Not exposed (code vendored in `fxa`, unreachable from the bridge). Browser sign-in is the chosen path. |
| 14 | **Auth — OAuth PKCE** | None. | S256 code flow fallback after a 406 challenge (A:core/internal/fxa/oauth_code.go:21-38). | Vendored and reachable inside `fxa.OAuthToken`'s 406 recovery; not tested locally beyond upstream's own suite. |
| 15 | **Auth — refresh** | None. | `/oauth/token` grant `refresh_token`, keeps old refresh token if none returned, OAuth-endpoint fallback after 406 (A:core/internal/fxa/fxa.go:517-583); access token refreshed 2 min before expiry (proxy/auth.go:12,60-66). FxA client id `5882386c6d801776` = Firefox desktop (fxa.go:25-26). | Same code; credential held only in memory (`aethone_memauth.go`). |
| 16 | **Guardian ProxyPass** | None. | `GET /api/v1/fpn/token` bearer, JWT claims anchored to receive time (A:core/internal/guardian/guardian.go:55-118, pass.go:79-96); 5xx/transport retry 500 ms doubling in 30 s (proxy/proxypass.go:25-73); 401 → refresh, 403 → activate (proxypass.go:113-149). | Same (`proxy.AcquireMemoryPass` wraps the unexported upstream functions). |
| 17 | **Quota** | None. | `X-Quota-Limit/Remaining/Reset/Unlimited` (A:core/internal/guardian/usage.go:11-62); HEAD quota checks near the switch point (proxy/renewal.go:680-775). | Reported in status `quota` (limit/remaining/reset); on a 429 Start fails `E_QUOTA` with quota (`TestGuardianErrorsAreClassified/quota`). |
| 18 | **451 region handling** | None. | `ErrRegionUnavailable` (A:core/internal/guardian/errors.go:33,66); doubled-leading-slash retry (region_recovery.go:69-82); token alternate routes with ClientHello fragmentation (alternate.go:34-49); optional shared/personal relays (region_recovery.go:22-27, evasion/relay.go). | `E_REGION`. Doubled-path retry **off by default**, opt-in `doubled_path_retry` (one-line adaptation, `TestGuardianDoubledPathRetryIsOptIn`). Alternate direct routes kept (upstream default, only to Mozilla/Fastly). No relays: `SetRegionRecovery` never called, no relay key stamped. |
| 19 | **Account rotation / multi-session** | None. | Multi-account pool, switch at 95 % (A:core/internal/config/config.go:41; accounts/manager.go:49-60; proxy/accounts.go:95-246), on-disk store (accounts/store.go). | **Single account** per session. `credential` swap via `FoxRefresh` keeps tunnels (`TestGuardianRenewalAndCredentialSwapKeepTunnels`); rotation policy = app-side or a later milestone. |
| 20 | **Renewal without dropping tunnels** | n/a | Pass renewed before expiry; token updated in place or new session swapped while old drains (A:core/internal/proxy/renewal.go:227-290, 649-678; controller.go:442-463, 663-680). | Same loops run (`RunRenewalLoop`, `RunQuotaMonitorLoop`); `FoxRefresh{renew}` forces one; tunnel survives renew + credential swap in test. Behaviour against real Fastly session-token updates: UNKNOWN (no live test). |
| 21 | **Failover** | n/a | Transport strikes (2) H2→H1 (transport.go:31-35); server failover within a location after 3 failures (failover.go:26,153-236); spare/last-resort edges (edge.go). | First up to 4 servers of the location tried at start; upstream `ServerFailover` active with selection file disabled (`NewServerFailover("")`, never written). Edge/spare logic vendored, default. |
| 22 | **Reconnect on network change** | n/a | `Controller.Reconnect`, `RetryNow` (A:core/internal/proxy/controller.go:485-540). | `FoxRefresh{network_changed}` → `ResetTransport`+`RetryNow`+`Reconnect` (tested). |
| 23 | **Config params** | `listen_host`, `listen_port`, `socks_username`, `socks_password` (P:internal/host/host.go:44-49). | Large desktop config (A:core/internal/config/config.go). | §3 of `docs/CORE-API-2.md`. |
| 24 | **Android / ABI / cgo** | c-shared via cgo + JNI shim, NDK r26d API 24, 16 KB `max-page-size`, ELF gate (P:scripts/build-android.sh:27,40,71; tools/elfcheck/main.go:37-50). Go 1.27.2 (P:go.mod:5). | gomobile `.aar` (`gomobile bind -androidapi 24`, A:core/mobile/mobile.go:7); Go 1.27.2 (A:core/go.mod:3). | Same c-shared path; 7 JNI exports (2 new). arm64 built with an **evaluation** toolchain (zig cc + NDK r26d sysroot) — PT_LOAD all 0x4000, elfcheck PASS; NDK-clang build not run here (see report). |
| 25 | **Native deps + licences** | Go stdlib only (BSD-3). | utls v1.8.2 (BSD-3), quic-go v0.59.0 + qpack v0.6.0 (MIT), x/net v0.59.0, x/crypto v0.57.0, x/sys v0.48.0, x/text v0.42.0 (BSD-3), brotli v1.0.6 (MIT), klauspost/compress v1.17.4 (BSD-3 etc.), plus desktop-only sing-tun/gvisor/systray/winio (A:core/go.mod). | The first list only (linked; `go list -deps`), licence texts in `LICENSES/`. No C libraries besides bionic (`DT_NEEDED` liblog, libc, libdl). |
| 26 | **CPU / RAM** | PoC .so 3.4 MB (P11 report). | UNKNOWN on Android (no measurement in upstream). | Indicative, build host (linux-arm64, 2 vCPU), **not Android**: .so 11.6 MB (android arm64, stripped, zig-evaluation build); Python process RSS +2.9 MB after `dlopen`, +9.6 MB after a direct start; Go heap 1.2 MB after a guardian start, 47 MB with 64 open tunnels **including the in-process fixture proxy's buffers** (upper bound); 256 MiB echoed both ways through core+fixture in 0.46 s with 0.88 s process CPU (TLS on both ends in one process) — `FOX_MEASURE=1 go test -run TestMeasure ./internal/host`. On-device CPU/RAM/battery: UNKNOWN. |
| 27 | **Secrets on disk / in logs** | SOCKS creds never echoed (P:internal/host/host.go:67). | Credentials stored as plaintext JSON files, password key next to them (A:core/internal/accounts/password.go:22-27; core/README.md:83); logs mask e-mail (logx/log.go). | Never written by the core: verified by `TestGuardianWritesNothingToDiskAndLogsNoSecret` (cwd/HOME/XDG/TMPDIR stay empty; captured upstream log has no token or pass); upstream log → `io.Discard`; error text redacted. |

## 2. What the M4 engine is, precisely

`FoxStart{mode:"guardian"}` → `aethonebridge.Start`:
1. installs the DoH resolver, the 451 doubled-path switch, discards upstream logs;
2. builds an in-memory credential (session token → `fxa.OAuthToken`, or refresh token);
3. `proxy.AcquireMemoryPass` = upstream `FreshRuntimeAuth` + `fetchProxyPassCtx` + 401/403 recovery + quota check;
4. server = `guardian.server` or Mozilla's Remote Settings list (`serverlist.Fetch`) filtered to the location (`proxy.LocationCandidates`);
5. `proxy.NewController` (H2 → H1 order, one upstream session) on the first of up to 4 servers that connects, bounded by `start_timeout_ms` and cancellable by `FoxStop`;
6. starts upstream `RunRenewalLoop` / `RunQuotaMonitorLoop`;
7. then binds the loopback RFC 1929 SOCKS5 whose CONNECT = `Controller.OpenTunnel(authority)`.

## 3. Not done / honest gaps

* **UDP** (CONNECT-UDP over H2 exists upstream, `proxy/udp.go`, `udp_h2.go`, `socks_udp.go`): not wired. Doing it cleanly needs SOCKS UDP ASSOCIATE in our server, the port allow-list (row 7), local DoH answering for 53, and zeptun's UDP allow-list — a milestone of its own.
* **IPv6** destinations through Mozilla: UNKNOWN; upstream `ip_version` not configurable.
* **Multi-account rotation**: not in the core (single credential); upstream `AccountPool` needs its on-disk `accounts.Store` — would need an in-memory store adaptation.
* **HTTP/3**: not exposed.
* **Password/TOTP/unblock/CAPTCHA sign-in**: not exposed (browser sign-in instead).
* **Sign-in proxy for the WebView** (A:core/internal/signinproxy): not vendored yet.
* **Live behaviour against Mozilla** (real JWTs, real Fastly H2 token updates, 406 challenges, Remote Settings format, 451 from Iran): UNKNOWN — every test here uses local fixtures.
* Compiled-in but unreachable upstream code (WARP session, shared-relay authorisation without a key, H3, UDP): listed in `UPSTREAM.json` `notes`.
