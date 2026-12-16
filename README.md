# AETHONE Fox core

> **Unofficial — not Mozilla.** This project is not made, endorsed or supported
> by Mozilla. It is a GPL-3.0 core for the optional "Fox" provider of
> [AETHONE](https://github.com/CHAKCAAD/AETHONE). Use only accounts you are
> authorised to use and respect Mozilla's terms.

Status: **Milestone 1 — proof of concept.** The library loads, exposes a JNI
surface and runs a loopback SOCKS5 listener with mandatory per-session
credentials. It does **not** talk to Mozilla yet (no Firefox Account, no
Guardian, no MASQUE). Upstream protocol code (Arman VPN v1.0.24) is pinned in
`UPSTREAM.json` but not vendored yet.

## What is in here

| Path | What |
|---|---|
| `cmd/libfoxcore/` | `-buildmode=c-shared` entry: C exports `FoxVersion/FoxApiLevel/FoxStart/FoxStop/FoxStatus/FoxFree` + `jni.c` shim for `com.chakcaad.aethone.fox.FoxNative` |
| `internal/host/` | process-wide engine, JSON config/status (`core_api = 1`) |
| `internal/socks5/` | SOCKS5, RFC 1929 auth only, 127.0.0.1 only, TCP CONNECT only (UDP ASSOCIATE/BIND → `0x07`) |
| `internal/manifest/` | manifest schema 1, canonical encoding, ECDSA-P256 sign/verify (reference for the Kotlin verifier) |
| `tools/foxsign/` | `keygen`, `manifest`, `sign`, `verify`, `pubinfo` |
| `tools/elfcheck/` | release gate: ABI, ET_DYN, PT_LOAD align ≥ 16 KB, no TEXTREL, DT_NEEDED allow-list, exports |
| `scripts/build-android.sh` | per-ABI build (NDK r26d clang; `FOX_CC_MODE=sysroot` for hosts without NDK prebuilts) |
| `.github/workflows/release-core.yml` | test → build ×3 ABIs (+ reproducibility check) → manifest → sign (environment secret) → verify → optional draft release |
| `keys/` | public keys only (see `keys/README.md` for generation, rotation, revocation) |

## Build

```
# tests (host)
CC=clang go test ./...            # cgo needed only for ./cmd/libfoxcore vet

# one ABI (CI path, NDK prebuilt clang)
ANDROID_NDK_HOME=/path/to/android-ndk-r26d scripts/build-android.sh arm64-v8a 0.1.0

# hosts without NDK prebuilt toolchains (e.g. linux-aarch64): system clang+lld + NDK sysroot
FOX_CC_MODE=sysroot ANDROID_NDK_HOME=... scripts/build-android.sh arm64-v8a 0.1.0
```
Output: `dist/<abi>/libfoxcore.so` (+ `.sha256`). ABIs: `arm64-v8a`, `armeabi-v7a`, `x86_64`; API floor 24.

## JNI / C contract (core_api 1)

| Kotlin (`FoxNative`) | C export | Returns |
|---|---|---|
| `nativeVersion()` | `FoxVersion()` | version string |
| `nativeApiLevel()` | `FoxApiLevel()` | `1` |
| `nativeStart(cfgJson)` | `FoxStart(cfg)` | status JSON |
| `nativeStop()` | `FoxStop()` | status JSON |
| `nativeStatus()` | `FoxStatus()` | status JSON |

Config: `{"listen_host":"127.0.0.1","listen_port":1823,"socks_username":"<≥8 random>","socks_password":"<≥16 random>"}`
(unknown fields are rejected; there is no UDP switch in v1).
Status: `{"ok":true,"state":"running","engine":"fox","version":"…","api":1,"listen":"127.0.0.1:1823","tcp_only":true,"stats":{…}}`.
Credentials are never echoed or logged.

## Manifest

`fox-manifest.json` (canonical bytes, signed as-is) + `fox-manifest.json.sig`:

```json
{"schema":1,"engine":"fox","key_id":"fox-…","serial":1,"version":"0.1.0","core_api":1,
 "issued_at":1765000000,"expires_at":1772776000,
 "source":{"repo":"https://github.com/CHAKCAAD/AETHONE-fox-core","commit":"<40-hex>","upstream":"armanlife/arman-vpn-client@dbceb19e…"},
 "revoked_key_ids":[],"revoked_serials":[],
 "artifacts":[{"abi":"arm64-v8a","url":"https://…/libfoxcore-0.1.0-arm64-v8a.so","sha256":"<64-hex>","size":3600000,
               "min_api":24,"min_app_version":9,"page_align":16384}]}
```
```json
{"alg":"ECDSA_P256_SHA256","key_id":"fox-…","sig":"<base64 ASN.1 DER>"}
```
Times are Unix seconds (UTC). `serial` is strictly increasing across releases;
clients refuse any manifest with a lower serial than the highest they have
accepted (anti-downgrade). `min_app_version` is AETHONE's pubspec build number
(`versionCode % 1000`).

## Licensing

GPL-3.0 (`LICENSE`). See `NOTICE.md`, `THIRD_PARTY_NOTICES.md`,
`docs/corresponding-source.md`. AETHONE itself is AGPL-3.0; the core stays a
separate GPL-3.0 artifact with its own corresponding source.
