# Third-party notices

Components linked into `libfoxcore.so` (core_api 2, branch `m4-guardian-core`;
from `go list -deps ./cmd/libfoxcore` for GOOS=android):

| Component | Version | License | Text |
|---|---|---|---|
| Go standard library and runtime | go1.27.2 | BSD-3-Clause | `LICENSES/Go-LICENSE` |
| Arman VPN client core (selected packages, `third_party/arman/core`) | v1.0.24 `dbceb19e` | GPL-3.0-only | `third_party/arman/core/LICENSE` |
| refraction-networking/utls | v1.8.2 | BSD-3-Clause | `LICENSES/utls-LICENSE` |
| quic-go/quic-go (linked through the proxy package; HTTP/3 not reachable in api 2) | v0.59.0 | MIT | `LICENSES/quic-go-LICENSE` |
| quic-go/qpack | v0.6.0 | MIT | `LICENSES/qpack-LICENSE.md` |
| golang.org/x/net, x/crypto, x/sys, x/text | v0.59.0, v0.57.0, v0.48.0, v0.42.0 | BSD-3-Clause (identical texts) | `LICENSES/golang-x-LICENSE` |
| andybalholm/brotli | v1.0.6 | MIT | `LICENSES/brotli-LICENSE` |
| klauspost/compress (fse, huff0, zstd, snapref, xxhash) | v1.17.4 | BSD-3-Clause (and the notices in its LICENSE) | `LICENSES/klauspost-compress-LICENSE` |
| Android NDK sysroot (bionic stub libs, crt objects; compiler-rt builtins with NDK clang) | r26d (26.3.11579264) | Apache-2.0 / BSD / NCSA (per NDK `NOTICE`) | build-time |

Not linked (desktop-only upstream deps, not vendored): sagernet/sing-tun,
sing, gvisor, fyne systray, go-winio, winres, x/term, x/mobile.
