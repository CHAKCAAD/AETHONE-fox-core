# Third-party notices

Components linked into `libfoxcore.so` (Milestone 1 / PoC build):

| Component | Version | License | Notes |
|---|---|---|---|
| Go standard library and runtime | go1.27.2 | BSD-3-Clause | Statically linked into every build. License text: https://go.dev/LICENSE (copy shipped as `LICENSES/Go-LICENSE` in release bundles). |
| Android NDK sysroot (bionic headers/stub libs, compiler-rt builtins) | r26d (26.3.11579264) | Apache-2.0 / BSD / NCSA (per NDK `NOTICE`) | Build-time only; compiler-rt builtins are linked. |

Planned (later milestones, when upstream code is vendored — the table must be
updated in the same commit):

| Component | Version | License |
|---|---|---|
| Arman VPN client core (selected packages) | v1.0.24 `dbceb19e` | GPL-3.0 |
| refraction-networking/utls | v1.8.2 | BSD-3-Clause |
| quic-go / qpack (only if HTTP/3 is enabled) | v0.59.0 / v0.6.0 | MIT |
| golang.org/x/{net,crypto,sys,text} | per go.sum | BSD-3-Clause |
| andybalholm/brotli | v1.0.6 | MIT |
| klauspost/compress | v1.17.4 | BSD-3-Clause / Apache-2.0 / MIT |
