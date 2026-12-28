# Packaging the core_api 2 (Guardian) core for AETHONE

Status (2026-12-28): **`v0.2.0-guardian.1` published as a PUBLIC PRERELEASE —
Experimental — Not for Production** (tag on 2ebf39d, provenance method B, see
§7). No production release exists for core_api 2. This document says how AETHONE's
`android/fox-core.lock` is produced for a core_api 2 build, what is already
verified, and what is still open.

## 1. What decides the bytes

`libfoxcore.so` is a pure function of:

| Input | Where it is pinned |
|---|---|
| Go source tree (this repo incl. `third_party/arman/core`) | the commit; `-trimpath -buildvcs=false` keep paths and VCS data out of the binary |
| Go 1.27.2, NDK r26d, API 24, `FOX_CC_MODE=ndk` | `.github/workflows/release-core.yml` `env:` |
| ABI | build matrix |
| **VERSION** | `-X …/internal/host.Version=$VERSION` in `scripts/build-android.sh` |

`VERSION` is the string the core reports: `FoxVersion()`
(`cmd/libfoxcore/main.go:26`) and `"version"` in every Status
(`internal/host/host.go:38`, `:248`). It is therefore what
`FoxBundledCore.EXPECTED_VERSION` in AETHONE must equal. The workflow stamps
`inputs.version` on `workflow_dispatch` and `0.0.0-ci.<run_number>` on push /
pull_request runs. **Two builds of the same commit with different VERSION
have different hashes**, so a PR-run artifact can only be released under the
exact `0.0.0-ci.N` string it was stamped with.

`core_api` is `const APILevel = 2` (`internal/host/host.go:41`).

Docs-only and workflow-only commits do not change the bytes (no VCS stamp),
which is what makes cross-commit reproduction checks possible.

## 2. Verified evidence (2026-12-26)

All from GitHub Actions run logs and the downloaded run artifacts, re-hashed
and ELF-parsed independently outside CI.

| Commit (tree) | Run | VERSION | ABI | sha256 of `libfoxcore.so` | bytes | 16 KB PT_LOAD | DT_NEEDED | in-job rebuild `cmp` |
|---|---|---|---|---|---|---|---|---|
| c2ce7a9 (931cb519) | 51992471381 | 0.0.0-ci.3 | arm64-v8a | `3c5f3bb4ff1f93748909c7cdbac40d2506993479288e1ce071f45aa123b40846` | 11620568 | yes (4/4, align 0x4000) | liblog, libdl, libc | identical |
| c2ce7a9 | 51992471381 | 0.0.0-ci.3 | armeabi-v7a | `be497d9a6473c369c3a37e22d9b393a0e9fe279c137a2523232d5592f9cf77bc` | 11647260 | yes | liblog, libdl, libc | identical |
| c2ce7a9 | 51992471381 | 0.0.0-ci.3 | x86_64 | `0461c4a771842c9a66c4c865b8ec0802d404288a94a5584acda0a50ece1587d1` | 12523768 | yes | liblog, libdl, libc | identical |
| b28d29c (86bda752) | 51985818247 | 0.0.0-ci.2 | arm64-v8a | `936d9aaea10387f8f7aff46a9eaec0315a5b15f4466e92a8d3b5f1cb89501e1b` | 11620600 | yes | liblog, libdl, libc | identical |
| b28d29c | 51985818247 | 0.0.0-ci.2 | armeabi-v7a | `75a603f0ce798d4fc1e4fa28bb3eb44fc1a1b36e22512e1523f7eb5f379162c5` | 11647276 | yes | liblog, libdl, libc | identical |
| b28d29c | 51985818247 | 0.0.0-ci.2 | x86_64 | `9749157c6f9f4d643cc855c2f4bc37ab5c31e7b178bad4cdca5fad1bae0923c0` | 12523864 | yes | liblog, libdl, libc | identical |

Notes:

* pull_request runs build `refs/pull/N/merge`. For both runs the merge
  commit's tree equals the PR head's tree (214ad1d ≙ c2ce7a9, 36ea8fa ≙
  b28d29c), so the head commit is a valid immutable source pin.
* c2ce7a9 and b28d29c differ in Go host code (`internal/host/host.go`) **and**
  in VERSION, so their hashes are expected to differ; they are not a
  reproducibility comparison.
* **Cross-run reproducibility: PASS.** `workflow_dispatch` run 51995219424
  (branch `m4.1-packaging` @ a9b0392: same Go tree as c2ce7a9, only YAML/docs
  changed; fresh runners; `version=0.0.0-ci.3`) produced byte-identical
  sha256 for all three ABIs to run 51992471381 above (its `fox-core-hashes`
  artifact). The PR run 51995209451 of the same tree, stamped
  `0.0.0-ci.4`, has identical sizes but different hashes (arm64
  `ee9bec4d…`, v7a `cb7adaa1…`, x86_64 `dd5036d1…`), which confirms
  that VERSION is the only difference.
* No TEXTREL in any of the six. Each binary contains exactly one version
  string (`0.0.0-ci.3` / `0.0.0-ci.2`).
* Size: ~11.6–12.5 MB per ABI (core_api 1 poc.2 was ~3.4–3.7 MB).

## 3. Proposed `android/fox-core.lock` (AETHONE)

Same format `scripts/stage-fox-core.sh` reads (`version=`, then
`<abi> <sha256> <size> <url>`; extra `key=value` lines are ignored by the
stager). Two forms:

**3a. Exactly the verified c2ce7a9 bytes** (only usable if a prerelease
`v0.0.0-ci.3` is created from c2ce7a9 with these files; EXPECTED_VERSION would
be `0.0.0-ci.3`):

```
version=0.0.0-ci.3
core_api=2
source_commit=c2ce7a99b4cad25ca81b5eae5dd41370ac62a61f
arm64-v8a 3c5f3bb4ff1f93748909c7cdbac40d2506993479288e1ce071f45aa123b40846 11620568 https://github.com/CHAKCAAD/AETHONE-fox-core/releases/download/v0.0.0-ci.3/libfoxcore-0.0.0-ci.3-arm64-v8a.so
armeabi-v7a be497d9a6473c369c3a37e22d9b393a0e9fe279c137a2523232d5592f9cf77bc 11647260 https://github.com/CHAKCAAD/AETHONE-fox-core/releases/download/v0.0.0-ci.3/libfoxcore-0.0.0-ci.3-armeabi-v7a.so
x86_64 0461c4a771842c9a66c4c865b8ec0802d404288a94a5584acda0a50ece1587d1 12523768 https://github.com/CHAKCAAD/AETHONE-fox-core/releases/download/v0.0.0-ci.3/libfoxcore-0.0.0-ci.3-x86_64.so
```

**3b. Recommended: a real release version** (e.g. `0.2.0-guardian.1`, the
maintainer's choice). Hashes do not exist until the dispatch in §4 step 2 is
run; take the lock verbatim from that run's `fox-core-hashes` artifact.

## 4. Pin / update procedure

1. Merge the core change; note the commit `C` (immutable, on a protected
   branch or tagged later at exactly `C`).
2. `workflow_dispatch` of `release-core` on `C` with `version=V`,
   `sign=false`, `publish=false` (`serial`/`min_app` are required inputs but
   unused when `sign=false`). The `hashes` job uploads `fox-core-hashes`:
   `SHA256SUMS` and `fox-core.lock.proposed` (version, core_api from
   `host.go`, `source_commit`, per-ABI sha256 + size + release URL), also in the
   run summary. It needs no environment and no secret.
3. Reproduce: dispatch again with the same `V` (any commit with the same Go
   tree). The proposed lock must be byte-identical apart from the comment
   lines. The build job already rebuilds each ABI with a clean Go cache and
   `cmp`s in-job; this step adds a cross-runner check.
4. A human creates the release `vV` (prerelease) at `C` and uploads exactly
   the run's `libfoxcore.so` files renamed `libfoxcore-V-<abi>.so`, plus
   `AETHONE-fox-core-V-source.tar.gz` (`git archive C`), `LICENSE`,
   `NOTICE.md`, `THIRD_PARTY_NOTICES.md`, `UPSTREAM.json` (GPL-3.0 §6, see
   `docs/corresponding-source.md`). Use tag `v$VERSION` exactly: the URL in the
   lock and the manifest job's `-base-url` both assume it (poc.2 deviated:
   tag `v0.1.0-poc.2`, version `0.1.0-poc`).
5. Verify the published assets: download each URL from the lock and check
   size + sha256 (that is what `scripts/stage-fox-core.sh <abi>` does).
6. AETHONE PR: replace `android/fox-core.lock`, set
   `FoxBundledCore.EXPECTED_VERSION = "V"`, run the stager + its self-test,
   then device acceptance. The lock and EXPECTED_VERSION change together.

When the signing keys exist (`keys/ACTIVE_KEY_ID`, `keys/*.pub.pem`,
environment `fox-manifest-signing`), step 2 with `sign=true` additionally
produces the signed `fox-manifest.json`; `publish=true` creates the draft.
Today `keys/` holds only `README.md`, so `sign=true` would fail.

## 5. How AETHONE CI can obtain the binaries

| Option | Auth for AETHONE CI | Lifetime | Visibility | Fit |
|---|---|---|---|---|
| **Public prerelease asset** (`releases/download/vV/…`) | none | permanent, immutable once published (asset can be deleted/replaced by a maintainer; the sha256 pin catches that) | public, anyone can download | matches today's stager allow-list and the GPL §6 "same place" source offer |
| Draft release asset | token with `contents:write` on fox-core (drafts are invisible to read-only/anonymous) | until published/deleted | private to maintainers | needs a cross-repo secret in AETHONE; draft URLs are not the public `/download/` URL, so the stager would need a different fetch path |
| Actions run artifact | token with `actions:read` (artifact zip download needs auth even on public repos) | 90 days here (expires 2027-03-26 for run 51992471381), then gone | readable by anyone with repo read; zipped | not reproducible build input after expiry; stager would need a new code path |
| Commit `.so` into AETHONE | none | permanent | public in AETHONE's history | +~36 MB per update in git history; GPL source offer must then be carried in AETHONE; reviewers cannot diff binaries |

**Recommendation:** public **prerelease** asset at tag `vV`, pinned by
sha256 + size in `fox-core.lock`, as with v0.1.0-poc.2. It needs no
cross-repo secret, is the path the stager already allows, and keeps the
binary next to its corresponding source. Publishing makes the core
downloadable by anyone; label it as a prerelease and not for production until
the signed manifest exists.

## 6. Known gaps

* The proposed lock depends on a release that does not exist yet.
* Cross-run reproducibility is proven for `0.0.0-ci.3` (§2). Re-run step 3
  for every new VERSION.
* The signed manifest is blocked on keys (see above).

## 7. Provenance (method B): GitHub Artifact Attestations

Approved 2026-12-28 for the **experimental** prerelease `0.2.0-guardian.1`
only ("Experimental — Not for Production"). No private signing key exists or
is needed: each file is signed with a short-lived Sigstore (Fulcio)
certificate issued to the GitHub Actions OIDC identity of the run, logged in
the public-good Rekor transparency log, and stored in this repo's attestations
API. Action: `actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6`
(v4.2.2; `actions/attest-build-provenance` v4 is only a wrapper around it).
Predicate: SLSA build provenance v1 (`https://slsa.dev/provenance/v1`).

### 7.1 What is attested

`release-core.yml`, `workflow_dispatch` with `provenance=attest`:

| Job | Permissions | Does |
|---|---|---|
| `hashes` | contents: read | lock + SHA256SUMS; with `source_commit` set, refuses unless `source_commit` is an ancestor of the run commit and `git diff --stat <source_commit> <run sha> -- . ':!.github' ':!docs'` is empty; then writes `source_commit=<source_commit>` and `build_commit=<run sha>` |
| `attest` | id-token: write, attestations: write, contents: read | refuses unless each ABI's bytes equal `.github/fox-core-expected/<version>` (sha256 + size); then **one attestation per ABI `.so`** and one for `SHA256SUMS` (subjects named as the release assets) |
| `verify` | attestations: read, contents: read | `.github/scripts/verify-attestations.sh`: `gh attestation verify` per file pinned to repo, signer workflow, source digest, source ref, OIDC issuer, predicate type, GitHub-hosted runner; jq policy on the certificate; reference re-check; negative tests (wrong digest, wrong workflow, wrong repo, tampered file must all fail) |
| `publish-attested` (`publish=true`) | contents: write | same guards again, tag must not exist; **public prerelease** (not draft) `v<version>` with the tag created on `source_commit`; assets: 3 × `.so`, `SHA256SUMS`, `fox-core.lock.proposed` |
| `verify-release` | attestations: read, contents: read | release is prerelease + not draft + title carries the label; tag → `source_commit`; downloads every asset anonymously from `releases/download/…`, `sha256sum -c`, verifies the attestations again |

### 7.2 Source commit vs build commit

* **Source commit** (`2ebf39d65e3ea5a724ba1bde4d78ccfa484f7ef4` for
  0.2.0-guardian.1): the commit the tag points at and whose source archive is
  the corresponding source. It is what M4.2 reviewed and tested.
* **Build commit** (`build_commit=` in the lock, "Build/workflow commit" in the
  release notes): `github.sha` of the run that built and signed. A
  `workflow_dispatch` always runs the workflow file *of the dispatched ref*, and
  2ebf39d's workflow has no attest step, so the build runs from a later commit
  on the same branch that changes only `.github/` (and `docs/`).
* The Sigstore certificate's `sourceRepositoryDigest` is **always the build
  commit**: it comes from the OIDC token of the run, not from what was checked
  out. Checking out `ref: 2ebf39d` inside the newer workflow would still record
  the build commit, so the certificate would claim a commit that was not the one
  compiled. That variant was rejected; the run builds its own tree.
* Why the two are equivalent: the binary does not depend on `.github/` or
  `docs/` (`-trimpath -buildvcs=false -buildid= --build-id=none`, version only
  via `-X …Version=`, no `go:embed` of either). Proven twice: (1) the tree
  check above, (2) the attested bytes are byte-identical to the M4.2 reference
  built at 2ebf39d itself (runs 52002868078, 52002878184).

A verifier checks **both**:

```sh
# 1. provenance of the bytes (identity = repo + workflow + build commit)
gh attestation verify libfoxcore-0.2.0-guardian.1-arm64-v8a.so \
  --repo CHAKCAAD/AETHONE-fox-core \
  --signer-workflow CHAKCAAD/AETHONE-fox-core/.github/workflows/release-core.yml \
  --source-digest <build commit> --source-ref refs/heads/m4.2-credential \
  --deny-self-hosted-runners
# (defaults also enforced: --cert-oidc-issuer https://token.actions.githubusercontent.com,
#  --predicate-type https://slsa.dev/provenance/v1)
# equivalent identity pin without --signer-workflow:
#   --cert-identity-regex '^https://github\.com/CHAKCAAD/AETHONE-fox-core/\.github/workflows/release-core\.yml@refs/heads/m4\.2-credential$'
# 2. build commit == source commit outside .github/ and docs/
git diff --stat <source commit> <build commit> -- . ':!.github' ':!docs'   # must print nothing
git merge-base --is-ancestor <source commit> <build commit>
# 3. tag -> source commit
git ls-remote https://github.com/CHAKCAAD/AETHONE-fox-core refs/tags/v0.2.0-guardian.1
```

Attestations API (public repo; reads need no special permission):
`GET https://api.github.com/repos/CHAKCAAD/AETHONE-fox-core/attestations/sha256:<hex>`
returns the Sigstore bundles for a digest; the UI is
`https://github.com/CHAKCAAD/AETHONE-fox-core/attestations/<id>`.

### 7.3 Build time vs run time

* **Build time (AETHONE CI)**: `android/fox-core.lock` pins sha256 + size per
  ABI. Before staging, AETHONE CI must run `gh attestation verify` (above) on
  each downloaded `.so`; the stager rejects any byte that does not match the
  lock. After the APK is built, CI must check the `lib/<abi>/libfoxcore.so`
  inside the APK against the lock again (requirement owned by AETHONE).
* **Run time (device)**: no Sigstore, no network check. The core ships inside
  the signed APK; Android's APK signature covers it. The app is expected to
  check that the core reports `version` = `EXPECTED_VERSION`, `core_api` = 2 and capability
  `credential_ack`. Trust on the device is therefore "the APK signer trusted
  the lock", and the lock was gated by the attestation at build time.

### 7.4 Threat model (what this does and does not prove)

Protects against: a replaced/modified release asset (sha256 pin + attestation
digest), an asset built anywhere other than this repo's `release-core.yml` on a
GitHub-hosted runner, an asset built from a different commit than claimed
(source digest pin + tree check), silent re-tagging (tag → commit check;
the lock pins bytes, not tags).

Does **not** protect against: a malicious change merged into this repo and
then built by the same workflow (provenance says *where* it was built, not that
the code is good — review is the control); compromise of GitHub Actions /
Sigstore themselves; anyone with write access dispatching the workflow (the
identity is the workflow, not a person); `statement.predicate` fields, which
the workflow can influence (only the certificate and transparency timestamps
are trusted). No key rotation/revocation exists in method B; a bad build is
handled by deleting the release and moving the AETHONE lock. The ECDSA
manifest path (§4, `provenance=manifest`) remains for a future production
release.

### 7.5 Published evidence (0.2.0-guardian.1)

* Release: https://github.com/CHAKCAAD/AETHONE-fox-core/releases/tag/v0.2.0-guardian.1
  (prerelease, not draft); tag `v0.2.0-guardian.1` → `2ebf39d65e3ea5a724ba1bde4d78ccfa484f7ef4`.
* Build commit `0c2a57e4ec232f85f7b3dcb525f8fd6be7328c35` (tree `1852e98b`;
  differs from 2ebf39d only in `.github/` and `docs/`).
* Runs: 52244191035 (attest + verify, publish=false), 52245183283 (attest,
  verify, publish-attested, verify-release). Both: all jobs success.

| ABI | sha256 | bytes | attestation (run 52244191035) | attestation (run 52245183283) |
|---|---|---|---|---|
| arm64-v8a | `77ee3d8fb048c86a40e5ee2734a957fd4c7850fe3c85fa81f1e170564ba86893` | 11652696 | 87737159 | 87739454 |
| armeabi-v7a | `93a86db1713d2bb0954ffc39458e5e1d5639e7faacf51dc5a2622e794eac08d1` | 11677476 | 87737172 | 87739466 |
| x86_64 | `305aab30ae9f3de6ccc3fe5b6c92d868518a75ab1ba7b481dcdefd14c00f14ee` | 12559576 | 87737179 | 87739482 |
| SHA256SUMS | `27c13f71ab75f1d0b4f16f719c30be384fdf761d84a397dcb064d59da30543da` | 320 | 87737194 | 87739495 |

Attestation URLs: `https://github.com/CHAKCAAD/AETHONE-fox-core/attestations/<id>`.
The bytes equal the M4.2 reference built at 2ebf39d (runs 52002868078,
52002878184), i.e. four independent builds on fresh runners, two commits,
one result.
