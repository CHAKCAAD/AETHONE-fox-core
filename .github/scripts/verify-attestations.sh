#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Verify the Fox core release files in <dir> against GitHub Artifact
# Attestations, pinned to: this repo, the release-core.yml signer workflow,
# the build commit (source digest), the ref, the GitHub OIDC issuer, the SLSA
# v1 provenance predicate and a GitHub-hosted runner. Also re-checks the bytes
# against .github/fox-core-expected/$VERSION and runs negative tests (a wrong
# digest / workflow / tampered file MUST fail).
#
#   VERSION=0.2.0-guardian.1 GITHUB_REPOSITORY=o/r verify-attestations.sh <dir> <source_digest> <source_ref>
set -euo pipefail
DIR="${1:?dir}"; SD="${2:?source digest}"; SREF="${3:?source ref}"
R="${GITHUB_REPOSITORY:?}"; V="${VERSION:?}"
W="$R/.github/workflows/release-core.yml"
ISSUER="https://token.actions.githubusercontent.com"
PRED="https://slsa.dev/provenance/v1"
EXP=".github/fox-core-expected/$V"
gh version

verify() { # <file> [extra args...]
  local f="$1"; shift
  gh attestation verify "$f" --repo "$R" --signer-workflow "$W" --source-digest "$SD" \
    --source-ref "$SREF" --cert-oidc-issuer "$ISSUER" --predicate-type "$PRED" \
    --deny-self-hosted-runners "$@"
}

fail=0
for f in "$DIR/libfoxcore-$V-arm64-v8a.so" "$DIR/libfoxcore-$V-armeabi-v7a.so" "$DIR/libfoxcore-$V-x86_64.so" "$DIR/SHA256SUMS"; do
  name=$(basename "$f"); sha=$(sha256sum "$f" | cut -d' ' -f1)
  echo "=== $name sha256=$sha"
  verify "$f" --format json > "/tmp/v-$name.json"
  jq -e --arg sha "$sha" --arg repo "https://github.com/$R" --arg sd "$SD" --arg sref "$SREF" \
        --arg wf "https://github.com/$W@" --arg iss "$ISSUER" --arg pred "$PRED" '
    length >= 1 and all(.[];
      (.verificationResult.statement.predicateType == $pred) and
      ([.verificationResult.statement.subject[].digest.sha256] | index($sha) != null) and
      (.verificationResult.signature.certificate.sourceRepositoryURI == $repo) and
      (.verificationResult.signature.certificate.sourceRepositoryDigest == $sd) and
      (.verificationResult.signature.certificate.sourceRepositoryRef == $sref) and
      (.verificationResult.signature.certificate.buildSignerURI | startswith($wf)) and
      (.verificationResult.signature.certificate.issuer == $iss) and
      (.verificationResult.signature.certificate.runnerEnvironment == "github-hosted"))' "/tmp/v-$name.json" >/dev/null \
    || { echo "::error::$name: certificate/statement policy check failed"; fail=1; }
  jq -r '.[] | .verificationResult as $v | $v.signature.certificate as $c |
    "  attested subject=\($v.statement.subject|map(.name+"@sha256:"+.digest.sha256)|join(",")) predicate=\($v.statement.predicateType)\n  repo=\($c.sourceRepositoryURI) digest=\($c.sourceRepositoryDigest) ref=\($c.sourceRepositoryRef)\n  signer=\($c.buildSignerURI) runner=\($c.runnerEnvironment) issuer=\($c.issuer)\n  run=\($c.runInvocationURI) tlog=\([$v.verifiedTimestamps[]?|.type+"@"+.timestamp]|join(","))"' "/tmp/v-$name.json"
  case "$name" in
    libfoxcore-*.so)
      abi=${name#libfoxcore-$V-}; abi=${abi%.so}
      read -r _ want wsize < <(awk -v a="$abi" '$1==a' "$EXP")
      if [ "$sha" = "$want" ] && [ "$(stat -c%s "$f")" = "$wsize" ]; then echo "  reference $abi: EQUAL"; else echo "::error::$name differs from reference"; fail=1; fi ;;
  esac
done

echo "=== negative tests (each MUST be rejected)"
neg() { if "$@" >/dev/null 2>&1; then echo "::error::ACCEPTED (should fail): $*"; fail=1; else echo "  rejected as expected: ${*:2}"; fi; }
a="$DIR/libfoxcore-$V-arm64-v8a.so"
neg verify "$a" --source-digest 0000000000000000000000000000000000000000
neg gh attestation verify "$a" --repo "$R" --signer-workflow "$R/.github/workflows/not-release-core.yml" --deny-self-hosted-runners
neg gh attestation verify "$a" --repo "CHAKCAAD/AETHONE" --deny-self-hosted-runners
cp "$a" /tmp/tampered.so; printf '\0' >> /tmp/tampered.so
neg verify /tmp/tampered.so
[ "$fail" = 0 ] && echo "ATTESTATION VERIFY: PASS" || { echo "ATTESTATION VERIFY: FAIL"; exit 1; }
