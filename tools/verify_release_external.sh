#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
#
# Checks a published release from outside: bash tools/verify_release_external.sh [vX.Y.Z]
# (the newest one without a version). It needs git, gzip, Python 3 and a recent version of
# GitHub's gh, signed in to any account, on Linux, macOS, Termux or Windows (Git Bash). Exit code 0 and
# INDEPENDENT_EXTERNAL_VERIFICATION=PASSED mean that the release is the one GitHub attested when
# it was published, and that the checksums, the tag, a rebuild from the public source, the
# provenance and the list of packages (SBOM) all fit; anything else ends with a line that says
# what did not. tests/test_release_check.py tries it on forged releases.

# Written for bash. Started by sh (dash on Termux), zsh or busybox, it would stop
# at the first bash construct with a cryptic error, so it runs itself with bash.
# Piped to a shell, or with no bash to run, it says that it needs bash and stops.
if [ -z "${BASH_VERSION:-}" ]; then
  rf_shebang=
  if [ -f "$0" ] && [ -r "$0" ]; then IFS= read -r rf_shebang < "$0"; fi
  case "$rf_shebang" in
    '#!'*bash*)
      if [ -z "${RF_BASH_REEXEC:-}" ] && command -v bash >/dev/null 2>&1; then
        RF_BASH_REEXEC=1; export RF_BASH_REEXEC; exec bash -- "$0" "$@"
      fi ;;
  esac
  printf '%s\n' 'this script needs bash: run it with bash' >&2
  exit 1
fi

set -euo pipefail

REPO='cloydRightsFrames/RightsFrames-Termux'
TAG="${1:-}"

for tool in gh git gzip; do
  command -v "$tool" >/dev/null || { echo "ERROR: $tool is not installed" >&2; exit 1; }
done
# On Windows python3 may be a stand-in that only opens the Store.
PYTHON=python3
"$PYTHON" -c '' 2>/dev/null || PYTHON=python
"$PYTHON" -c 'import sys; assert sys.version_info >= (3, 8)' 2>/dev/null || { echo 'ERROR: Python 3 is not installed' >&2; exit 1; }
# An older gh answers "gh release verify --help" too, with the help of "gh release" and exit code 0.
case "$(gh release --help 2>/dev/null)" in
  *verify-asset*) ;;
  *) echo 'ERROR: this gh is too old to check a release (it has no "gh release verify"): update it, https://cli.github.com' >&2; exit 1 ;;
esac

STEP='asking GitHub for the newest release'
TMP="$(mktemp -d)"
# Runs however the script ends. A trap on ERR would say nothing when a function fails, and in
# the bash of macOS (3.2) nothing when a subshell does.
trap 'rm -rf "$TMP"; [ -z "$STEP" ] || echo "INDEPENDENT_EXTERNAL_VERIFICATION=FAILED ($STEP)" >&2' EXIT

if [ -z "$TAG" ]; then
  TAG="$(gh release list --repo "$REPO" --exclude-drafts --exclude-pre-releases --limit 1 --json tagName --jq '.[0].tagName')"
fi

case "$TAG" in
  v*) ;;
  *) STEP=''; echo 'ERROR: version tag required' >&2; exit 1 ;;
esac

# Is this release older than vX.Y.Z? What a release must carry has grown over time.
before() {
  "$PYTHON" - "$TAG" "$@" <<'PY'
import re
import sys

match = re.fullmatch(r'v(\d+)\.(\d+)\.(\d+)', sys.argv[1])
sys.exit(0 if match and tuple(map(int, match.groups())) < tuple(map(int, sys.argv[2:])) else 1)
PY
}

echo "VERIFYING_REPOSITORY=$REPO"
echo "VERIFYING_TAG=$TAG"

STEP='downloading the release'
gh release download "$TAG" --repo "$REPO" --dir "$TMP/release" \
  --pattern "RightsFrames-Termux-$TAG.tar.gz" --pattern SHA256SUMS \
  --pattern release-manifest.json --pattern "RightsFrames-Termux-$TAG.cdx.json"

ART="$TMP/release/RightsFrames-Termux-$TAG.tar.gz"
MANIFEST="$TMP/release/release-manifest.json"

test -s "$ART"
test -s "$TMP/release/SHA256SUMS"
test -s "$MANIFEST"

# GitHub signs the tag, its commit and every file of an immutable release at the moment it is
# published. Whatever is changed after that, by anyone, no longer fits.
STEP="GitHub's attestation of the published release"
if before 0 1 3; then
  RELEASE_ATTESTATION='NONE (releases are immutable from v0.1.3 on)'
else
  gh release verify "$TAG" --repo "$REPO"
  for file in "$TMP/release"/*; do
    gh release verify-asset "$TAG" "$file" --repo "$REPO"
  done
  RELEASE_ATTESTATION='VERIFIED'
fi

STEP='the checksums in SHA256SUMS'
"$PYTHON" - "$TMP/release" <<'PY'
import hashlib
import pathlib
import sys

folder = pathlib.Path(sys.argv[1])
lines = (folder / 'SHA256SUMS').read_text(encoding='utf-8').splitlines()
assert lines, 'SHA256SUMS is empty'
for line in lines:
    digest, name = line.split(maxsplit=1)
    name = pathlib.PurePosixPath(name.lstrip('*')).name
    assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest, f'{name}: another checksum'
    print(f'{name}: OK')
assert any(line.endswith('.tar.gz') for line in lines), 'SHA256SUMS does not name the archive'
PY

STEP='the tag and its commit'
TAG_OBJECT="$(git ls-remote "https://github.com/$REPO.git" "refs/tags/$TAG" | awk '{print $1}')"
TAG_TARGET="$(git ls-remote "https://github.com/$REPO.git" "refs/tags/$TAG^{}" | awk '{print $1}')"

test "${#TAG_OBJECT}" -eq 40
test "${#TAG_TARGET}" -eq 40

git clone --quiet --filter=blob:none --no-checkout "https://github.com/$REPO.git" "$TMP/source"
git -C "$TMP/source" fetch --quiet --depth=1 origin "refs/tags/$TAG"
git -C "$TMP/source" checkout --quiet --detach "$TAG_TARGET"

SOURCE_COMMIT="$(git -C "$TMP/source" rev-parse HEAD)"
SOURCE_TREE="$(git -C "$TMP/source" rev-parse 'HEAD^{tree}')"

test "$SOURCE_COMMIT" = "$TAG_TARGET"

STEP='the release manifest'
"$PYTHON" - "$MANIFEST" "$ART" "$REPO" "$TAG" "$TAG_TARGET" "$SOURCE_TREE" <<'PY'
import hashlib
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
artifact = pathlib.Path(sys.argv[2])
repo = sys.argv[3]
tag = sys.argv[4]
commit = sys.argv[5]
tree = sys.argv[6]

digest = hashlib.sha256(artifact.read_bytes()).hexdigest()

assert manifest['repository'] == repo
assert manifest['tag'] == tag
assert manifest['ref'] == f'refs/tags/{tag}'
assert manifest['commit'] == commit
assert manifest['tree'] == tree
assert manifest['artifact'] == artifact.name
assert manifest['sha256'] == digest
assert manifest['predicateType'] == 'https://slsa.dev/provenance/v1'
assert manifest.get('workflowRef') == f'{repo}/.github/workflows/provenance-gate.yml@refs/tags/{tag}'
if 'slsaBuildLevel' in manifest:
    assert manifest['slsaBuildLevel'] == 3
if 'signerWorkflow' in manifest:
    assert manifest['signerWorkflow'] == f'{repo}/.github/workflows/provenance-gate.yml'
assert manifest['runner'] == 'GitHub-hosted'
assert manifest['reproducible'] is True
assert manifest['independentBuilds'] == 2
PY

STEP='the rebuild from public source'
# Your own git settings must not change the archive.
git -C "$TMP/source" -c core.autocrlf=false -c core.eol=lf -c tar.umask=0002 archive \
  --format=tar --prefix="RightsFrames-Termux-$TAG/" "$TAG_TARGET" > "$TMP/reproduced.tar"
gzip -dc "$ART" > "$TMP/published.tar"
cmp "$TMP/reproduced.tar" "$TMP/published.tar"
if gzip -nc "$TMP/reproduced.tar" | cmp -s - "$ART"; then
  REPRODUCED='VERIFIED'
else
  # The gzip of macOS packs the same bytes in another way than GNU's, which made the release.
  REPRODUCED='VERIFIED (the same archive; the gzip here packs it differently)'
fi

STEP='the provenance attestation'
ATTEST_DIR="$TMP/attestation"
mkdir -p "$ATTEST_DIR"
(
  cd "$ATTEST_DIR" &&
    gh attestation download \
      "$ART" \
      --repo "$REPO" \
      --predicate-type 'https://slsa.dev/provenance/v1' \
      --limit 30
) || exit 1
# gh names the file sha256:DIGEST.jsonl, on Windows sha256-DIGEST.jsonl.
ATTEST_BUNDLE="$(find "$ATTEST_DIR" -maxdepth 1 -type f -name 'sha256[:-]*' | head -n 1)"
test -s "$ATTEST_BUNDLE"

TRUSTED_ROOT="$ATTEST_DIR/trusted_root.jsonl"
gh attestation trusted-root > "$TRUSTED_ROOT"
test -s "$TRUSTED_ROOT"

# The archive carries two: one of the workflow that publishes, and one of the reusable workflow
# that built it, apart from everything else. Only the second one makes it SLSA Build Level 3.
SIGNERS='provenance-gate slsa-build-l3'
SLSA_BUILD_LEVEL=3
if before 0 1 3; then
  SIGNERS='provenance-gate'
  SLSA_BUILD_LEVEL=2
fi
for signer in $SIGNERS; do
  gh attestation verify \
    "$ART" \
    --repo "$REPO" \
    --bundle "$ATTEST_BUNDLE" \
    --custom-trusted-root "$TRUSTED_ROOT" \
    --predicate-type 'https://slsa.dev/provenance/v1' \
    --signer-workflow "$REPO/.github/workflows/$signer.yml" \
    --source-ref "refs/tags/$TAG" \
    --deny-self-hosted-runners
done

STEP='the list of packages (SBOM)'
SBOM_NAME="$("$PYTHON" -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("sbom", ""))' "$MANIFEST")"
if [ -z "$SBOM_NAME" ]; then
  before 0 3 0  # from then on, every release publishes one
  SBOM_RESULT='NOT_PUBLISHED_BEFORE_V0_3_0'
else
  test "$SBOM_NAME" = "RightsFrames-Termux-$TAG.cdx.json"
  SBOM="$TMP/release/$SBOM_NAME"
  test -s "$SBOM"
  "$PYTHON" - "$MANIFEST" "$SBOM" <<'PY'
import hashlib
import json
import sys

manifest = json.load(open(sys.argv[1], encoding='utf-8'))
assert manifest['sbomSha256'] == hashlib.sha256(open(sys.argv[2], 'rb').read()).hexdigest()
assert manifest['sbomPredicateType'] == 'https://cyclonedx.org/bom'
PY
  # The SBOM checker is taken from the release's own source tree.
  "$PYTHON" "$TMP/source/tools/rf_release_sbom.py" verify \
    --sbom "$SBOM" \
    --requirements "$TMP/source/core/requirements.txt" \
    --version "${TAG#v}"
  gh attestation verify \
    "$ART" \
    --repo "$REPO" \
    --predicate-type https://cyclonedx.org/bom \
    --signer-workflow "$REPO/.github/workflows/provenance-gate.yml" \
    --source-ref "refs/tags/$TAG" \
    --deny-self-hosted-runners \
    --format json > "$TMP/sbom-attestation.json"
  "$PYTHON" - "$TMP/sbom-attestation.json" "$SBOM" <<'PY'
import json
import sys

results = json.load(open(sys.argv[1], encoding='utf-8'))
published = json.load(open(sys.argv[2], encoding='utf-8'))
predicates = [
    item['verificationResult']['statement']['predicate']
    for item in results
    if item['verificationResult']['statement']['predicateType'] == 'https://cyclonedx.org/bom'
]
assert predicates, 'no verified SBOM attestation'
assert any(p == published for p in predicates), 'published SBOM differs from the attested SBOM'
PY
  SBOM_RESULT='VERIFIED'
fi

STEP=''
echo "RELEASE_ATTESTATION=$RELEASE_ATTESTATION"
echo 'SOURCE_COMMIT=VERIFIED'
echo 'SOURCE_TREE=VERIFIED'
echo 'ARTIFACT_DIGEST=VERIFIED'
echo "REPRODUCIBLE_FROM_PUBLIC_SOURCE=$REPRODUCED"
echo "SLSA_BUILD_LEVEL=$SLSA_BUILD_LEVEL"
echo "SBOM=$SBOM_RESULT"
echo 'INDEPENDENT_EXTERNAL_VERIFICATION=PASSED'
