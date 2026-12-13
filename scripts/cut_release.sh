#!/usr/bin/env bash
# Cut a release the way CONTRIBUTING.md describes: an annotated v* tag on a green,
# current main commit. Pushing the tag starts .github/workflows/provenance-gate.yml,
# which builds, reproduces, attests and publishes the release. This script commits
# nothing and pushes nothing but the one tag.
#
#   bash scripts/cut_release.sh v0.7.0
#
# It stops, with nothing tagged, unless: the worktree is clean, main is checked out
# and equal to origin/main, the tag is new, pyproject.toml carries the same version,
# and every GitHub check on the commit has finished without failing (needs gh,
# signed in). The tag is signed when git has a signing key configured (user.signingkey);
# if signing then fails, nothing is tagged.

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

die() { printf 'cut_release: %s\n' "$*" >&2; exit 1; }

V="${1:-}"
[[ "$V" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'usage: bash scripts/cut_release.sh vMAJOR.MINOR.PATCH'
command -v git >/dev/null || die 'git is not installed'
command -v gh >/dev/null || die 'gh is not installed (Termux: pkg install gh), so the checks cannot be read'

cd "$(git rev-parse --show-toplevel)"

[ -z "$(git status --porcelain)" ] || die 'the worktree has changes; commit or stash them first'
[ "$(git symbolic-ref --quiet --short HEAD || true)" = main ] || die 'check out main first'
git fetch --quiet origin main
git fetch --quiet --tags origin
SHA="$(git rev-parse HEAD)"
[ "$SHA" = "$(git rev-parse origin/main)" ] || die 'main differs from origin/main; pull (or push through a pull request) first'
if git rev-parse --quiet --verify "refs/tags/$V" >/dev/null; then die "tag $V already exists"; fi

VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml)"
[ "$VERSION" = "${V#v}" ] || die "pyproject.toml says version $VERSION; set it to ${V#v} through a pull request first"

# Every check run on the commit must have finished as success, neutral or skipped.
NOT_GREEN="$(gh api --paginate "repos/$REPO/commits/$SHA/check-runs?per_page=100" \
  --jq '.check_runs[] | select(.status != "completed" or (.conclusion | IN("success", "neutral", "skipped") | not)) | "\(.name): \(.status)/\(.conclusion)"')"
TOTAL="$(gh api "repos/$REPO/commits/$SHA/check-runs?per_page=1" --jq .total_count)"
[ "$TOTAL" -gt 0 ] || die "GitHub reports no checks for $SHA yet"
[ -z "$NOT_GREEN" ] || die "checks on $SHA are not all green:
$NOT_GREEN"

if [ -n "$(git config user.signingkey || true)" ]; then
  git tag -s "$V" -m "RightsFrames $V"
else
  git tag -a "$V" -m "RightsFrames $V"
fi
git push origin "refs/tags/$V"
printf 'Tagged %s at %s. provenance-gate.yml builds and publishes the release:\n' "$V" "$SHA"
printf '  https://github.com/%s/actions/workflows/provenance-gate.yml\n' "$REPO"
