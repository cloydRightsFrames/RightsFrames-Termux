#!/usr/bin/env bash
# Publishes a release from start to finish: bash scripts/cut_release.sh v0.8.0
#
# 1. The checks. It stops, with nothing tagged, unless no tracked file is edited, main is checked
#    out and equal to origin/main, docs/releases/v0.8.0.md and a "## v0.8.0" in CHANGELOG.md are
#    there, core/rf_version.py says 0.8.0, and every GitHub check on the commit has finished without
#    failing; it waits for those that have not finished. Two exceptions, which it names: the tests on
#    a Mac, when GitHub was asked for one in vain (macos.yml goes on asking), and a job that GitHub
#    stopped at its time limit, which gets one more try.
# 2. The tag, annotated, on that commit, and signed when git has a signing key configured
#    (user.signingkey); if signing then fails, nothing is tagged. It is all this script pushes.
#    It starts .github/workflows/provenance-gate.yml, which builds, reproduces, attests and
#    publishes the release, with docs/releases/v0.8.0.md as its text.
# 3. The release: it waits until it is there, and checks it as a buyer does
#    (tools/verify_release_external.sh).
#
# If it stops half way, the same command goes on from there. It needs gh, signed in to an account
# that may push tags.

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
POLL="${RF_RELEASE_POLL:-20}"    # seconds between two looks at GitHub
LOOKS="${RF_RELEASE_LOOKS:-360}" # and how many at most: two hours

die() { printf 'NOT DONE: %s\n' "$*" >&2; exit 1; }
say() { printf '%s: %s\n' "$V" "$*"; }
api() { gh api "repos/$REPO/$1" "${@:2}"; }

V="${1:-}"
[[ "$V" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'usage: bash scripts/cut_release.sh vMAJOR.MINOR.PATCH'
for tool in git gh; do
  command -v "$tool" >/dev/null || die "$tool is not installed (Termux: pkg install $tool)"
done
cd "$(git rev-parse --show-toplevel)"

# Prints the runs of macos.yml on commit $1 that were asked for a Mac in vain: those that are over, or
# in a later try, with no machine for the job that needs one.
no_mac() {
  local run tried
  tried="$(api "actions/workflows/macos.yml/runs?head_sha=$1&per_page=100" \
    --jq '.workflow_runs[] | select(.status == "completed" or .run_attempt > 1) | .id')" || return 1
  for run in $tried; do
    api "actions/runs/$run/jobs?per_page=100" --jq '.jobs[] | select((.labels | any(startswith("macos")))
      and (.runner_name // "") == "") | .run_id' || return 1
  done
}

# Did GitHub stop this job at its time limit? A download that crawled says nothing about the commit.
out_of_time() {
  local answer
  answer="$(api "check-runs/$1/annotations" \
    --jq 'any(.[]; .message | startswith("The job has exceeded the maximum execution time"))')" && [ "$answer" = true ]
}

# Asks GitHub to run what did not finish in job $1's workflow once more. GitHub does that only when
# the whole workflow is over ($runs holds those that go on). Fails if this was that second try.
again() {
  local job run try
  job="$(api "actions/jobs/$1" --jq '[.run_id, .run_attempt] | @tsv')" || return 1
  IFS=$'\t' read -r run try <<< "$job"
  [ "$try" = 1 ] || return 1
  if grep -qx "$run" <<< "$runs"; then return 0; fi
  if [[ "$AGAIN " != *" $run "* ]]; then
    api "actions/runs/$run/rerun-failed-jobs" -X POST --silent || return 1
    AGAIN+=" $run"
  fi
  if [[ "$AGAIN " != *" $1 "* ]]; then
    AGAIN+=" $1"
    say "GitHub stopped \"$2\" at its time limit, so it gets one more try"
  fi
}
AGAIN=''

# Waits until every workflow and check of commit $1 has finished, and stops if one has failed.
checks() {
  local look runs rows run id result name open failed without late n count waited=0
  for ((look = 1; ; look++)); do
    open=0 count=0 failed='' late=()
    # A job that needs another one shows up only once that one is done, so the workflows count too.
    if runs="$(api "actions/runs?head_sha=$1&per_page=100" --jq '.workflow_runs[] | select(.status != "completed") | .id')" &&
      rows="$(api "commits/$1/check-runs?per_page=100" --paginate \
        --jq '.check_runs[] | [.id, (if .status == "completed" then .conclusion else "open" end),
          ((.details_url // "") | capture("/actions/runs/(?<run>[0-9]+)/").run // "-"), .name] | @tsv')" &&
      without="$(no_mac "$1")"; then
      while IFS=$'\t' read -r id result run name; do
        [ -n "$id" ] || continue
        # What waits or was stopped together with the job for the Mac says nothing about the commit.
        case "$result" in open | cancelled) ! grep -qx "$run" <<< "$without" || continue ;; esac
        count=$((count + 1))
        case "$result" in
          success | neutral | skipped) ;;
          open) open=$((open + 1)) ;;
          *)
            if [ "$result" = cancelled ] && out_of_time "$id"; then
              late+=("$id" "$name")
            else
              failed+=$'\n'"  $name: $result"
            fi ;;
        esac
      done <<< "$rows"
      for ((n = 0; n < ${#late[@]}; n += 2)); do
        if [ -z "$failed" ] && again "${late[n]}" "${late[n + 1]}"; then
          open=$((open + 1))
        else
          failed+=$'\n'"  ${late[n + 1]}: cancelled, out of time"
        fi
      done
      [ -z "$failed" ] || die "not every check on ${1:0:10} is green, so nothing was tagged:$failed"
      for run in $without; do runs="$(grep -vx "$run" <<< "$runs" || true)"; done
      if [ "$count" -gt 0 ] && [ "$open" = 0 ] && [ -z "$runs" ]; then break; fi
    fi
    [ "$look" -lt "$LOOKS" ] || die "GitHub has not finished its checks on ${1:0:10}; nothing was tagged. Run the same command again later."
    if [ $((waited % 15)) = 0 ]; then say "waiting for GitHub's checks ($open of $count not done). You can stop this and run it again later."; fi
    waited=$((waited + 1))
    sleep "$POLL"
  done
  say "all $count checks on ${1:0:10} are done, and none failed"
  if [ -n "$without" ]; then say 'not waited for: the tests on a Mac, because GitHub has none to give'; fi
}

git fetch --quiet origin main || die 'GitHub cannot be reached; run the same command again later'
api "commits/$(git rev-parse origin/main)" --jq .sha >/dev/null || die 'gh cannot read the repository (gh auth login signs it in)'
ON_GITHUB="$(git ls-remote origin "refs/tags/$V")" || die 'GitHub cannot be reached; run the same command again later'
if [ -z "$ON_GITHUB" ]; then
  EDITED="$(git status --porcelain --untracked-files=no)"
  [ -z "$EDITED" ] || die "these files are edited here, and the release would not have it; commit or stash them first:
$EDITED"
  [ "$(git symbolic-ref --quiet --short HEAD || true)" = main ] || die 'check out main first'
  SHA="$(git rev-parse HEAD)"
  [ "$SHA" = "$(git rev-parse origin/main)" ] || die 'main differs from origin/main; pull (or push through a pull request) first'
  [ -s "docs/releases/$V.md" ] || die "docs/releases/$V.md, the text of the release, is missing"
  grep -q "^## $V\$" CHANGELOG.md || die "CHANGELOG.md has no \"## $V\""
  grep -qx "VERSION = '${V#v}'" core/rf_version.py || die "core/rf_version.py, which a running node shows, has another version"
  # An earlier try may have made the tag and not have got it to GitHub.
  LOCAL="$(git rev-parse --quiet --verify "refs/tags/$V^{commit}" || true)"
  if [ -n "$LOCAL" ]; then
    [ "$LOCAL" = "$SHA" ] || die "tag $V is on another commit here, and not on GitHub: git tag -d $V removes it"
    # provenance-gate.yml refuses one that is not annotated, and with it on GitHub every later try would only wait.
    [ "$(git cat-file -t "refs/tags/$V")" = tag ] || die "tag $V is not annotated here, and not on GitHub: git tag -d $V removes it"
  fi
  checks "$SHA"
  if [ -z "$LOCAL" ]; then
    if [ -n "$(git config user.signingkey || true)" ]; then
      git tag -s "$V" -m "RightsFrames $V"
    else
      git tag -a "$V" -m "RightsFrames $V"
    fi
  fi
  git push --quiet origin "refs/tags/$V" || die 'the tag did not get to GitHub; run the same command again'
  say 'tagged. GitHub now builds the release twice, attests it and publishes it, which takes a few minutes'
else
  say 'the tag is on GitHub already, so this goes on from there'
fi

for ((look = 1; ; look++)); do
  if FILES="$(api "releases/tags/$V" --jq '.assets | length' 2>/dev/null)" && [ "$FILES" -ge 4 ]; then break; fi
  RUN="$(api "actions/workflows/provenance-gate.yml/runs?event=push&branch=$V&per_page=1" \
    --jq '.workflow_runs[] | select(.status == "completed" and .conclusion != "success") | .id' || true)"
  [ -z "$RUN" ] || die "GitHub did not publish it: https://github.com/$REPO/actions/runs/$RUN
If the cause was GitHub itself: gh run rerun $RUN --failed -R $REPO, then the same command again"
  [ "$look" -lt "$LOOKS" ] || die 'the release is not there yet; run the same command again later'
  sleep "$POLL"
done

say 'published. Now the check that a buyer makes:'
for try in 1 2 3; do
  # GitHub's own attestation of the release can come a moment after the release.
  if bash tools/verify_release_external.sh "$V"; then break; fi
  [ "$try" -lt 3 ] || die "$V is published, but the check above failed"
  sleep "$POLL"
done
printf 'DONE: %s is published and checked: https://github.com/%s/releases/tag/%s\n' "$V" "$REPO" "$V"
