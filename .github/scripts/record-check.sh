#!/usr/bin/env bash
# The steps of .github/workflows/record-check.yml: a daily check of a RightsFrames
# node's published record (its rf-node-pins branch) with tools/rf_buyer_check.py, on
# GitHub's machines instead of the node's. Kept out of the workflow so that
# tests/test_record_check.py can run them against a stand-in for GitHub's API.
#
#   record-check.sh last-tip      writes tip=COMMIT to $GITHUB_OUTPUT: the commit of the
#                                 record that the last successful run verified (nothing
#                                 on a first run)
#   record-check.sh check         runs the buyer check: --since that commit, with an age
#                                 limit, with the witnesses named in WITNESS_KEYS, and
#                                 failing on any lost-kit replacement not named in
#                                 KIT_REPLACEMENTS
#   record-check.sh branch-rules  fails unless GitHub refuses deleting the branch and
#                                 force-pushing to it
#
# Settings (environment):
#   RECORD_REPOSITORY  owner/name of the GitHub repository whose record is checked
#                      (default: GITHUB_REPOSITORY, the repository running this). Anyone
#                      can watch a node's record from a repository of their own.
#   BRANCH             the record's branch (default rf-node-pins)
#   MAX_AGE_HOURS      how old the newest signed and time-stamped anchor may be (default 30)
#   OUT_DIR            the report directory (default rf-record-check)
#   SINCE              for check: the commit from last-tip
#   WITNESS_KEYS       verifier keys of the witnesses to require, separated by spaces or
#                      new lines; take them from the witness operators, never the node
#   WITNESS_QUORUM     how many of those witnesses must have cosigned (default: all)
#   KIT_REPLACEMENTS   the anchors of the lost-kit replacements the owner made, separated
#                      by commas (default: none). Any other replacement fails the check:
#                      if the owner did not make it, the node's keys are stolen.
#   PYTHON             the Python to run the check with (default python)
# GitHub Actions sets GITHUB_REPOSITORY, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY and
# RUNNER_TEMP; the workflow sets GH_TOKEN and DEFAULT_BRANCH.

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

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly TOOL="$HERE/../../tools/rf_buyer_check.py"
readonly WORKFLOW_FILE="record-check.yml"
readonly ARTIFACT="rf-record-check"
BRANCH="${BRANCH:-rf-node-pins}"
MAX_AGE_HOURS="${MAX_AGE_HOURS:-30}"
OUT_DIR="${OUT_DIR:-rf-record-check}"
PYTHON="${PYTHON:-python}"
RECORD_REPOSITORY="${RECORD_REPOSITORY:-${GITHUB_REPOSITORY:-}}"

die() {
  echo "::error::$*"
  exit 1
}

# The names go into GitHub API paths and a git URL, so only names GitHub allows.
check_names() {
  [[ $RECORD_REPOSITORY =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ && $RECORD_REPOSITORY != *..* ]] \
    || die "RECORD_REPOSITORY must be owner/name of a GitHub repository, not '${RECORD_REPOSITORY}'"
  [[ $BRANCH =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $BRANCH != *..* ]] \
    || die "BRANCH is not a branch name GitHub allows: '${BRANCH}'"
}

# Fails closed: when GitHub's API errs, the run fails rather than check without
# --since, because a successful run without it would become the next run's reference.
last_tip() {
  check_names
  : "${GITHUB_REPOSITORY:?}" "${GITHUB_OUTPUT:?}" "${RUNNER_TEMP:?}"
  local run_id artifact tip
  run_id="$(gh api "repos/${GITHUB_REPOSITORY}/actions/workflows/${WORKFLOW_FILE}/runs?branch=${DEFAULT_BRANCH:-main}&status=success&per_page=1" \
    --jq '.workflow_runs[0].id // empty')"
  if [[ -z $run_id ]]; then
    echo 'No earlier successful run: this run checks the whole history, without --since.'
    return 0
  fi
  artifact="$(gh api "repos/${GITHUB_REPOSITORY}/actions/runs/${run_id}/artifacts" \
    --jq "[.artifacts[] | select(.name == \"${ARTIFACT}\" and (.expired | not)) | .id] | first // empty")"
  if [[ -z $artifact ]]; then
    echo "::warning::The report of run ${run_id} has expired; this run checks without --since."
    return 0
  fi
  gh api "repos/${GITHUB_REPOSITORY}/actions/artifacts/${artifact}/zip" >"${RUNNER_TEMP}/last-report.zip"
  unzip -p "${RUNNER_TEMP}/last-report.zip" rf-buyer-report.json >"${RUNNER_TEMP}/last-report.json"
  tip="$("$PYTHON" - "${RUNNER_TEMP}/last-report.json" "$RECORD_REPOSITORY" "$BRANCH" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding='utf-8') as handle:
    report = json.load(handle)
tip = report.get('tip')
if not (isinstance(tip, str) and re.fullmatch('[0-9a-f]{40}', tip)):
    sys.exit('the report of the last successful run names no commit')
url = str(report.get('repository', '')).lower().rstrip('/')
url = url[:-len('.git')] if url.endswith('.git') else url
# A report about another repository or branch says nothing about this record.
print(tip if url.endswith('/' + sys.argv[2].lower()) and report.get('branch') == sys.argv[3] else '')
PY
)"
  if [[ -z $tip ]]; then
    echo "::warning::Run ${run_id} checked another record; this run checks without --since."
    return 0
  fi
  echo "Run ${run_id} verified ${BRANCH} at ${tip}; it must still be in the history."
  echo "tip=${tip}" >>"$GITHUB_OUTPUT"
}

check() {
  check_names
  local repo remote=origin url rc=0 key
  repo="$(git rev-parse --show-toplevel)"
  if [[ $RECORD_REPOSITORY != "${GITHUB_REPOSITORY:-}" ]]; then
    remote=record
    url="https://github.com/${RECORD_REPOSITORY}.git"
    if git -C "$repo" remote get-url "$remote" >/dev/null 2>&1; then
      git -C "$repo" remote set-url "$remote" "$url"
    else
      git -C "$repo" remote add "$remote" "$url"
    fi
  fi
  local args=(--repo "$repo" --remote "$remote" --branch "$BRANCH" --skip-demo
    --max-age-hours "$MAX_AGE_HOURS" --out-dir "$OUT_DIR")
  if [[ -n ${SINCE:-} ]]; then args+=(--since "$SINCE"); fi
  local keys=()
  read -r -d '' -a keys <<<"${WITNESS_KEYS:-}" || true
  for key in "${keys[@]}"; do args+=(--witness "$key"); done
  if [[ -n ${WITNESS_QUORUM:-} ]]; then args+=(--witness-quorum "$WITNESS_QUORUM"); fi
  args+=(--known-kit-replacements "${KIT_REPLACEMENTS:-none}")
  mkdir -p "$OUT_DIR"
  "$PYTHON" "$TOOL" "${args[@]}" >"$OUT_DIR/summary.txt" 2>&1 || rc=$?
  cat "$OUT_DIR/summary.txt"
  if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    {
      echo "### Published record of ${RECORD_REPOSITORY}"
      echo
      echo '```'
      cat "$OUT_DIR/summary.txt"
      echo '```'
    } >>"$GITHUB_STEP_SUMMARY"
  fi
  return "$rc"
}

branch_rules() {
  check_names
  local types rule
  types="$(gh api "repos/${RECORD_REPOSITORY}/rules/branches/${BRANCH}" --jq '[.[].type] | join(" ")')"
  echo "Rules GitHub enforces on ${BRANCH} of ${RECORD_REPOSITORY}: ${types:-none}"
  for rule in deletion non_fast_forward; do
    if [[ " ${types} " != *" ${rule} "* ]]; then
      die "GitHub no longer enforces the ${rule} rule on ${BRANCH}: it would not refuse deleting the branch or force-pushing a rewrite of the published record."
    fi
  done
}

case "${1:-}" in
  last-tip) last_tip ;;
  check) check ;;
  branch-rules) branch_rules ;;
  *)
    echo "usage: $0 last-tip | check | branch-rules" >&2
    exit 2
    ;;
esac
