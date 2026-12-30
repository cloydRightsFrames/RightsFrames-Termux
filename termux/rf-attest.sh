#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf-attest.sh — read-only security attestation of the RightsFrames Termux node
# =============================================================================
#  Checks the phone against the security properties RightsFrames claims, saves
#  a JSON report, and with --record writes the report's SHA-256 into the ledger,
#  so the node's own security history becomes tamper-evident evidence.
#
#    bash termux/rf-attest.sh               # run every check, save a report
#    bash termux/rf-attest.sh --json        # print the JSON report on stdout
#    bash termux/rf-attest.sh --strict      # warnings fail the run too
#    bash termux/rf-attest.sh --record      # also append a node.attestation ledger entry
#    bash termux/rf-attest.sh --install     # make `rf-attest` a command (symlink)
#    RF_DATA_DIR=~/rightsframes-data rf-attest --pins ~/RightsFrames-Termux/pins/anchor-pins.jsonl
#
#  Checks (read-only, no network; only --record writes, one ledger entry):
#    checkout  origin is the pinned GitHub repository and embeds no credential;
#              no tracked file edited; not behind or ahead of the last fetched
#              origin/main, and fetched recently
#    ledger    hash chain and anchors verify (RF_DATA_DIR); the ledger verifies
#              against the off-device pins file (RF_PINS_FILE, --pins) and the
#              newest pin is recent (RF_ATTEST_MAX_AGE_DAYS, default 7)
#    keys      signing keys sealed at rest; RF_REQUIRE_SEALED_KEYS=1; data
#              directory, private keys and passphrase file owner-only, and the
#              passphrase file kept outside the data directory; data directory
#              not on Android shared storage
#    secrets   plaintext credentials (Anthropic, OpenAI, GitHub, AWS, Slack,
#              Google, private keys, passwords in URLs, inline key passphrases)
#              in shell start-up files, shell histories, Termux:Boot and runit
#              scripts and .env files; well-known credential variables exported
#              in this shell. Only file:line and the kind are reported, never a value
#    termux    package lists refreshed recently with no pending upgrades; sshd
#              refuses password and empty-password logins
#
#  A node an attacker fully controls can lie to its own attestation. This finds
#  drift and mistakes on an honest node; off-device pins are what catch a
#  rewritten history.
#
#  Exit codes: 0 no failures, 4 a failure (or, with --strict, a warning) or a
#  refused --record, 1 usage or internal error.
#  Reports: ~/.rightsframes/attest/reports/  Log: ~/.rightsframes/attest/rf-attest.log
# =============================================================================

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

set -Eeuo pipefail
umask 077

readonly RF_ATTEST_VERSION="1.2.4"
readonly EXPECTED_REPO="cloydRightsFrames/RightsFrames-Termux"
readonly REPORT_SCHEMA="rf.node-attestation.v1"

SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
CODE_DIR="$(cd -- "$(dirname -- "$SELF")/.." && pwd -P)"

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
SVDIR="${SVDIR:-$PREFIX/var/service}"
RF_REPO_DIR="${RF_REPO_DIR:-$CODE_DIR}"
RF_ATTEST_BRANCH="${RF_ATTEST_BRANCH:-main}"
RF_ATTEST_HOME="${RF_ATTEST_HOME:-$HOME/.rightsframes/attest}"
RF_ATTEST_MAX_AGE_DAYS="${RF_ATTEST_MAX_AGE_DAYS:-7}"
RF_PINS_FILE="${RF_PINS_FILE:-$CODE_DIR/pins/anchor-pins.jsonl}"
PYTHON="${PYTHON:-python3}"
LOG_FILE="$RF_ATTEST_HOME/rf-attest.log"
REPORT_DIR="$RF_ATTEST_HOME/reports"
NOW="$(date +%s)"

JSON=0
STRICT=0
RECORD=0
MODE="attest"
DATA_DIR=""
declare -a RESULTS=()
declare -A STATUS_OF=()
PASS=0 WARN=0 FAIL=0 SKIP=0

# ---------------------------------------------------------------- output ---
die() { printf 'rf-attest: %s\n' "$1" >&2; exit 1; }
trap 'printf "rf-attest: internal error at line %s\n" "$LINENO" >&2; exit 1' ERR

usage() {
  sed -n '/^#  Checks the phone/,/^#  Reports:/p' "$SELF" | sed 's/^#  \{0,1\}//'
}

# --------------------------------------------------------------- arguments ---
while (($#)); do
  case "$1" in
    attest) MODE="attest" ;;
    --json) JSON=1 ;;
    --strict) STRICT=1 ;;
    --record) RECORD=1 ;;
    --install) MODE="install" ;;
    --repo)
      [[ $# -ge 2 && -n $2 ]] || die "--repo needs a directory"
      RF_REPO_DIR="$2"; shift ;;
    --data-dir)
      [[ $# -ge 2 && -n $2 ]] || die "--data-dir needs a directory"
      RF_DATA_DIR="$2"; shift ;;
    --pins)
      [[ $# -ge 2 && -n $2 ]] || die "--pins needs a file"
      RF_PINS_FILE="$2"; shift ;;
    --version) printf 'rf-attest %s\n' "$RF_ATTEST_VERSION"; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

[[ $RF_ATTEST_MAX_AGE_DAYS =~ ^[0-9]{1,5}$ ]] || die "RF_ATTEST_MAX_AGE_DAYS must be a whole number of days"
[[ $RF_ATTEST_BRANCH =~ ^[A-Za-z0-9._/-]+$ ]] || die "RF_ATTEST_BRANCH is not a valid branch name"
[[ $RF_PINS_FILE == /* ]] || RF_PINS_FILE="$PWD/$RF_PINS_FILE"

# With --json, stdout carries only the report; the human view goes to stderr.
if ((JSON)); then exec 3>&1 1>&2; else exec 3>&1; fi
if [[ -t 1 ]]; then
  C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'; C_DIM=$'\e[2m'; C_B=$'\e[1m'; C_OFF=$'\e[0m'
else
  C_OK=""; C_WARN=""; C_ERR=""; C_DIM=""; C_B=""; C_OFF=""
fi

section() { printf '\n%s▸ %s%s\n' "$C_B" "$1" "$C_OFF"; }
note()    { printf '  %s○ %s%s\n' "$C_DIM" "$1" "$C_OFF"; }
# shellcheck disable=SC2088  # a literal ~ for display, never expanded
tilde()   { local p=$1; [[ $p == "$HOME"/* ]] && p="~/${p#"$HOME"/}"; printf '%s' "$p"; }
mtime()   { stat -c %Y -- "$1" 2>/dev/null || printf '0'; }
g()       { git -C "$RF_REPO_DIR" "$@"; }

# Record one check: id, pass|warn|fail|skip, one-line detail.
result() {
  local id=$1 status=$2 detail=${3:-}
  detail=${detail//$'\t'/ }; detail=${detail//$'\r'/ }; detail=${detail//$'\n'/ }
  case $status in
    pass) PASS=$((PASS + 1)); printf '  %s●%s %-20s %s\n' "$C_OK" "$C_OFF" "$id" "$detail" ;;
    warn) WARN=$((WARN + 1)); printf '  %s▲%s %-20s %s\n' "$C_WARN" "$C_OFF" "$id" "$detail" ;;
    fail) FAIL=$((FAIL + 1)); printf '  %s✖%s %-20s %s\n' "$C_ERR" "$C_OFF" "$id" "$detail" ;;
    skip) SKIP=$((SKIP + 1)); printf '  %s○ %-20s %s%s\n' "$C_DIM" "$id" "$detail" "$C_OFF" ;;
    *) die "internal: status '$status' for $id" ;;
  esac
  RESULTS+=("$id"$'\t'"$status"$'\t'"$detail")
  STATUS_OF[$id]=$status
}
pass() { result "$1" pass "${2:-}"; }
warn() { result "$1" warn "${2:-}"; }
fail() { result "$1" fail "${2:-}"; }
skip() { result "$1" skip "${2:-}"; }

# -------------------------------------------------------------- checkout ---
check_checkout() {
  section "Checkout  $(tilde "$RF_REPO_DIR")"
  if ! command -v git >/dev/null 2>&1; then
    local id
    for id in checkout.origin checkout.clean checkout.current; do skip "$id" "git not installed (pkg install git)"; done
    return 0
  fi
  if ! g rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    fail checkout.origin "not a git checkout"
    skip checkout.clean "not a git checkout"
    skip checkout.current "not a git checkout"
    return 0
  fi

  # The configured URL, not `git remote get-url` (which expands insteadOf rewrites).
  local url shown normalized expected
  url="$(g config --get remote.origin.url 2>/dev/null || true)"
  shown="$(printf '%s' "$url" | sed -E 's#://[^/@]*@#://***@#')"
  normalized="$(printf '%s' "$url" | tr '[:upper:]' '[:lower:]' | sed -E 's#^(https?://|ssh://)?([^/@]*@)?##; s#^github\.com[:/]#github.com/#; s#\.git$##; s#/+$##')"
  expected="github.com/${EXPECTED_REPO,,}"
  if [[ -z $url ]]; then
    fail checkout.origin "no 'origin' remote"
  elif [[ $url =~ ^https?://[^/]*@ ]]; then
    fail checkout.origin "origin URL embeds a credential ($shown); use a credential helper instead"
  elif [[ $normalized == "$expected" ]]; then
    pass checkout.origin "$expected"
  else
    fail checkout.origin "origin is $shown, expected https://github.com/$EXPECTED_REPO"
  fi

  local dirty count names
  dirty="$(g status --porcelain --untracked-files=no 2>/dev/null || true)"
  if [[ -z $dirty ]]; then
    pass checkout.clean "no tracked file differs from HEAD"
  else
    count="$(printf '%s\n' "$dirty" | wc -l | tr -d ' ')"
    names="$(printf '%s\n' "$dirty" | cut -c4- | sed -n '1,3p' | paste -sd ',' - | sed 's/,/, /g')"
    ((count > 3)) && names+=", …"
    warn checkout.clean "$count tracked file(s) differ from HEAD: $names"
  fi

  local ref="refs/remotes/origin/$RF_ATTEST_BRANCH" behind ahead head git_dir age="" when=""
  if ! g rev-parse --verify -q "$ref" >/dev/null 2>&1; then
    skip checkout.current "origin/$RF_ATTEST_BRANCH never fetched; run rf-sync"
    return 0
  fi
  behind="$(g rev-list --count "HEAD..$ref")"
  ahead="$(g rev-list --count "$ref..HEAD")"
  head="$(g rev-parse --short=12 HEAD)"
  git_dir="$(g rev-parse --absolute-git-dir)"
  if [[ -f $git_dir/FETCH_HEAD ]]; then
    age=$(( (NOW - $(mtime "$git_dir/FETCH_HEAD")) / 86400 ))
    when=", fetched ${age}d ago"
  fi
  local branch
  branch="$(g symbolic-ref --short -q HEAD 2>/dev/null || printf 'detached HEAD')"
  if ((ahead > 0)); then
    warn checkout.current "$ahead commit(s) on $branch not yet on origin/$RF_ATTEST_BRANCH (HEAD $head$when)"
  elif ((behind > 0)); then
    warn checkout.current "$behind commit(s) behind origin/$RF_ATTEST_BRANCH$when; run rf-sync"
  elif [[ -n $age ]] && ((age > RF_ATTEST_MAX_AGE_DAYS)); then
    warn checkout.current "at origin/$RF_ATTEST_BRANCH $head, but last fetched ${age}d ago; run rf-sync --dry-run"
  else
    pass checkout.current "at origin/$RF_ATTEST_BRANCH $head$when"
  fi
}

# ----------------------------------------------------------- ledger, keys ---
readonly LEDGER_IDS=(ledger.integrity ledger.pinned ledger.pin_age keys.sealed keys.required keys.permissions keys.storage)

# Emits "id<TAB>status<TAB>detail" lines. Reads only: the ledger is opened
# read-only and the pin check exports its bundle to a temporary directory.
read -r -d '' PY_LEDGER <<'PY' || true
import contextlib
import datetime as dt
import json
import os
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, '.')
max_age, pins_file = int(sys.argv[1]), sys.argv[2]
home = os.environ.get('HOME', '')


def out(check, status, detail):
    print(f'{check}\t{status}\t{" ".join(str(detail).split())}', flush=True)


def tilde(path):
    path = str(path)
    return '~/' + path[len(home) + 1:] if home and path.startswith(home + '/') else path


def why(exc):
    return f'{type(exc).__name__}: {exc}'


from core import rf_core  # noqa: E402

data = rf_core.DATA_DIR
pins_shown = tilde(pins_file)

# ledger.integrity: hash chain and anchor signatures, public keys only.
ledger_ok = False
def has_ledger_table():
    uri = rf_core.DB_PATH.as_uri() + '?mode=ro'
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5)) as conn:
        return conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' "
                            "AND name = 'ledger_entries'").fetchone() is not None


if not rf_core.DB_PATH.exists():
    out('ledger.integrity', 'fail', f'no ledger.db in {tilde(data)}')
elif not has_ledger_table():
    out('ledger.integrity', 'fail', f'{tilde(rf_core.DB_PATH)} is not a RightsFrames ledger '
        '(no ledger_entries table); point RF_DATA_DIR at the right directory')
else:
    try:
        chain, anchors = rf_core.verify_existing_ledger()
        ledger_ok = bool(chain[0] and anchors[0])
        if ledger_ok:
            out('ledger.integrity', 'pass', f'{chain[1]}; {anchors[1]}')
        else:
            out('ledger.integrity', 'fail', anchors[1] if chain[0] else chain[1])
    except Exception as exc:
        out('ledger.integrity', 'fail', why(exc))

# ledger.pinned: the published pin tool, so its exit codes are the contract.
if not ledger_ok:
    out('ledger.pinned', 'skip', 'ledger did not verify')
    out('ledger.pin_age', 'skip', 'ledger did not verify')
elif not rf_core._anchorlog.shown(rf_core.ANCHOR_PATH):
    # Nothing is signed yet, so there is nothing to pin (and no public key to export).
    out('ledger.pinned', 'warn', 'no anchors yet: entries are hash-chained but unsigned, so a '
        'database-level attacker could rewrite them. Create and pin the first anchor: python '
        f'tools/rf_pin_anchor.py pin --create-anchor --pins {pins_shown}')
    out('ledger.pin_age', 'skip', 'no anchors yet')
else:
    proc = subprocess.run([sys.executable, 'tools/rf_pin_anchor.py', 'check', '--pins', pins_file],
                          capture_output=True, text=True, timeout=600, check=False)
    fields = dict(line.split(': ', 1) for line in proc.stdout.splitlines()
                  if ': ' in line and not line.startswith('WARNING'))
    pin_cmd = f'python tools/rf_pin_anchor.py pin --pins {pins_shown}'
    if proc.returncode == 0:
        out('ledger.pinned', 'pass',
            f'verifies against {fields.get("pins", "?")} pin(s) in {pins_shown} (anchor_pinned)')
    elif proc.returncode == 10:
        out('ledger.pinned', 'warn',
            f'no pin in {pins_shown} covers this ledger (trust: {fields.get("trust_level", "?")}); '
            f'pin it and push the pins file: {pin_cmd}')
    else:
        lines = (proc.stderr or proc.stdout).strip().splitlines() or [f'exit {proc.returncode}']
        out('ledger.pinned', 'fail',
            f'ledger does not match {pins_shown}: {lines[-1].removeprefix("FAILED: ")}')

    # ledger.pin_age: everything after the newest pin could be rewritten by a key holder.
    try:
        anchor_list = rf_core._anchorlog.shown(rf_core.ANCHOR_PATH)
        pins = []
        if os.path.exists(pins_file):
            for raw in Path(pins_file).read_text(encoding='utf-8').splitlines():
                if raw.strip():
                    pins.append(json.loads(raw))
        if not anchor_list:
            out('ledger.pin_age', 'skip', 'no anchors yet')
        elif not pins:
            out('ledger.pin_age', 'skip', 'no pins yet')
        else:
            newest = max(pins, key=lambda p: p['seq'])
            pinned_at = dt.datetime.fromisoformat(newest['pinned_at'].replace('Z', '+00:00'))
            age = (dt.datetime.now(dt.timezone.utc) - pinned_at).days
            since = anchor_list[-1]['seq'] - newest['seq']
            if since <= 0:
                out('ledger.pin_age', 'pass', f'newest anchor #{anchor_list[-1]["seq"]} is pinned ({age}d ago)')
            elif age <= max_age:
                out('ledger.pin_age', 'pass', f'{since} anchor(s) since pin #{newest["seq"]} ({age}d ago)')
            else:
                out('ledger.pin_age', 'warn',
                    f'{since} anchor(s) since the newest pin #{newest["seq"]}, {age} days ago; '
                    f'a signing-key holder could rewrite them undetected. Pin and push: {pin_cmd}')
    except Exception as exc:
        out('ledger.pin_age', 'skip', f'could not read anchors or pins ({why(exc)})')

# keys.sealed / keys.required: at-rest custody, from file headers only.
try:
    custody = rf_core.key_custody()
except Exception as exc:
    custody = None
    out('keys.sealed', 'fail', f'cannot read signing keys ({why(exc)})')
    out('keys.required', 'skip', 'signing keys unreadable')
if custody is not None:
    present = {role: custody[role] for role in ('ed25519', 'mldsa65', 'mldsa87', 'slhdsa')
               if role in custody and not custody[role].get('absent')}
    if not present:
        out('keys.sealed', 'skip', 'no private signing keys here (verify-only node)')
        out('keys.required', 'skip', 'no private signing keys here')
    else:
        malformed = [r for r, d in present.items() if d.get('malformed')]
        plain = [r for r, d in present.items() if not d.get('sealed')]
        if malformed:
            out('keys.sealed', 'fail', f'malformed sealed key: {", ".join(malformed)}')
        elif plain:
            out('keys.sealed', 'warn', f'{", ".join(plain)} key stored in plaintext; seal with: '
                f'python tools/rf_seal_keys.py --data-dir {tilde(data)}')
        else:
            out('keys.sealed', 'pass', ', '.join(f'{r} sealed ({d.get("kdf")})' for r, d in present.items()))
        if custody.get('sealing_required'):
            out('keys.required', 'pass', 'RF_REQUIRE_SEALED_KEYS=1: plaintext keys are refused')
        else:
            out('keys.required', 'warn',
                'RF_REQUIRE_SEALED_KEYS is not set here; a plaintext key would still load')

# keys.permissions: owner-only data directory, private keys and passphrase file.
problems, cautions = [], []
try:
    info = os.stat(data)
    if info.st_uid != os.getuid():
        problems.append(f'data dir owned by uid {info.st_uid}')
    if info.st_mode & 0o077:
        problems.append(f'data dir is {stat.S_IMODE(info.st_mode):o} (chmod 700 {tilde(data)})')
    for name in ('signing_key.pem', 'signing_key_mldsa65.pem', 'signing_key_mldsa87.pem',
                 'signing_key_slhdsa.pem'):
        path = data / name
        if path.exists() and path.stat().st_mode & 0o077:
            problems.append(f'{name} is {stat.S_IMODE(path.stat().st_mode):o} (chmod 600)')
    passphrase_file = os.environ.get('RF_KEY_PASSPHRASE_FILE', '').strip()
    if passphrase_file:
        path = Path(passphrase_file)
        if not path.is_file():
            problems.append(f'RF_KEY_PASSPHRASE_FILE {tilde(path)} is not a file')
        else:
            if path.stat().st_mode & 0o077:
                problems.append(f'passphrase file is {stat.S_IMODE(path.stat().st_mode):o} (chmod 600)')
            if path.resolve().is_relative_to(Path(os.path.realpath(data))):
                cautions.append('passphrase file is inside the data dir, so one copy of the '
                                'directory carries both the sealed keys and their passphrase')
except Exception as exc:
    problems.append(why(exc))
if problems:
    out('keys.permissions', 'fail', '; '.join(problems + cautions))
elif cautions:
    out('keys.permissions', 'warn', '; '.join(cautions))
else:
    out('keys.permissions', 'pass', 'data dir and private keys owner-only')

# keys.storage: Android shared storage is readable by any app holding storage permission.
real = os.path.realpath(data)
if real == '/sdcard' or real.startswith(('/storage/', '/sdcard/', '/mnt/sdcard', '/data/media/', '/mnt/user/')):
    out('keys.storage', 'fail', f'{real} is Android shared storage: any app with storage '
        'permission can read the ledger and keys; move it under $HOME')
else:
    out('keys.storage', 'pass', f'{tilde(real)} is not on Android shared storage')
PY

check_ledger() {
  section "Ledger and keys"
  local id line status detail
  if [[ -z ${RF_DATA_DIR:-} ]]; then
    for id in "${LEDGER_IDS[@]}"; do skip "$id" "RF_DATA_DIR not set"; done
    return 0
  fi
  if [[ ! -d $RF_DATA_DIR ]]; then
    fail ledger.integrity "data dir $(tilde "$RF_DATA_DIR") does not exist; point RF_DATA_DIR at the directory that holds ledger.db"
    for id in "${LEDGER_IDS[@]:1}"; do skip "$id" "no data dir"; done
    return 0
  fi
  if ! command -v "$PYTHON" >/dev/null 2>&1; then
    for id in "${LEDGER_IDS[@]}"; do fail "$id" "$PYTHON not found (pkg install python)"; done
    return 0
  fi
  if ! DATA_DIR="$(cd -- "$RF_DATA_DIR" 2>/dev/null && pwd -P)"; then
    DATA_DIR=""
    fail ledger.integrity "data dir $(tilde "$RF_DATA_DIR") is not accessible"
    for id in "${LEDGER_IDS[@]:1}"; do skip "$id" "no data dir"; done
    return 0
  fi
  note "data $(tilde "$DATA_DIR")  pins $(tilde "$RF_PINS_FILE")"
  while IFS=$'\t' read -r id status detail; do
    [[ -n $id && " ${LEDGER_IDS[*]} " == *" $id "* && -z ${STATUS_OF[$id]:-} ]] || continue
    case $status in pass|warn|fail|skip) result "$id" "$status" "$detail" ;; esac
  done < <(cd "$CODE_DIR" && RF_DATA_DIR="$DATA_DIR" "$PYTHON" -c "$PY_LEDGER" \
             "$RF_ATTEST_MAX_AGE_DAYS" "$RF_PINS_FILE" 2>>"$LOG_FILE" || true)
  # Fail closed: a check the helper never reported did not pass.
  for id in "${LEDGER_IDS[@]}"; do
    [[ -n ${STATUS_OF[$id]:-} ]] || fail "$id" "check did not run (see $(tilde "$LOG_FILE"))"
  done
}

# --------------------------------------------------------------- secrets ---
# Most specific first: a line is reported once, under the first kind it matches.
readonly SECRET_KINDS=(anthropic_api_key openai_api_key github_token aws_access_key slack_token
                       google_api_key private_key inline_passphrase url_password)
readonly SECRET_RES=(
  'sk-ant-[a-z]+[0-9]*-[A-Za-z0-9_-]{20,}'
  'sk-proj-[A-Za-z0-9_-]{20,}'
  '(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})'
  '(AKIA|ASIA)[0-9A-Z]{16}'
  'xox[abposr]-[A-Za-z0-9-]{10,}'
  'AIza[0-9A-Za-z_-]{35}'
  '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----'
  "RF_KEY_PASSPHRASE=[\"']?[^\$\"'[:space:]]"
  '[A-Za-z][A-Za-z0-9+.-]*://[^/[:space:]:@]+:[^/[:space:]@$]+@'
)
readonly HISTORY_FILES=(.bash_history .zsh_history .python_history)
readonly CREDENTIAL_VARS=(ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_ADMIN_KEY OPENAI_API_KEY
                          GITHUB_TOKEN GH_TOKEN AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN RF_KEY_PASSPHRASE)

# The line numbers in file $1 where secret kind $2 appears. Only line numbers come out:
# the matching text never leaves the pipe. A private key counts only when key material
# follows its header, on the same line (a one-line key with escaped newlines) or on the
# next (a PEM body line, or the Proc-Type line of an encrypted PKCS#1 key). A command that
# only names the header, such as a search for it, holds no key. On the header's own line,
# key material is a run of 40 or more base64 characters with digits and both cases and
# few slashes; a path after a search for the header is not.
secret_lines() {
  local f=$1 i=$2
  if [[ ${SECRET_KINDS[i]} == private_key ]]; then
    awk 'function keylike(w,   slashes) {
           if (length(w) < 40 || w !~ /[0-9]/ || w !~ /[A-Z]/ || w !~ /[a-z]/) return 0
           slashes = gsub(/\//, "/", w)
           return slashes * 10 <= length(w)
         }
         want { if ((length($0) >= 40 && $0 ~ /^[A-Za-z0-9+\/]+=*$/) || $0 ~ /^Proc-Type:/) print want
                want = 0 }
         /-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----/ {
           rest = $0
           sub(/.*-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----/, "", rest)
           gsub(/[^A-Za-z0-9+\/]/, " ", rest)
           n = split(rest, words, " ")
           for (k = 1; k <= n; k++) if (keylike(words[k])) { print NR; next }
           want = NR
         }' "$f" 2>/dev/null || true
  else
    grep -naE -e "${SECRET_RES[i]}" -- "$f" 2>/dev/null | cut -d: -f1 || true
  fi
}

check_secrets() {
  section "Secrets"
  local -a files=() exposed=() findings=()
  local -A seen=()
  local f name i line mode why
  shopt -s nullglob
  for f in "$HOME"/.bashrc "$HOME"/.bash_profile "$HOME"/.bash_login "$HOME"/.profile \
           "$HOME"/.zshrc "$HOME"/.zprofile "$HOME"/.zshenv "$HOME"/.git-credentials "$HOME"/.netrc \
           "${HISTORY_FILES[@]/#/$HOME/}" "$PREFIX"/etc/bash.bashrc "$PREFIX"/etc/profile \
           "$PREFIX"/etc/profile.d/*.sh "$HOME"/.termux/boot/* "$SVDIR"/*/run; do
    [[ -f $f && -r $f ]] && files+=("$f")
  done
  shopt -u nullglob
  while IFS= read -r -d '' f; do files+=("$f"); done < <(
    find "$HOME" -maxdepth 3 -type f \( -name '.env' -o -name '*.env' -o -name '.env.*' \) \
      -not -path '*/.git/*' -not -path '*/node_modules/*' -print0 2>/dev/null || true)

  for f in "${files[@]}"; do
    for i in "${!SECRET_KINDS[@]}"; do
      while IFS= read -r line; do
        [[ -n $line && -z ${seen[$f:$line]:-} ]] || continue
        seen[$f:$line]=1
        # Exposed: already written to a log (shell history) or readable by others.
        name="${f##*/}"
        mode="$(stat -c %a -- "$f" 2>/dev/null || printf '0')"
        why=""
        if [[ " ${HISTORY_FILES[*]} " == *" $name "* ]]; then
          why=" [shell history]"
        elif (( (8#$mode & 8#077) != 0 )); then
          why=" [mode $mode]"
        fi
        if [[ -n $why ]]; then
          exposed+=("$(tilde "$f"):$line ${SECRET_KINDS[i]}$why")
        else
          findings+=("$(tilde "$f"):$line ${SECRET_KINDS[i]}")
        fi
      done < <(secret_lines "$f" "$i")
    done
  done

  local total=$(( ${#exposed[@]} + ${#findings[@]} ))
  if ((total == 0)); then
    pass secrets.files "no plaintext credentials in ${#files[@]} shell, boot, service and .env file(s)"
  else
    # Exposed findings first, so the cap of five never hides one.
    local shown
    findings=(${exposed[@]+"${exposed[@]}"} ${findings[@]+"${findings[@]}"})
    shown="$(printf '%s\n' "${findings[@]:0:5}" | paste -sd ',' - | sed 's/,/, /g')"
    ((total > 5)) && shown+=", +$(( total - 5 )) more"
    if ((${#exposed[@]} > 0)); then
      fail secrets.files "$total plaintext credential(s), ${#exposed[@]} exposed: $shown; revoke and reissue the exposed ones (marked), and keep the rest in owner-only files outside shell start-up files"
    else
      warn secrets.files "$total plaintext credential(s) in owner-only files: $shown; keep them out of shell start-up files and prefer short-lived keys"
    fi
  fi

  local -a exported=()
  for name in "${CREDENTIAL_VARS[@]}"; do
    [[ -n ${!name:-} ]] && exported+=("$name")
  done
  if ((${#exported[@]} == 0)); then
    pass secrets.environment "no well-known credential variable exported in this shell"
  else
    warn secrets.environment "exported to every process this shell starts: ${exported[*]}; load them only for the command that needs them"
  fi
}

# ---------------------------------------------------------------- termux ---
check_termux() {
  section "Termux"
  local lists="$PREFIX/var/lib/apt/lists" newest=0 f t age pkg pending=0
  local -a kept=()
  local -A held=()
  if [[ -d $lists ]] && command -v apt >/dev/null 2>&1; then
    for f in "$lists"/*; do
      [[ -f $f ]] || continue
      t="$(mtime "$f")"
      ((t > newest)) && newest=$t
    done
    if ((newest == 0)); then
      warn termux.packages "package lists never downloaded; run: pkg upgrade"
    else
      age=$(( (NOW - newest) / 86400 ))
      # Packages held on purpose (apt-mark hold) are reported, not counted as pending.
      while IFS= read -r pkg; do
        [[ -n $pkg ]] && held[$pkg]=1
      done < <(apt-mark showhold 2>/dev/null || true)
      while IFS= read -r pkg; do
        [[ -n $pkg ]] || continue
        if [[ -n ${held[$pkg]:-} ]]; then kept+=("$pkg"); else pending=$((pending + 1)); fi
      done < <(apt list --upgradable 2>/dev/null | grep 'upgradable from' | cut -d/ -f1 || true)
      local note=""
      ((${#kept[@]} > 0)) && note=" (held: ${kept[*]})"
      if ((age > RF_ATTEST_MAX_AGE_DAYS)); then
        warn termux.packages "package lists are ${age} days old; run: pkg upgrade"
      elif ((pending > 0)); then
        warn termux.packages "$pending package(s) have updates pending; run: pkg upgrade$note"
      else
        pass termux.packages "lists ${age}d old, no pending upgrades$note"
      fi
    fi
  else
    skip termux.packages "no Termux package database under $PREFIX"
  fi

  local cfg="$PREFIX/etc/ssh/sshd_config" pw="" empty="" effective="" source=""
  if [[ ! -f $cfg ]]; then
    skip termux.sshd "OpenSSH server not installed"
    return 0
  fi
  # Prefer sshd's own view (`sshd -T`): it follows Include files and applies defaults.
  if command -v sshd >/dev/null 2>&1 && effective="$(sshd -T -f "$cfg" 2>/dev/null)"; then
    pw="$(printf '%s\n' "$effective" | awk '$1=="passwordauthentication"{print $2; exit}')"
    empty="$(printf '%s\n' "$effective" | awk '$1=="permitemptypasswords"{print $2; exit}')"
    [[ -n $pw ]] && source="sshd -T"
  fi
  if [[ -z $source ]]; then
    # sshd uses the first value it reads for a keyword; Match blocks are per-connection.
    pw="$(awk 'tolower($1)=="match"{exit} tolower($1)=="passwordauthentication"{print tolower($2); exit}' "$cfg" 2>/dev/null || true)"
    empty="$(awk 'tolower($1)=="match"{exit} tolower($1)=="permitemptypasswords"{print tolower($2); exit}' "$cfg" 2>/dev/null || true)"
    source="$(tilde "$cfg")"
    grep -qiE '^[[:space:]]*include[[:space:]]' "$cfg" && source+="; Include files not inspected"
  fi
  if [[ $empty == yes ]]; then
    fail termux.sshd "empty passwords accepted (PermitEmptyPasswords yes, from $source)"
  elif [[ $pw == no ]]; then
    pass termux.sshd "key-only logins (PasswordAuthentication no, from $source)"
  else
    warn termux.sshd "password logins allowed (PasswordAuthentication ${pw:-yes by default}, from $source); once your key works, put PasswordAuthentication no at the top of $(tilde "$cfg") (sshd keeps the first value it reads) and restart sshd"
  fi
}

# ---------------------------------------------------------------- report ---
read -r -d '' PY_REPORT <<'PY' || true
import datetime as dt
import hashlib
import json
import os
import sys

version, schema, repo, head, data_dir, android, path = sys.argv[1:8]
checks = []
for line in sys.stdin.read().splitlines():
    if line:
        check, status, detail = (line.split('\t', 2) + ['', ''])[:3]
        checks.append({'id': check, 'status': status, 'detail': detail})
report = {
    'schema': schema,
    'rf_attest_version': version,
    'generated_at': dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'),
    'repo': {'path': repo, 'head': head or None},
    'data_dir': data_dir or None,
    'android_release': android or None,
    'summary': {s: sum(c['status'] == s for c in checks) for s in ('pass', 'warn', 'fail', 'skip')},
    'checks': checks,
}
blob = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode('utf-8')
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'wb') as handle:
    handle.write(blob)
    handle.flush()
    os.fsync(handle.fileno())
print(hashlib.sha256(blob).hexdigest())
PY

# Appends one entry: the report's digest and per-check statuses, never details.
read -r -d '' PY_RECORD <<'PY' || true
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, '.')
from core import rf_core  # noqa: E402

blob = Path(sys.argv[1]).read_bytes()
report = json.loads(blob)
entry = rf_core.append_entry('node.attestation', {
    'schema': report['schema'],
    'rf_attest_version': report['rf_attest_version'],
    'report_sha256': hashlib.sha256(blob).hexdigest(),
    'generated_at': report['generated_at'],
    'git_head': report['repo']['head'],
    'summary': report['summary'],
    'checks': {c['id']: c['status'] for c in report['checks']},
})
print(entry['id'], entry['entry_hash'])
PY

write_report() {
  REPORT_PATH=""
  REPORT_SHA=""
  if ! command -v "$PYTHON" >/dev/null 2>&1; then
    printf '  %s▲%s report not written: %s not found\n' "$C_WARN" "$C_OFF" "$PYTHON"
    return 0
  fi
  mkdir -p -- "$REPORT_DIR"
  local stamp head="" android=""
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  REPORT_PATH="$REPORT_DIR/attest-$stamp.json"
  local n=1
  while [[ -e $REPORT_PATH ]]; do REPORT_PATH="$REPORT_DIR/attest-$stamp-$n.json"; n=$((n + 1)); done
  head="$(g rev-parse HEAD 2>/dev/null || true)"
  command -v getprop >/dev/null 2>&1 && android="$(getprop ro.build.version.release 2>/dev/null || true)"
  REPORT_SHA="$(printf '%s\n' "${RESULTS[@]}" | "$PYTHON" -c "$PY_REPORT" "$RF_ATTEST_VERSION" \
    "$REPORT_SCHEMA" "$RF_REPO_DIR" "$head" "$DATA_DIR" "$android" "$REPORT_PATH" 2>>"$LOG_FILE")" \
    || { REPORT_PATH=""; printf '  %s✖%s report could not be written (see %s)\n' "$C_ERR" "$C_OFF" "$(tilde "$LOG_FILE")"; return 0; }
}

record_report() {
  if [[ -z $DATA_DIR ]]; then
    printf '  %s✖%s --record needs RF_DATA_DIR (or --data-dir) with a ledger\n' "$C_ERR" "$C_OFF"; return 1
  fi
  if [[ ${STATUS_OF[ledger.integrity]:-} != pass ]]; then
    printf '  %s✖%s not recorded: the ledger did not verify, and nothing is appended to it until it does\n' "$C_ERR" "$C_OFF"; return 1
  fi
  if [[ -z $REPORT_PATH ]]; then
    printf '  %s✖%s not recorded: no report was written\n' "$C_ERR" "$C_OFF"; return 1
  fi
  local entry
  if entry="$(cd "$CODE_DIR" && RF_DATA_DIR="$DATA_DIR" "$PYTHON" -c "$PY_RECORD" "$REPORT_PATH" 2>>"$LOG_FILE")"; then
    printf '  %s●%s recorded as ledger entry #%s (covered by the next anchor)\n' "$C_OK" "$C_OFF" "${entry%% *}"
    printf '%s RECORD entry=%s report=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${entry%% *}" "$REPORT_SHA" >>"$LOG_FILE"
  else
    printf '  %s✖%s ledger append failed (see %s)\n' "$C_ERR" "$C_OFF" "$(tilde "$LOG_FILE")"; return 1
  fi
}

do_install() {
  local link_dir="$PREFIX/bin"
  [[ -d $link_dir && -w $link_dir ]] || link_dir="$HOME/bin"
  mkdir -p -- "$link_dir"
  ln -sfn -- "$SELF" "$link_dir/rf-attest"
  chmod 0700 -- "$SELF"
  printf '  %s●%s installed %s -> %s (updates with every pull)\n' "$C_OK" "$C_OFF" "$link_dir/rf-attest" "$SELF"
  [[ :$PATH: == *":$link_dir:"* ]] || printf '  %s▲%s add %s to PATH\n' "$C_WARN" "$C_OFF" "$link_dir"
}

# ------------------------------------------------------------------ main ---
main() {
  mkdir -p -- "$RF_ATTEST_HOME"
  if [[ $MODE == install ]]; then
    do_install
    return 0
  fi
  printf '%s\n' "── RightsFrames node attestation $RF_ATTEST_VERSION ── $(date -u '+%Y-%m-%d %H:%M:%S UTC')"

  check_checkout
  check_ledger
  check_secrets
  check_termux

  printf '\n── %s%d pass%s · %s%d warn%s · %s%d fail%s · %d skip ──\n' \
    "$C_OK" "$PASS" "$C_OFF" "$C_WARN" "$WARN" "$C_OFF" "$C_ERR" "$FAIL" "$C_OFF" "$SKIP"
  write_report
  if [[ -n $REPORT_PATH ]]; then
    printf '  report %s\n  sha256 %s\n' "$(tilde "$REPORT_PATH")" "$REPORT_SHA"
    printf '%s RUN pass=%d warn=%d fail=%d skip=%d report=%s sha256=%s\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PASS" "$WARN" "$FAIL" "$SKIP" "$REPORT_PATH" "$REPORT_SHA" >>"$LOG_FILE"
  fi

  local rc=0
  ((FAIL > 0)) && rc=4
  ((STRICT && WARN > 0)) && rc=4
  if ((RECORD)); then
    record_report || rc=4
  fi
  if ((JSON)) && [[ -n $REPORT_PATH ]]; then
    cat -- "$REPORT_PATH" >&3
  fi
  # exit, not return: a non-zero return under set -e would fire the ERR trap.
  exit "$rc"
}

main
