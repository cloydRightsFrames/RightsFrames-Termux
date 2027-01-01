#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf-daily.sh — daily attest, anchor, pin and publish for the Termux node
# =============================================================================
#  Once a day: attests the node and records the result in the ledger, signs a
#  new anchor that covers it, pins that anchor, and publishes the pins file to
#  GitHub with the proof that today's ledger is yesterday's with entries
#  appended, independent RFC 3161 time-stamps of the new anchor and, once
#  witnesses are set up, their cosignatures over the whole anchor log, so the
#  record the phone cannot quietly rewrite, backdate or show two ways grows
#  every day.
#
#    bash termux/rf-daily.sh --install   # make `rf-daily` a command, schedule it with cron
#    rf-daily                            # run it now
#    rf-daily status                     # last run, schedule, cron daemon, pins
#    rf-daily anchor                     # anchor and publish what the ledger holds now
#    rf-daily catch-up                   # run it now if the last one is overdue (cron asks)
#    rf-daily wake                       # what Android's own alarm runs, see below
#
#  Each run:
#    1  fetches the rf-node-pins branch from origin (the pinned GitHub repository)
#    2  stops unless the local pins file extends the published copy byte for
#       byte; a missing local file is restored from GitHub, and the very first
#       run starts from the checkout's pins/node-pins.jsonl
#    3  repairs the anchor log if a crash or power loss cut its last line short
#       (the fragment is kept and the repair recorded in the ledger), then stops
#       unless the ledger verifies against every pin
#    4  erases the private parts of entries whose time has come (docs/PERSONAL-DATA.md),
#       then runs rf-attest --record (a failing check is reported, not fatal)
#    5  appends an audit entry, signs a new anchor and pins it
#    6  has rf-backup save the new anchor and prove the copy, if a backup target is
#       set up; until then nothing about the anchor leaves the phone (see below)
#    7  exports the append-only proof from the previous pin to the new one
#       (two signed anchors and two public keys, no ledger entry) and checks it
#       with the independent verifier; published proofs are never redone
#    8  asks independent time-stamping authorities (DigiCert, Sectigo) to
#       time-stamp the new anchor's hash, and verifies each token against the
#       pinned TSA roots; only the hash leaves the phone
#    9  when witnesses are configured ($RF_DATA_DIR/witnesses.conf, written by
#       tools/rf_checkpoint.py), signs a checkpoint of the anchor log and asks
#       each witness to cosign it with the proof that it extends what that
#       witness cosigned before; with the quorum met, the cosigned checkpoint and
#       the anchor hashes it adds are published (docs/WITNESSING.md); while the
#       witnesses have not listed a new log yet, the run only warns
#   10  commits the pins file, the proofs, the time-stamps, the checkpoints and
#       a README to rf-node-pins as a fast-forward (never forced) and pushes it,
#       retrying; anything that could not be pushed goes out with the next run
#
#  A phone lost with a public anchor that no backup holds ends the record: whatever is
#  restored is behind it, and could only contradict it. Hence step 6. If the backup fails
#  (its target is out of reach, say), the anchor stays on the phone, signed and pinned, and
#  catch-up tries again every two hours. Once it has waited 12 hours (RF_BACKUP_FIRST), it is
#  published without a backup, and the run says that this needs attention.
#
#  rf-daily anchor is a run without steps 4 and 9, and its anchor never waits for a backup
#  that fails. It does not stand in for the day's
#  attestation, so it leaves last-run.json and the notification alone and writes
#  last-anchor.json. rf oversight seals each recorded run with it, before the run's
#  command starts and after it ends. Witnesses are asked once a day, by the daily run:
#  its checkpoint covers every anchor made since the last one.
#
#  A phone sleeps at night, and Android may stop Termux. So a run takes the Termux wake
#  lock first and leaves it held, which keeps the phone awake for the next night's timer
#  too, and cron asks rf-daily catch-up twice an hour. That does nothing until the last
#  run is more than a day old (the phone slept through the night, or the run broke off),
#  or failed two hours ago. Then it runs the day, or publishes the anchor that the last run
#  signed and could not push. With nothing to do itself, it asks rf-backup catch-up for a
#  backup, in case the last one is overdue or an anchor is still in none.
#
#  Cron runs inside Termux. Once Android has stopped Termux, or the phone was restarted, cron
#  is gone until somebody opens Termux again. So --install also gives Android itself an alarm,
#  through the Termux:API app and its package termux-api: about once an hour, whenever there is
#  a network, Android runs rf-daily wake, even then. That starts Termux's services again if
#  crond is not running, as opening Termux does, and goes on as catch-up. Android forgets the
#  alarm if Termux:API is stopped by force, so each day's run sets it anew. After a restart it
#  rings once the phone was unlocked. Let both apps run in the background: Android asks during
#  --install, or Android's settings, Apps, Termux and Termux:API, Battery, Unrestricted.
#
#  Anyone can check the published record: python3 tools/rf_buyer_check.py
#  (Windows: tools\rf-buyer-check.ps1).
#
#  Settings (environment; cron reads none of ~/.bashrc, so the defaults matter):
#    RF_DATA_DIR             ledger directory       default ~/rightsframes-data
#    RF_KEY_PASSPHRASE_FILE  key passphrase file    default ~/.rightsframes/secrets/rf_key_passphrase
#    RF_REQUIRE_SEALED_KEYS  refuse plaintext keys  default 1
#    RF_PINS_FILE            local pins file        default ~/.rightsframes/node-pins.jsonl
#    RF_REPO_DIR             checkout to push from  default: the checkout holding this script
#    RF_DAILY_BRANCH         published branch       default rf-node-pins
#    RF_DAILY_SCHEDULE       cron schedule          default "17 3 * * *" (03:17 every day)
#    RF_DAILY_RETRY_DELAYS   seconds between pushes default "30 120 600"
#    RF_BACKUP_FIRST         how many hours an anchor waits for a backup that fails, default 12;
#                            always: until there is one; 0: not at all; off: publish first
#    RF_DAILY_WAKE_LOCK      keep the phone awake   default on; off (a line of its own above
#                                                   the job in crontab -e): leave the lock alone
#    RF_DAILY_ALARM          Android's own alarm    on or off, with --install; what you chose stays
#    RF_TSA_URLS             time-stamp services    default "http://timestamp.digicert.com
#                                                   https://timestamp.sectigo.com"; empty: off
#    RF_ANCHOR_AUTO_REPAIR   repair a torn log      default on; off: stop and say so
#    RF_TSA_ROOTS            pinned TSA roots (PEM) default verifier/tsa-roots.pem
#
#  Each time-stamp is kept with revocation evidence for the authority's certificate
#  (an OCSP response or CRL, docs/DESIGN-TSA-REVOCATION.md) once its CA has evidence
#  newer than the token; later runs look for it for two weeks. Missing evidence never
#  fails a run.
#
#  Exit codes: 0 done; 4 needs attention (pins or ledger refused, a failing
#  attestation check, no time-stamp for the new anchor, or too few witness
#  cosignatures once the witnesses list the log); 5 anchored and pinned on the
#  phone but not pushed (GitHub out of reach, or no backup holds the anchor yet);
#  1 usage or setup error. A non-zero run also posts a Termux:API notification.
#  Log: ~/.rightsframes/daily/rf-daily.log  Last run: ~/.rightsframes/daily/last-run.json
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

readonly RF_DAILY_VERSION="1.8.0"
readonly EXPECTED_REPO="cloydRightsFrames/RightsFrames-Termux"
readonly PINS_NAME="node-pins.jsonl"
# Marks the cron and ~/.bashrc lines this script owns. Other tools also tag lines
# "# rf-daily", so ownership is never decided by that tag alone.
readonly CRON_TAG="# RightsFrames-Termux rf-daily"
readonly CATCH_UP_TAG="$CRON_TAG catch-up"
# This script's cron lines: the current tags, or a 1.0.0 line (old tag, this script's path).
readonly OURS_CRON_RE=' # RightsFrames-Termux rf-daily( catch-up)?$|/termux/rf-daily\.sh .* # rf-daily$'
# Its ~/.bashrc line: the RF_PINS_FILE export, with either tag.
readonly OURS_RC_RE='^export RF_PINS_FILE=.* # (RightsFrames-Termux rf-daily|rf-daily)$'

SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
CODE_DIR="$(cd -- "$(dirname -- "$SELF")/.." && pwd -P)"

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
# cron starts jobs with a bare PATH; Termux's own tools come first.
[[ -d $PREFIX/bin ]] && PATH="$PREFIX/bin:$PATH"
export PATH PREFIX
# Nor does it set TMPDIR, and Android has no writable /tmp.
if [[ -z ${TMPDIR:-} && -d $PREFIX/tmp ]]; then export TMPDIR="$PREFIX/tmp"; fi
# Never wait for a password prompt nobody will see.
export GIT_TERMINAL_PROMPT=0

export RF_DATA_DIR="${RF_DATA_DIR:-$HOME/rightsframes-data}"
export RF_REQUIRE_SEALED_KEYS="${RF_REQUIRE_SEALED_KEYS:-1}"
if [[ -z ${RF_KEY_PASSPHRASE_FILE:-} && -z ${RF_KEY_PASSPHRASE:-} \
      && -f $HOME/.rightsframes/secrets/rf_key_passphrase ]]; then
  export RF_KEY_PASSPHRASE_FILE="$HOME/.rightsframes/secrets/rf_key_passphrase"
fi
RF_PINS_FILE="${RF_PINS_FILE:-$HOME/.rightsframes/node-pins.jsonl}"
RF_REPO_DIR="${RF_REPO_DIR:-$CODE_DIR}"
RF_DAILY_BRANCH="${RF_DAILY_BRANCH:-rf-node-pins}"
RF_DAILY_SCHEDULE="${RF_DAILY_SCHEDULE:-}"
RF_DAILY_WAKE_LOCK="${RF_DAILY_WAKE_LOCK:-on}"
RF_DAILY_ALARM="${RF_DAILY_ALARM:-}"
RF_DAILY_RETRY_DELAYS="${RF_DAILY_RETRY_DELAYS-30 120 600}"
RF_BACKUP_FIRST="${RF_BACKUP_FIRST:-12}"
RF_DAILY_HOME="${RF_DAILY_HOME:-$HOME/.rightsframes/daily}"
RF_TSA_URLS="${RF_TSA_URLS-http://timestamp.digicert.com https://timestamp.sectigo.com}"
RF_TSA_ROOTS="${RF_TSA_ROOTS:-}"
PYTHON="${PYTHON:-python3}"
LOG_FILE="$RF_DAILY_HOME/rf-daily.log"
STATUS_FILE="$RF_DAILY_HOME/last-run.json"
CRON_OUT="$RF_DAILY_HOME/cron.out"
AWAKE_FILE="$RF_DAILY_HOME/awake"
# Android's alarm: the script it runs, when that last ran, how often cron has asked since, and
# whether you do not want it.
ALARM_FILE="$RF_DAILY_HOME/wake" RANG_FILE="$RF_DAILY_HOME/woken" UNRUNG_FILE="$RF_DAILY_HOME/unrung"
NO_ALARM_FILE="$RF_DAILY_HOME/no-alarm"
readonly MAX_LOG_BYTES=1048576
readonly LOCK_WAIT=900
# When catch-up steps in, in seconds: a day and five minutes after the last run, or two
# hours after one that published no anchor or broke off.
readonly OVERDUE_AFTER=86700 RETRY_AFTER=7200
# Android's alarm: its number, which is this script's own, and its period in milliseconds. Cron
# asks 48 times a day: after two days of that without a ring, the alarm does not work.
readonly ALARM_ID=317 ALARM_PERIOD=3600000 UNRUNG_MAX=99
# For pgrep -x: newer versions name a program by the path it was started with.
readonly CROND_RE='(.*/)?crond'
readonly CRON_FIELDS_RE='^[0-9*/,-]+( [0-9*/,-]+){4}$'
# A run once a day at a fixed time: the schedule that catch-up can make up for.
readonly ONCE_A_DAY_RE='^([0-9]{1,2}) [0-9]{1,2}( \*){3}$'

MODE="run"
REMOTE_TIP=""
ONLINE=0
SEQ=""
LEDGER_COUNT=""
ATTEST_SUMMARY=""
ATTEST_ENTRY=""
PUBLISHED=""
PINS_LOCAL=0
PINS_GITHUB=0
WORK_DIR=""
PROOFS_TOTAL=""
STAMPS_TOTAL=""
EVIDENCE_TOTAL=""
CHECKPOINTS_TOTAL=""
WITNESSED=""
LAST_ENDED=""
MAKING_UP=""
SIGNED=""
declare -a ATTENTION=()

# ---------------------------------------------------------------- output ---
die() { printf 'rf-daily: %s\n' "$1" >&2; exit 1; }

usage() {
  sed -n '/^#  Once a day/,/^#  Log:/p' "$SELF" | sed -E 's/^# {0,2}//'
}

while (($#)); do
  case "$1" in
    run) MODE="run" ;;
    anchor) MODE="anchor" ;;
    catch-up) MODE="catch-up" ;;
    wake) MODE="wake" ;;
    status) MODE="status" ;;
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
    --version) printf 'rf-daily %s\n' "$RF_DAILY_VERSION"; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

if [[ $MODE == anchor ]]; then STATUS_FILE="$RF_DAILY_HOME/last-anchor.json"; fi
[[ $RF_DAILY_BRANCH =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $RF_DAILY_BRANCH != *..* \
   && $RF_DAILY_BRANCH != */ && $RF_DAILY_BRANCH != *.lock ]] \
  || die "RF_DAILY_BRANCH is not a valid branch name"
[[ -z $RF_DAILY_SCHEDULE || $RF_DAILY_SCHEDULE =~ $CRON_FIELDS_RE ]] \
  || die "RF_DAILY_SCHEDULE must be five cron fields, e.g. \"17 3 * * *\""
[[ $RF_DAILY_RETRY_DELAYS =~ ^[0-9\ ]*$ ]] || die "RF_DAILY_RETRY_DELAYS must be whole seconds separated by spaces"
[[ $RF_DAILY_ALARM =~ ^(on|off)?$ ]] || die "RF_DAILY_ALARM must be on or off"
[[ $RF_BACKUP_FIRST =~ ^(off|always|0|[1-9][0-9]{0,3})$ ]] || die "RF_BACKUP_FIRST must be a number of hours, always or off"
declare -A tsa_seen=()
for tsa_url in $RF_TSA_URLS; do
  [[ $tsa_url =~ ^https?://([a-z0-9.-]+)(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]] \
    || die "RF_TSA_URLS: '$tsa_url' is not an http(s) time-stamp URL"
  # Tokens are named after the host, so each service needs its own.
  [[ -z ${tsa_seen[${BASH_REMATCH[1]}]:-} ]] || die "RF_TSA_URLS: two services on ${BASH_REMATCH[1]}"
  tsa_seen[${BASH_REMATCH[1]}]=1
done
unset tsa_seen tsa_url
[[ -z $RF_TSA_ROOTS || $RF_TSA_ROOTS == /* ]] || RF_TSA_ROOTS="$PWD/$RF_TSA_ROOTS"
[[ $RF_PINS_FILE == /* ]] || RF_PINS_FILE="$PWD/$RF_PINS_FILE"
[[ $RF_DATA_DIR == /* ]] || RF_DATA_DIR="$PWD/$RF_DATA_DIR"
export RF_DATA_DIR

if [[ -t 1 ]]; then
  C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'; C_DIM=$'\e[2m'; C_OFF=$'\e[0m'
else
  C_OK=""; C_WARN=""; C_ERR=""; C_DIM=""; C_OFF=""
fi

ok()    { printf '  %s●%s %-10s %s\n' "$C_OK" "$C_OFF" "$1" "$2"; }
warn()  { printf '  %s▲%s %-10s %s\n' "$C_WARN" "$C_OFF" "$1" "$2"; }
bad()   { printf '  %s✖%s %-10s %s\n' "$C_ERR" "$C_OFF" "$1" "$2"; }
note()  { printf '  %s○ %-10s %s%s\n' "$C_DIM" "$1" "$2" "$C_OFF"; }
log()   { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG_FILE"; }
# shellcheck disable=SC2088  # a literal ~ for display, never expanded
tilde() { local p=$1; [[ $p == "$HOME"/* ]] && p="~/${p#"$HOME"/}"; printf '%s' "$p"; }
# core.fsync: a power loss leaves no file of git's that is empty or half written.
g()     { git -C "$RF_REPO_DIR" -c core.fsync=all "$@"; }
# Network git: give up on a stalled connection instead of hanging the job.
gnet()  { g -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 "$@"; }
# The last error line of a Python tool's output, without its FAILED: prefix.
reason() {
  local line
  line="$(printf '%s\n' "$1" | grep -E 'FAILED|Error' | tail -n 1 || true)"
  line="${line#FAILED: }"
  printf '%s' "${line:-unknown error}"
}
count_pins() { local n; n="$(grep -c . -- "$1" 2>/dev/null)" || n=0; printf '%s' "$n"; }
with_timeout() {
  local secs=$1; shift
  if command -v timeout >/dev/null 2>&1; then timeout "$secs" "$@"; else "$@"; fi
}

# Termux:API commands hang when the Termux:API app is missing, hence the timeout.
notify() {
  [[ $MODE == run ]] || return 0
  command -v termux-notification >/dev/null 2>&1 || return 0
  # A catch-up that fails again and again updates the notification without another sound.
  with_timeout 20 termux-notification --id rf-daily --priority high ${MAKING_UP:+--alert-once} \
    --title "RightsFrames daily: $1" --content "$2" >/dev/null 2>&1 || true
}
clear_notification() {
  [[ $MODE == run ]] || return 0
  command -v termux-notification-remove >/dev/null 2>&1 || return 0
  with_timeout 20 termux-notification-remove rf-daily >/dev/null 2>&1 || true
}

PY_STATUS=$(cat <<'PY'
import json, os, sys
path = sys.argv[1]
ints = {'exit_code', 'anchor_seq', 'ledger_count', 'pins_local', 'pins_github', 'attestation_entry',
        'proofs', 'timestamps', 'revocation', 'checkpoints', 'witnessed_size'}
data = {'schema': 'rf.daily-run.v1'}
for arg in sys.argv[2:]:
    key, _, value = arg.partition('=')
    if value == '':
        data[key] = None
    elif key in ints and value.isdigit():
        data[key] = int(value)
    elif key == 'attention':
        data[key] = [line for line in value.split('\n') if line]
    else:
        data[key] = value
tmp = path + '.tmp'
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, 'w', encoding='utf-8') as handle:
    json.dump(data, handle, indent=2, sort_keys=True)
    handle.write('\n')
os.replace(tmp, path)
PY
)

PY_SHOW=$(cat <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
print(f"  last run   {d.get('finished_at')}  {d.get('result')} (exit {d.get('exit_code')})")
if d.get('message'):
    print(f"  message    {d['message']}")
for line in d.get('attention') or []:
    print(f"  attention  {line}")
if d.get('anchor_seq') is not None:
    print(f"  anchor     #{d['anchor_seq']} over {d.get('ledger_count')} ledger entries")
if d.get('attestation'):
    entry = d.get('attestation_entry')
    print(f"  attest     {d['attestation']}" + (f"; ledger entry #{entry}" if entry else ''))
if d.get('witnessed_size') is not None:
    print(f"  witnessed  anchors #1 to #{d['witnessed_size']}")
if d.get('published_commit'):
    print(f"  published  {d.get('branch')} {d['published_commit'][:12]}")
PY
)

PY_TAKE_OVER=$(cat <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
print(d.get('attestation') or '', d.get('attestation_entry') or '', *(d.get('attention') or []), sep='\n')
PY
)

# ------------------------------------------------------------- run state ---
finish() {
  local rc=$1 message=${2:-} result attention=""
  trap - ERR
  if [[ -n $WORK_DIR && -d $WORK_DIR ]]; then rm -rf -- "$WORK_DIR"; fi
  case $rc in
    0) result="ok" ;;
    4) result="attention" ;;
    5) result="not_pushed" ;;
    *) result="error" ;;
  esac
  ((${#ATTENTION[@]})) && attention="$(printf '%s\n' "${ATTENTION[@]}")"
  if command -v "$PYTHON" >/dev/null 2>&1; then
    "$PYTHON" -c "$PY_STATUS" "$STATUS_FILE" \
      "version=$RF_DAILY_VERSION" "finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      "exit_code=$rc" "result=$result" "message=$message" "attention=$attention" \
      "branch=$RF_DAILY_BRANCH" "anchor_seq=$SEQ" "ledger_count=$LEDGER_COUNT" \
      "attestation=$ATTEST_SUMMARY" "attestation_entry=$ATTEST_ENTRY" \
      "pins_local=$PINS_LOCAL" "pins_github=$PINS_GITHUB" "published_commit=$PUBLISHED" \
      "proofs=$PROOFS_TOTAL" "timestamps=$STAMPS_TOTAL" "revocation=$EVIDENCE_TOTAL" \
      "checkpoints=$CHECKPOINTS_TOTAL" \
      "witnessed_size=$WITNESSED" \
      2>>"$LOG_FILE" || true
  fi
  log "END rc=$rc result=$result seq=${SEQ:-none} published=${PUBLISHED:-none} ${message}"
  if ((rc == 0)); then
    clear_notification
    printf '\n── %sdone%s ──\n' "$C_OK" "$C_OFF"
  else
    local content=$message
    [[ -z $content ]] && content="${ATTENTION[*]}"
    notify "$result" "$content"
    printf '\n── %s%s (exit %d)%s ──\n' "$C_ERR" "$result" "$rc" "$C_OFF"
  fi
  [[ $MODE != run || -z $PUBLISHED ]] || ask_for_backup || true  # it has its own exit code, log and notification
  exit "$rc"
}

# Without this script's lock, since sending a backup can take a while.
ask_for_backup() {
  [[ -z ${lock_fd:-} ]] || exec {lock_fd}>&-
  rf_backup catch-up
}
rf_backup() { RF_PINS_FILE="$RF_PINS_FILE" RF_REPO_DIR="$RF_REPO_DIR" "$BASH" "$CODE_DIR/termux/rf-backup.sh" "$@"; }

stop() { bad "$2" "$3"; finish "$1" "$3"; }

on_err() {
  # A failing command substitution reports in its own subshell; the parent reports once.
  ((BASH_SUBSHELL == 0)) || exit 1
  finish 1 "internal error at line $1 (see $(tilde "$LOG_FILE"))"
}

rotate() {
  local file=$1 size
  [[ -f $file ]] || return 0
  size="$(stat -c %s -- "$file" 2>/dev/null || printf '0')"
  if ((size > MAX_LOG_BYTES)); then
    mv -f -- "$file" "$file.1"
  fi
}

acquire_lock() {
  command -v flock >/dev/null 2>&1 || return 0
  [[ -z ${lock_fd:-} ]] || return 0  # catch-up already holds it
  exec {lock_fd}>"$RF_DAILY_HOME/lock"
  flock -n "$lock_fd" && return 0
  # The run that catch-up looks for is under way.
  [[ $MODE != catch-up ]] || exit 0
  # Another run takes a minute, and more while it makes a backup: wait for it instead of giving up.
  local ended
  ended="$(last_run finished_at)"
  note "lock" "another rf-daily is running; waiting up to ${LOCK_WAIT}s for it"
  flock -w "$LOCK_WAIT" "$lock_fd" || die "another rf-daily is running"
  # When the phone wakes, cron starts the daily run it missed and the catch-ups together, and
  # one of them does the day. Only cron's own run stops here: any other, such as the one
  # rf-kit starts to publish a rotation, may have something newer to publish.
  if [[ $MODE == run && /dev/fd/1 -ef $CRON_OUT && $(last_run finished_at) != "$ended" ]] && day_is_done; then
    ok "lock" "the other run has published the day: nothing left to do"
    exit 0
  fi
}

# A value that the last daily run left in last-run.json; empty: none.
last_run() {
  sed -n "s/^ *\"$1\": //p" -- "$STATUS_FILE" 2>/dev/null | sed -E 's/,$//; s/^null$//; s/^"(.*)"$/\1/' || true
}
# When the phone was switched on, if that was after the time given. Android opens nothing of Termux
# by itself then, which explains a missing night. It hides /proc/uptime from apps, not the clock.
readonly PY_RESTARTED='
import sys, time
on = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)))
print(on if on > sys.argv[1] else "")'
restarted_since() { "$PYTHON" -c "$PY_RESTARTED" "$1" 2>/dev/null || true; }
# Whether that run published its anchor.
day_is_done() { [[ $(last_run result) == ok || -n $(last_run published_commit) ]]; }
# When the last run in the log started, if it never ended.
broken_off() {
  grep -E '^[0-9TZ:-]+ (START|END) ' -- "$LOG_FILE" 2>/dev/null | tail -n 1 | sed -n 's/ START .*//p' || true
}

# A sleeping phone fires the timer hours late or never, and stops a run half way. Termux has
# one wake lock and does not count its holders, so it is left held, as rf-sync leaves it:
# releasing it would take it from the service stack too. When Android stops Termux the lock is
# gone, and opening Termux starts a new crond. "keep_awake once" takes the lock again for each
# new crond, and otherwise leaves a lock that you released yourself alone.
keep_awake() {
  local crond timer=""
  if [[ $RF_DAILY_WAKE_LOCK == off ]] || ! command -v termux-wake-lock >/dev/null 2>&1; then return 0; fi
  if crond="$(pgrep -ox "$CROND_RE" 2>/dev/null)"; then
    timer="$crond $(cut -d ' ' -f 22 "/proc/$crond/stat" 2>/dev/null || true)"
  fi
  if [[ ${1:-} == once ]] \
      && [[ -z $timer || $timer == "$(cat -- "$AWAKE_FILE" 2>/dev/null || true)" ]]; then return 0; fi
  if with_timeout 20 termux-wake-lock >/dev/null 2>&1; then
    printf '%s\n' "$timer" >"$AWAKE_FILE"
  elif [[ ${1:-} != once ]]; then
    note "awake" "termux-wake-lock failed: the phone may sleep through the next run"
  fi
}

# Android's scheduler takes a script without arguments, and the job's number: asking again
# replaces the job. Only with a network: a run without one could not publish, and the app fails
# while it describes a job that needs none (Termux:API 0.54, on Android 9 and newer).
set_alarm() {
  local script answer
  script="$(printf '#!%s\n# Android runs this about once an hour: rf-daily --install.\nexport HOME=%q PREFIX=%q\nexec %q %q wake' \
    "$BASH" "$HOME" "$PREFIX" "$BASH" "$SELF")"
  if [[ $script != "$(cat -- "$ALARM_FILE" 2>/dev/null || true)" ]]; then
    printf '%s\n' "$script" >"$ALARM_FILE.part"
    chmod 0700 -- "$ALARM_FILE.part"
    mv -f -- "$ALARM_FILE.part" "$ALARM_FILE"
    rm -f -- "$UNRUNG_FILE"
  fi
  answer="$(with_timeout 30 termux-job-scheduler --job-id "$ALARM_ID" --script "$ALARM_FILE" \
    --period-ms "$ALARM_PERIOD" --network any --battery-not-low false --persisted true 2>&1 || true)"
  [[ $answer == *"response 1"* ]]
}
# With the timer comes the alarm, on phones that were set up before there was one as well.
renew_alarm() {
  if [[ $MODE != run || -e $NO_ALARM_FILE || -z $(cron_line) ]] \
      || ! command -v termux-job-scheduler >/dev/null 2>&1; then return 0; fi
  set_alarm || note "alarm" "Termux:API did not set Android's alarm: if Android stops Termux, nothing runs until you open it"
}
# How often cron has asked since Android's alarm last rang.
unrung() { local n; n="$(cat -- "$UNRUNG_FILE" 2>/dev/null || true)"; [[ $n =~ ^[0-9]{1,6}$ ]] || n=0; printf '%s' "$((10#$n))"; }
count_unrung() { if [[ -e $ALARM_FILE ]]; then printf '%s\n' "$(($(unrung) + 1))" >"$UNRUNG_FILE"; fi; }

# --------------------------------------------------------------- 0 setup ---
check_setup() {
  command -v git >/dev/null 2>&1 || stop 1 "setup" "git is not installed (pkg install git)"
  command -v "$PYTHON" >/dev/null 2>&1 || stop 1 "setup" "$PYTHON is not installed (pkg install python)"
  g rev-parse --is-inside-work-tree >/dev/null 2>&1 \
    || stop 1 "origin" "$RF_REPO_DIR is not a git checkout (set RF_REPO_DIR)"
  # The configured URL, not `git remote get-url` (which expands insteadOf rewrites).
  local url normalized expected
  url="$(g config --get remote.origin.url 2>/dev/null || true)"
  normalized="$(printf '%s' "$url" | tr '[:upper:]' '[:lower:]' | sed -E 's#^(https?://|ssh://)?([^/@]*@)?##; s#^github\.com[:/]#github.com/#; s#\.git$##; s#/+$##')"
  expected="github.com/${EXPECTED_REPO,,}"
  [[ $url =~ ^https?://[^/]*@ ]] && stop 1 "origin" "origin URL embeds a credential; use a credential helper instead"
  [[ $normalized == "$expected" ]] || stop 1 "origin" "origin is '$url', expected https://github.com/$EXPECTED_REPO"
  ok "origin" "$expected"

  [[ -f $RF_DATA_DIR/ledger.db ]] \
    || stop 1 "ledger" "no ledger at $(tilde "$RF_DATA_DIR")/ledger.db (set RF_DATA_DIR)"
  case ${RF_REQUIRE_SEALED_KEYS,,} in
    1|true|yes|on)
      if [[ -n ${RF_KEY_PASSPHRASE_FILE:-} ]]; then
        [[ -r $RF_KEY_PASSPHRASE_FILE ]] \
          || stop 1 "keys" "passphrase file $(tilde "$RF_KEY_PASSPHRASE_FILE") is not readable"
      elif [[ -z ${RF_KEY_PASSPHRASE:-} ]]; then
        stop 1 "keys" "sealed keys need RF_KEY_PASSPHRASE_FILE; none set and ~/.rightsframes/secrets/rf_key_passphrase does not exist"
      fi ;;
  esac
}

# --------------------------------------------------------- 1 GitHub copy ---
fetch_published() {
  local ref="refs/remotes/origin/$RF_DAILY_BRANCH" rc=0
  gnet ls-remote --exit-code origin "refs/heads/$RF_DAILY_BRANCH" >/dev/null 2>>"$LOG_FILE" || rc=$?
  case $rc in
    0)
      if gnet fetch -q --no-tags origin "+refs/heads/$RF_DAILY_BRANCH:$ref" 2>>"$LOG_FILE"; then
        ONLINE=1
      fi ;;
    2) ONLINE=1 ;;
  esac
  REMOTE_TIP="$(g rev-parse -q --verify "$ref^{commit}" 2>/dev/null || true)"
  if ((ONLINE)) && ((rc == 2)); then
    if [[ -n $REMOTE_TIP ]]; then
      warn "github" "$RF_DAILY_BRANCH is gone from GitHub; republishing from the last fetched copy"
      ATTENTION+=("$RF_DAILY_BRANCH was missing on GitHub and is being republished")
    else
      note "github" "$RF_DAILY_BRANCH does not exist yet; this run creates it"
    fi
  elif ((ONLINE)); then
    ok "github" "$RF_DAILY_BRANCH at ${REMOTE_TIP:0:12}"
  elif [[ -n $REMOTE_TIP ]]; then
    warn "github" "GitHub unreachable; checking against the copy fetched $(g log -1 --format=%cr "$REMOTE_TIP")"
  else
    warn "github" "GitHub unreachable and $RF_DAILY_BRANCH never fetched; nothing to check against"
  fi
  if [[ -n $REMOTE_TIP ]] && ! g cat-file -e "$REMOTE_TIP:$PINS_NAME" 2>/dev/null; then
    stop 4 "github" "$RF_DAILY_BRANCH has no $PINS_NAME; it was not written by rf-daily, so nothing is pushed over it"
  fi
}

# ------------------------------------------------------------ 2 pins file ---
check_pins() {
  local shown checkout_pins="$RF_REPO_DIR/pins/$PINS_NAME" tmp
  shown="$(tilde "$RF_PINS_FILE")"
  if [[ ! -s $RF_PINS_FILE ]]; then
    mkdir -p -- "$(dirname -- "$RF_PINS_FILE")"
    tmp="$RF_PINS_FILE.tmp.$$"
    if [[ -n $REMOTE_TIP ]]; then
      g cat-file blob "$REMOTE_TIP:$PINS_NAME" >"$tmp"
      mv -f -- "$tmp" "$RF_PINS_FILE"
      warn "pins" "$shown was missing; restored $(count_pins "$RF_PINS_FILE") pin(s) from GitHub"
    elif [[ -s $checkout_pins ]]; then
      cp -- "$checkout_pins" "$tmp"
      mv -f -- "$tmp" "$RF_PINS_FILE"
      note "pins" "started $shown from $(tilde "$checkout_pins")"
    else
      note "pins" "no pins yet; this run writes the first"
    fi
  fi
  PINS_LOCAL="$(count_pins "$RF_PINS_FILE")"
  if [[ -z $REMOTE_TIP ]]; then
    ok "pins" "$shown: $PINS_LOCAL pin(s)"
    return 0
  fi
  local rsize lsize rsum lsum
  rsize="$(g cat-file -s "$REMOTE_TIP:$PINS_NAME")"
  lsize="$(stat -c %s -- "$RF_PINS_FILE" 2>/dev/null || printf '0')"
  rsum="$(g cat-file blob "$REMOTE_TIP:$PINS_NAME" | sha256sum | cut -d' ' -f1)"
  lsum="$(head -c "$rsize" -- "$RF_PINS_FILE" 2>/dev/null | sha256sum | cut -d' ' -f1)"
  PINS_GITHUB="$(g cat-file blob "$REMOTE_TIP:$PINS_NAME" | grep -c .)" || PINS_GITHUB=0
  if ((lsize < rsize)) || [[ $lsum != "$rsum" ]]; then
    local why="$shown ($PINS_LOCAL pin(s)) does not extend GitHub's copy ($PINS_GITHUB pin(s)): rewritten or truncated; nothing anchored or pushed"
    ATTENTION+=("pins file does not extend the copy on GitHub")
    bad "pins" "$why"
    printf '             compare: git -C %s show origin/%s:%s | diff - %s\n' \
      "$(tilde "$RF_REPO_DIR")" "$RF_DAILY_BRANCH" "$PINS_NAME" "$shown"
    finish 4 "$why"
  fi
  ok "pins" "$shown: $PINS_LOCAL pin(s), extends GitHub's $PINS_GITHUB"
}

# --------------------------------------------------------------- 3 ledger ---
# Only an incomplete last line is ever touched, and check_ledger still holds what is left
# to every pin, so a repair cannot hide an anchor that was removed or changed.
repair_torn_anchor_log() {
  local out rc=0
  [[ ${RF_ANCHOR_AUTO_REPAIR:-on} != off ]] || return 0
  out="$(cd "$CODE_DIR" && "$PYTHON" tools/rf_repair_anchor_log.py --data-dir "$RF_DATA_DIR" --check 2>&1)" || rc=$?
  ((rc == 2)) || return 0
  rc=0
  out="$(cd "$CODE_DIR" && "$PYTHON" tools/rf_repair_anchor_log.py --data-dir "$RF_DATA_DIR" 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  repair: /' >>"$LOG_FILE"
  if ((rc == 0)) && [[ $out == *'"status": "finished"'* ]]; then
    warn "anchor log" "an anchor that a crash or power loss interrupted is finished"
  elif ((rc == 0)); then
    warn "anchor log" "was cut short by a crash or power loss; repaired, and the repair is recorded in the ledger"
  else
    warn "anchor log" "was cut short by a crash or power loss; the repair did not verify: $(reason "$out")"
  fi
}

check_ledger() {
  local out rc=0 trust
  out="$(cd "$CODE_DIR" && "$PYTHON" tools/rf_pin_anchor.py check --pins "$RF_PINS_FILE" 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  check: /' >>"$LOG_FILE"
  if ((rc != 0 && rc != 10)); then
    ATTENTION+=("ledger does not verify against the pins")
    stop 4 "ledger" "does not verify: $(reason "$out"); nothing anchored or pushed"
  fi
  trust="$(printf '%s\n' "$out" | sed -n 's/^trust_level: //p')"
  ok "ledger" "verifies against $PINS_LOCAL pin(s) (${trust:-unknown})"
}

# -------------------------------------------------------- 4 private parts ---
erase_what_is_due() {
  local out rc=0 erased
  out="$(cd "$CODE_DIR" && "$PYTHON" tools/rf_private.py erase --due 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  private: /' >>"$LOG_FILE"
  erased="$(printf '%s\n' "$out" | sed -n 's/^PRIVATE_PARTS_ERASED=\([0-9][0-9]*\)$/\1/p')"
  if ((rc != 0 && rc != 3)); then
    warn "private" "could not erase what is due: $(reason "$out")"
    ATTENTION+=("private parts that are due were not erased")
  elif ((${erased:-0} > 0)); then
    ok "private" "$erased private part(s) erased: their time had come"
  fi
  ((rc != 3)) || note "private" "a program reads the ledger, so erased pages stay in its log until the next run"
}

# --------------------------------------------------------------- 4 attest ---
run_attest() {
  local out rc=0 fails
  out="$("$BASH" "$CODE_DIR/termux/rf-attest.sh" --repo "$RF_REPO_DIR" --data-dir "$RF_DATA_DIR" \
    --pins "$RF_PINS_FILE" --record 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  attest: /' >>"$LOG_FILE"
  ATTEST_SUMMARY="$(printf '%s\n' "$out" | sed -n 's/^── \(.* skip\) ──$/\1/p')"
  ATTEST_ENTRY="$(printf '%s\n' "$out" | sed -n 's/.*recorded as ledger entry #\([0-9][0-9]*\).*/\1/p')"
  fails="$(printf '%s\n' "$out" | grep '✖' || true)"
  if [[ -n $ATTEST_ENTRY ]]; then
    ok "attest" "${ATTEST_SUMMARY:-done}; recorded as ledger entry #$ATTEST_ENTRY"
  else
    bad "attest" "${ATTEST_SUMMARY:-rf-attest exited $rc}; not recorded"
    ATTENTION+=("attestation was not recorded (rf-attest exit $rc)")
  fi
  if [[ -n $fails ]]; then
    printf '%s\n' "$fails" | sed 's/^ */             /'
    while IFS= read -r line; do
      line="$(printf '%s' "$line" | sed -E 's/^ *✖ *//; s/  +/ /g')"
      ATTENTION+=("attest: $line")
    done <<<"$fails"
  fi
}

# --------------------------------------------------------- 5 anchor, pin ---
anchor_and_pin() {
  local out rc=0
  out="$(cd "$CODE_DIR" && "$PYTHON" tools/rf_pin_anchor.py pin --create-anchor --pins "$RF_PINS_FILE" 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  pin: /' >>"$LOG_FILE"
  if ((rc != 0)); then
    ATTENTION+=("anchor or pin failed")
    stop 4 "anchor" "anchor or pin failed: $(reason "$out") (see $(tilde "$LOG_FILE"))"
  fi
  SEQ="$(printf '%s\n' "$out" | sed -n 's/^seq: \([0-9][0-9]*\)$/\1/p')"
  LEDGER_COUNT="$(printf '%s\n' "$out" | sed -n 's/^ledger_count: \([0-9][0-9]*\)$/\1/p')"
  PINS_LOCAL="$(count_pins "$RF_PINS_FILE")"
  ok "anchor" "#${SEQ:-?} signed over ${LEDGER_COUNT:-?} ledger entries and pinned"
}

# ---------------------------------------------------------- 5b COSE roots ---
# The new anchor's Merkle root, signed once for COSE Receipts (RFC 9942): the receipt
# exporters build any number of receipts from it without a private key. A failure is
# reported and never stops the run; RF_COSE_ROOTS=off turns the step off.
cose_roots() {
  local out rc=0 signed
  if [[ ${RF_COSE_ROOTS:-on} == off ]]; then
    note "cose" "off (RF_COSE_ROOTS=off)"
    return 0
  fi
  out="$(cd "$CODE_DIR" && RF_DATA_DIR="$RF_DATA_DIR" "$PYTHON" tools/rf_cose_roots.py sign 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  cose: /' >>"$LOG_FILE"
  if ((rc != 0)); then
    warn "cose" "no COSE root signature this run: $(reason "$out") (see $(tilde "$LOG_FILE"))"
    return 0
  fi
  signed="$(printf '%s\n' "$out" | sed -n 's/^signed: \([0-9][0-9]*\)$/\1/p')"
  ok "cose" "${signed:-0} new root signature(s) for COSE Receipts (RFC 9942)"
}

# --------------------------------------------------------------- 6 backup ---
# What kept rf-backup from a proven copy, in its own words.
backup_problem() {
  printf '%s\n' "$1" | awk '
    /^ *✖/ { bad = $0 }  /^ *▲/ { warned = $0 }  /^rf-backup: / { stopped = $0 }
    END { line = stopped != "" ? stopped : bad != "" ? bad : warned
          sub(/^(rf-backup:| *✖| *▲) */, "", line); gsub(/  +/, " ", line)
          print line != "" ? line : "unknown error" }'
}
# Whether git's words, or rclone's, mean that the phone is offline: no name is found, or there is no way out.
offline() {
  case $1 in
    *"resolve host"* | *"Resolving timed out"* | *"is unreachable"* | *"dial tcp: lookup "*) return 0 ;;
  esac
  return 1
}
# How long the oldest anchor that is not public yet has waited, in seconds.
waited() {
  local since
  since="$(sed -n "$((PINS_GITHUB + 1))"'s/.*"anchor_created_at":"\([^"]*\)".*/\1/p' -- "$RF_PINS_FILE")"
  since="$(date -d "${since:-now}" +%s 2>/dev/null)" || since="$(date +%s)"
  printf '%s' "$(($(date +%s) - since))"
}

back_up_first() {
  local out rc=0 why age
  [[ $RF_BACKUP_FIRST != off ]] || return 0
  if [[ $MODE == anchor ]] && ((!ONLINE)); then
    note "backup" "left to a later run: without GitHub nothing is published now"
    return 0
  fi
  out="$(rf_backup anchor "$SEQ" 2>&1 </dev/null)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  backup: /' >>"$LOG_FILE"
  if ((rc == 0)); then
    ok "backup" "anchor #$SEQ is in a proven backup, so that it can be published"
    return 0
  fi
  why="$(backup_problem "$out")"
  # GitHub gave no answer either: then it is not the backup's target that is at fault.
  if ((!ONLINE)) && offline "$why"; then why="this phone has no internet"; fi
  if ((rc == 3)); then
    why="no backup target is set up"
    if [[ $RF_BACKUP_FIRST != always ]]; then
      warn "backup" "$why: if this phone is lost, its record ends (rf-backup --install TARGET)"
      return 0
    fi
  elif [[ $RF_BACKUP_FIRST != always ]]; then
    age="$(waited)"
    if [[ $MODE == anchor ]]; then
      warn "backup" "no backup holds anchor #$SEQ yet, and it is published all the same: $why"
      return 0
    elif ((age >= RF_BACKUP_FIRST * 3600)); then
      ATTENTION+=("no backup holds anchor #$SEQ, which is published all the same after $((age / 3600)) h: $why")
      bad "backup" "anchor #$SEQ waited $((age / 3600)) h for one and is published without: $why (see $(tilde "$LOG_FILE"))"
      return 0
    fi
  fi
  ATTENTION+=("no backup holds anchor #$SEQ yet: $why")
  stop 5 "backup" "anchor #$SEQ is signed and pinned, and is published once a backup holds it: $why"
}

# --------------------------------------------------------------- 7 proofs ---
# Scratch space for this run's new proofs and time-stamps; finish() removes it.
make_work_dir() {
  [[ -n $WORK_DIR ]] || WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rf-daily.XXXXXX")"
}

# The names of the files GitHub already has in a directory of the branch.
published_names() {
  if [[ -n $REMOTE_TIP ]] && g cat-file -e "$REMOTE_TIP:$1" 2>/dev/null; then
    g ls-tree --name-only "$REMOTE_TIP:$1"
  fi
}

export_proofs() {
  local out rc=0 have exported pairs not_hybrid
  make_work_dir
  have="$WORK_DIR/proofs-published"
  published_names proofs >"$have"
  out="$(cd "$CODE_DIR" && "$PYTHON" tools/rf_pin_proofs.py --data-dir "$RF_DATA_DIR" \
    --pins "$RF_PINS_FILE" --have-file "$have" --out-dir "$WORK_DIR/proofs" 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  proofs: /' >>"$LOG_FILE"
  pairs="$(printf '%s\n' "$out" | sed -n 's/^pairs: \([0-9][0-9]*\)$/\1/p')"
  exported="$(printf '%s\n' "$out" | sed -n 's/^exported: \([0-9][0-9]*\)$/\1/p')"
  not_hybrid="$(printf '%s\n' "$out" | sed -n 's/^not_hybrid: \([0-9][0-9]*\)$/\1/p')"
  if ((rc != 0)); then
    ATTENTION+=("an append-only proof could not be exported or verified")
    bad "proofs" "$(reason "$out"); that proof is not published (see $(tilde "$LOG_FILE"))"
  fi
  if ((${exported:-0} > 0)); then
    ok "proofs" "$exported new append-only proof(s), each verified against both pins"
  elif ((rc == 0 && ${pairs:-0} == 0)); then
    note "proofs" "first pin; the first proof is published with the next one"
  elif ((rc == 0 && ${not_hybrid:-0} > 0)); then
    warn "proofs" "the newest anchors are not hybrid (rf.anchor.v4 or later); no proof to publish"
  fi
}

# ----------------------------------------------------------- 8 timestamps ---
# Tokens published in the last 15 days without revocation evidence, copied out for
# rf_timestamp_anchor.py to fill in (it looks at tokens made in the last 14).
recent_tokens_without_evidence() {
  local have_evidence=$1 dir=$2 name
  mkdir -p -- "$dir"
  [[ -n $REMOTE_TIP ]] || return 0
  while IFS= read -r name; do
    g show "$REMOTE_TIP:timestamps/$name" >"$dir/$name" 2>/dev/null || rm -f -- "$dir/$name"
  done < <(g log --since='15 days ago' --diff-filter=A --name-only --format= "$REMOTE_TIP" -- timestamps \
    | sed -n 's|^timestamps/\(.*\.tst\)$|\1|p' \
    | grep -vxF -f <(sed -nE 's/\.(ocsp|crl)$/.tst/p' -- "$have_evidence") || true)
}

# What the time-stamp step found out about revocation evidence.
report_evidence() {
  local out=$1 new missing revoked worthless
  worthless="$(printf '%s\n' "$out" | sed -n 's/^REVOKED: \([^:]*\): .*$/\1/p')"
  if [[ -n $worthless ]]; then
    ATTENTION+=("a time-stamping authority's certificate was revoked BEFORE it signed: ${worthless//$'\n'/, } (see $(tilde "$LOG_FILE"))")
    bad "revocation" "certificate revoked before it signed: ${worthless//$'\n'/, }; new tokens like it are not published"
  fi
  new="$(printf '%s\n' "$out" | sed -n 's/^evidence_new: \([0-9][0-9]*\)$/\1/p')"
  missing="$(printf '%s\n' "$out" | sed -n 's/^evidence_missing: \([0-9][0-9]*\)$/\1/p')"
  revoked="$(printf '%s\n' "$out" | sed -n 's/^evidence: \([^ ]*\) [^ ]* revoked-after \(.*\)$/\1 \2/p')"
  if [[ -n $revoked ]]; then
    ATTENTION+=("a time-stamping authority's certificate was revoked after it signed: $revoked")
    warn "revocation" "certificate revoked after signing: ${revoked//$'\n'/; } (the token still counts unless the reason is a key compromise)"
  fi
  if ((${new:-0} > 0)); then
    ok "revocation" "$new OCSP/CRL record(s) kept: the authorities' certificates were not revoked when they signed"
  fi
  if ((${missing:-0} > 0)); then
    note "revocation" "no revocation evidence yet for $missing time-stamp(s): $(printf '%s\n' "$out" | sed -n 's/^NO EVIDENCE: //p' | sed -n '1p'); later runs look again"
  fi
}

timestamp_anchor() {
  local out rc=0 have have_evidence failures missing newest_ok hosts stamp
  if [[ -z ${RF_TSA_URLS//[[:space:]]/} ]]; then
    note "timestamps" "off (RF_TSA_URLS is empty)"
    return 0
  fi
  make_work_dir
  have="$WORK_DIR/timestamps-published"
  have_evidence="$WORK_DIR/revocation-published"
  published_names timestamps >"$have"
  published_names revocation >"$have_evidence"
  recent_tokens_without_evidence "$have_evidence" "$WORK_DIR/timestamps-recent"
  local -a args=(--pins "$RF_PINS_FILE" --have-file "$have" --out-dir "$WORK_DIR/timestamps"
                 --evidence-dir "$WORK_DIR/revocation" --published-dir "$WORK_DIR/timestamps-recent"
                 --have-evidence-file "$have_evidence")
  if [[ -n $RF_TSA_ROOTS ]]; then args+=(--roots "$RF_TSA_ROOTS"); fi
  out="$(cd "$CODE_DIR" && RF_TSA_URLS="$RF_TSA_URLS" "$PYTHON" tools/rf_timestamp_anchor.py "${args[@]}" 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  timestamps: /' >>"$LOG_FILE"
  failures="$(printf '%s\n' "$out" | sed -n 's/^tsa_failures: \([0-9][0-9]*\)$/\1/p')"
  missing="$(printf '%s\n' "$out" | sed -n 's/^missing: \(.*\)$/\1/p')"
  newest_ok="$(printf '%s\n' "$out" | sed -n 's/^newest_ok: \(yes\|no\)$/\1/p')"
  if [[ $newest_ok != yes ]]; then
    ATTENTION+=("anchor #${SEQ:-?} has no independent time-stamp yet; the next run retries")
    bad "timestamps" "no time-stamp for anchor #${SEQ:-?}: $(reason "$(printf '%s\n' "$out" | grep -v -e '^NO EVIDENCE: ' -e '^REVOKED: ' || true)") (see $(tilde "$LOG_FILE"))"
    report_evidence "$out"
    return 0
  fi
  printf -v stamp '%08d' "${SEQ:-0}" 2>/dev/null || stamp=""
  hosts="$(printf '%s\n' "$out" | sed -n "s/^token: $stamp-\(.*\)\.tst \(.*\)$/\1 \2/p" \
    | awk '{ printf "%s%s (%s)", sep, $1, $2; sep = ", " }')"
  if [[ -n $hosts ]]; then
    ok "timestamps" "anchor #$SEQ time-stamped by $hosts"
  else
    ok "timestamps" "anchor #${SEQ:-?} already time-stamped"
  fi
  if ((${failures:-0} > 0)); then
    warn "timestamps" "$failures request(s) to a time-stamp service failed: $(reason "$(printf '%s\n' "$out" | grep -v -e '^NO EVIDENCE: ' -e '^REVOKED: ' || true)")"
  fi
  if [[ -n $missing ]]; then
    note "timestamps" "older anchor(s) still without a time-stamp: $missing; later runs fill them in"
  fi
  report_evidence "$out"
}

# ------------------------------------------------------------ 9 witnesses ---
witness_anchor() {
  local out rc=0 have size cosigned quorum published waiting detail
  if [[ ! -f $RF_DATA_DIR/witnesses.conf ]]; then
    note "witnesses" "off (no witnesses configured; see docs/WITNESSING.md)"
    return 0
  fi
  # Witnesses are promised at most 24 checkpoints a day; recorded runs could need more.
  if [[ $MODE == anchor ]]; then
    note "witnesses" "left to the daily run"
    return 0
  fi
  make_work_dir
  have="$WORK_DIR/checkpoints-published"
  published_names checkpoints >"$have"
  out="$(cd "$CODE_DIR" && "$PYTHON" tools/rf_checkpoint.py --data-dir "$RF_DATA_DIR" submit \
    --out-dir "$WORK_DIR/checkpoints" --have-file "$have" 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/^/  witnesses: /' >>"$LOG_FILE"
  size="$(printf '%s\n' "$out" | sed -n 's/^size: \([0-9][0-9]*\)$/\1/p')"
  cosigned="$(printf '%s\n' "$out" | sed -n 's/^cosignatures: \([0-9][0-9]*\)$/\1/p')"
  quorum="$(printf '%s\n' "$out" | sed -n 's/^quorum: \([0-9][0-9]*\)$/\1/p')"
  published="$(printf '%s\n' "$out" | sed -n 's/^published: \([0-9]\{8\}\.checkpoint\)$/\1/p')"
  waiting="$(printf '%s\n' "$out" | sed -n 's/^waiting: yes$/yes/p')"
  # Published files never change, so only a complete pair from a run that succeeded goes out.
  if ((rc == 0)) && [[ -n $published ]] && ! [[ -f $WORK_DIR/checkpoints/$published \
        && -f $WORK_DIR/checkpoints/${published%.checkpoint}.leaves ]]; then
    out+=$'\n'"rf_checkpoint: $published was not written with its leaves; nothing published"
    rc=1
  fi
  if ((rc != 0)); then rm -rf -- "$WORK_DIR/checkpoints"; fi
  case $rc in
    0)
      WITNESSED="$size"
      if [[ -n $published ]]; then
        ok "witnesses" "anchors #1 to #$size cosigned by $cosigned witness(es), quorum $quorum; publishing $published"
      else
        ok "witnesses" "anchors #1 to #$size cosigned by $cosigned witness(es), quorum $quorum; already published"
      fi ;;
    3)
      if [[ $waiting == yes ]]; then
        # The quorum was never met and the only witnesses that did not cosign do not know
        # this log yet: a new log waits for the witness network to list it. No fork shows
        # this way: a witness that cosigned before, or any other refusal, is never waiting.
        warn "witnesses" "waiting for the witnesses to list this log: ${cosigned:-0} of ${quorum:-?} required cosignature(s) so far; the next run asks again (docs/WITNESSING.md)"
        return 0
      fi
      # awk reads all of its input, so no pipe closes early under pipefail.
      detail="$(printf '%s\n' "$out" \
        | sed -n 's/^witness: \([^ ]*\) \(unreachable\|refused\|invalid\|conflict\): \(.*\)$/\1 \2: \3/p' \
        | awk 'NR <= 3 { printf "%s%s", sep, $0; sep = "; " }')"
      ATTENTION+=("too few witnesses cosigned anchor #${size:-?}; the next run asks again")
      bad "witnesses" "${cosigned:-0} of ${quorum:-?} required cosignature(s): ${detail:-no witness answered} (see $(tilde "$LOG_FILE"))" ;;
    *)
      detail="$(printf '%s\n' "$out" | sed -n 's/^rf_checkpoint: //p' | tail -n 1)"
      [[ -n $detail ]] || detail="$(reason "$out")"
      ATTENTION+=("the witness checkpoint failed")
      bad "witnesses" "$detail (see $(tilde "$LOG_FILE"))" ;;
  esac
}

# ------------------------------------------------------------- 10 publish ---
# The branch README. Static, so it changes only with rf-daily itself.
branch_readme() {
  cat <<'MD'
# rf-node-pins

Written only by `termux/rf-daily.sh` on the RightsFrames Termux node. Every day, and when
a recorded run of an AI agent starts and ends, the node signs a new ledger anchor
(Ed25519 + ML-DSA-65, or with signature suite v6 Ed25519 + ML-DSA-87 +
SLH-DSA-SHA2-256s), pins it here, and publishes the proof that the ledger it signs is
the one before it with entries appended.

- `node-pins.jsonl`: one line per anchor (seq, anchor_hash, ledger_count, key_id,
  times). Lines are only ever appended.
- `proofs/AAAAAAAA-BBBBBBBB.json`: an rf.consistency.v1 append-only proof from pinned
  anchor A to pinned anchor B: two signed anchors and their public keys, no ledger
  entry. A published proof is never changed or removed.
- `timestamps/SSSSSSSS-HOST.tst`: an RFC 3161 time-stamp token from the time-stamping
  authority at HOST (DigiCert, Sectigo) over the anchor hash of pin S. It shows, without
  trusting the phone's clock, that the anchor existed no later than the time the
  authority signed. A published token is never changed or removed.
- `revocation/SSSSSSSS-HOST.ocsp` (or `.crl`): evidence that the certificate the
  authority signed token SSSSSSSS-HOST.tst with was not revoked at the token's time: an
  OCSP response (RFC 6960) or CRL (RFC 5280) from the authority's CA, produced after the
  token and at most 7 days later, so anyone can check it offline for good. Published
  once, never changed or removed.
- `checkpoints/SSSSSSSS.checkpoint`: a C2SP checkpoint (signed note) of the node's
  anchor log through anchor S, cosigned by independent witnesses. A witness cosigns only
  checkpoints that extend the ones it cosigned before, so the node cannot show anyone a
  different history with those witnesses' cosignatures. `SSSSSSSS.leaves` lists the
  anchor hashes that checkpoint adds (`SEQ HASH` per line); together the .leaves files
  list every anchor hash, from which anyone can recompute each checkpoint's root.
  Published files are never changed or removed.

The branch only fast-forwards; a repository ruleset makes GitHub refuse rewrites and
deletion.

## Check it yourself

From a clone of the repository's main branch:

    # Windows (PowerShell)
    powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1

    # Linux, macOS or Termux
    python3 -m pip install --require-hashes -r tools/requirements-buyer-check.txt
    python3 tools/rf_buyer_check.py

It verifies every proof against every pin and every time-stamp against the pinned
authority roots, checks every checkpoint against the pins (add `--witness VKEY` for each
witness you trust to check their cosignatures), checks that this branch's history was
only ever appended to, runs the tamper demo, and writes an HTML and JSON report.
MD
}

ensure_identity() {
  g config --get user.email >/dev/null 2>&1 && return 0
  [[ -n ${GIT_COMMITTER_EMAIL:-} ]] && return 0
  export GIT_AUTHOR_NAME="${GIT_AUTHOR_NAME:-rf-daily}" GIT_COMMITTER_NAME="${GIT_COMMITTER_NAME:-rf-daily}"
  export GIT_AUTHOR_EMAIL="${GIT_AUTHOR_EMAIL:-rf-daily@node.invalid}" GIT_COMMITTER_EMAIL="rf-daily@node.invalid"
}

# Every file GitHub has in a directory of the branch, exactly as it has it, plus this
# run's new files: `git ls-tree` lines. New names never collide with published ones;
# the tools skip what is already published.
dir_entries() {
  local dir=$1 new=$2 entries="" file sha
  if [[ -n $REMOTE_TIP ]] && g cat-file -e "$REMOTE_TIP:$dir" 2>/dev/null; then
    entries="$(g ls-tree "$REMOTE_TIP:$dir")"
  fi
  if [[ -n $new && -d $new ]]; then
    for file in "$new"/*; do
      [[ -f $file ]] || continue
      sha="$(g hash-object -w -- "$file")"
      entries+="${entries:+$'\n'}100644 blob $sha"$'\t'"${file##*/}"
    done
  fi
  printf '%s' "$entries"
}

count_entries() { if [[ -n $1 ]]; then printf '%s\n' "$1" | grep -c .; else printf '0'; fi; }

publish() {
  local blob readme tree remote_tree="" commit delay pushed=0 said="" proofs stamps proofs_tree="" stamps_tree=""
  local checkpoints checkpoints_tree="" revocation revocation_tree=""
  blob="$(g hash-object -w -- "$RF_PINS_FILE")"
  readme="$(branch_readme | g hash-object -w --stdin)"
  proofs="$(dir_entries proofs "${WORK_DIR:+$WORK_DIR/proofs}")"
  stamps="$(dir_entries timestamps "${WORK_DIR:+$WORK_DIR/timestamps}")"
  checkpoints="$(dir_entries checkpoints "${WORK_DIR:+$WORK_DIR/checkpoints}")"
  revocation="$(dir_entries revocation "${WORK_DIR:+$WORK_DIR/revocation}")"
  PROOFS_TOTAL="$(count_entries "$proofs")"
  STAMPS_TOTAL="$(count_entries "$stamps")"
  EVIDENCE_TOTAL="$(count_entries "$revocation")"
  # A checkpoint and its .leaves file are published together.
  CHECKPOINTS_TOTAL="$(printf '%s\n' "$checkpoints" | grep -c '\.checkpoint$' || true)"
  if [[ -n $proofs ]]; then proofs_tree="$(printf '%s\n' "$proofs" | g mktree)"; fi
  if [[ -n $stamps ]]; then stamps_tree="$(printf '%s\n' "$stamps" | g mktree)"; fi
  if [[ -n $checkpoints ]]; then checkpoints_tree="$(printf '%s\n' "$checkpoints" | g mktree)"; fi
  if [[ -n $revocation ]]; then revocation_tree="$(printf '%s\n' "$revocation" | g mktree)"; fi
  tree="$(
    printf '100644 blob %s\t%s\n' "$readme" "README.md"
    printf '100644 blob %s\t%s\n' "$blob" "$PINS_NAME"
    if [[ -n $proofs_tree ]]; then printf '040000 tree %s\t%s\n' "$proofs_tree" "proofs"; fi
    if [[ -n $stamps_tree ]]; then printf '040000 tree %s\t%s\n' "$stamps_tree" "timestamps"; fi
    if [[ -n $checkpoints_tree ]]; then printf '040000 tree %s\t%s\n' "$checkpoints_tree" "checkpoints"; fi
    if [[ -n $revocation_tree ]]; then printf '040000 tree %s\t%s\n' "$revocation_tree" "revocation"; fi
  )"
  tree="$(printf '%s\n' "$tree" | g mktree)"
  [[ -n $REMOTE_TIP ]] && remote_tree="$(g rev-parse "$REMOTE_TIP^{tree}")"
  if [[ $tree == "$remote_tree" ]]; then
    ok "published" "GitHub already has these $PINS_LOCAL pin(s), $PROOFS_TOTAL proof(s), $STAMPS_TOTAL time-stamp(s) and $CHECKPOINTS_TOTAL checkpoint(s)"
    return 0
  fi
  ensure_identity
  local -a parents=()
  [[ -n $REMOTE_TIP ]] && parents=(-p "$REMOTE_TIP")
  commit="$(printf 'pins: node anchor #%s\n\nledger_count: %s\npins: %s\nproofs: %s\ntimestamps: %s\nrevocation: %s\ncheckpoints: %s\nrf-daily %s\n' \
    "${SEQ:-?}" "${LEDGER_COUNT:-?}" "$PINS_LOCAL" "$PROOFS_TOTAL" "$STAMPS_TOTAL" "$EVIDENCE_TOTAL" "$CHECKPOINTS_TOTAL" \
    "$RF_DAILY_VERSION" | g commit-tree "$tree" "${parents[@]}")"
  for delay in 0 $RF_DAILY_RETRY_DELAYS; do
    if ((delay > 0)); then
      note "push" "retrying in ${delay}s"
      sleep "$delay"
    fi
    # A plain push: GitHub refuses anything but a fast-forward, and rf-daily never forces.
    if said="$(gnet push -q origin "$commit:refs/heads/$RF_DAILY_BRANCH" 2>&1)"; then pushed=1; fi
    [[ -z $said ]] || printf '%s\n' "$said" >>"$LOG_FILE"
    ((pushed == 0)) || break
  done
  if ((pushed == 0)); then
    ATTENTION+=("pins not pushed to GitHub; the next run retries")
    stop 5 "published" "$(why_not "$said"); pin #${SEQ:-?} is kept on the phone and goes out with the next run"
  fi
  g update-ref "refs/remotes/origin/$RF_DAILY_BRANCH" "$commit"
  PUBLISHED="$commit"
  PINS_GITHUB="$PINS_LOCAL"
  ok "published" "$RF_DAILY_BRANCH ${commit:0:12} ($PINS_LOCAL pin(s), $PROOFS_TOTAL proof(s), $STAMPS_TOTAL time-stamp(s), $CHECKPOINTS_TOTAL checkpoint(s), fast-forward)"
}

# Why the push failed, from git's own words. Most often nothing is wrong but that the phone is offline.
why_not() {
  local why
  if offline "$1"; then printf 'this phone has no internet'; return 0; fi
  why="$(sed -n '/^\(fatal\|error\|remote\): *[^ ]/{s/^[a-z]*: *//p;q}' <<<"$1")"
  printf 'push to %s failed: %s (see %s)' "$RF_DAILY_BRANCH" "${why:0:160}" "$(tilde "$LOG_FILE")"
}

do_run() {
  local before
  acquire_lock
  before="$(broken_off)"
  rotate "$LOG_FILE"
  rotate "$CRON_OUT"
  trap 'on_err $LINENO' ERR
  printf '%s\n' "── RightsFrames daily $RF_DAILY_VERSION ── $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  [[ -z $MAKING_UP ]] || { note "catch-up" "$MAKING_UP"; log "CATCH-UP $MAKING_UP"; }
  [[ -z $before ]] \
    || note "broken off" "the run that started at $before never ended: Android stopped it, or the phone went off"
  keep_awake
  renew_alarm
  log "START rf-daily $RF_DAILY_VERSION $MODE data=$RF_DATA_DIR pins=$RF_PINS_FILE repo=$RF_REPO_DIR"
  check_setup
  fetch_published
  check_pins
  repair_torn_anchor_log
  check_ledger
  if [[ -n $SIGNED ]]; then
    take_over_anchor
  else
    if [[ $MODE == run ]]; then
      erase_what_is_due
      run_attest
    else
      note "attest" "left to the daily run"
    fi
    anchor_and_pin
  fi
  cose_roots
  back_up_first
  export_proofs
  timestamp_anchor
  witness_anchor
  publish
  if ((${#ATTENTION[@]})); then
    finish 4 "anchor #${SEQ:-?} published; ${ATTENTION[0]}"
  fi
  finish 0 "anchor #${SEQ:-?} published"
}

# -------------------------------------------------------------- catch-up ---
# Whether the day is still to do. A run that published its anchor is good for a day. One that
# broke off or failed is tried again after two hours: if its anchor is signed and pinned, all
# that is left is to publish it (SIGNED), and an offline phone waits until GitHub answers.
overdue() {
  local ended started now restarted
  LAST_ENDED="$(last_run finished_at)"
  [[ -n $LAST_ENDED ]] || return 1  # none yet: the first run is the timer's, or yours
  ended="$(date -d "$LAST_ENDED" +%s 2>/dev/null)" || return 1
  now="$(date +%s)"
  started="$(broken_off)"
  [[ -z $started ]] || ((now - $(date -d "$started" +%s) > RETRY_AFTER)) || return 1
  MAKING_UP="the last run ended at $LAST_ENDED: making up for it now"
  if ((now - ended > OVERDUE_AFTER)); then
    restarted="$(restarted_since "$LAST_ENDED")"
    [[ -z $restarted ]] \
      || MAKING_UP="the last run ended at $LAST_ENDED, and the phone was restarted at $restarted: making up for it now"
    return 0
  fi
  if ((now - ended <= RETRY_AFTER)) || day_is_done; then return 1; fi
  [[ -n $(last_run anchor_seq) ]] || return 0
  SIGNED=1
  MAKING_UP="the run that ended at $LAST_ENDED did not publish its anchor: publishing it now"
  with_timeout 60 git -C "$RF_REPO_DIR" ls-remote -q origin HEAD >/dev/null 2>&1
}

# In place of a second attestation and a second anchor: what the last run left.
take_over_anchor() {
  local pin line
  local -a last=()
  pin="$(tail -n 1 -- "$RF_PINS_FILE")"
  SEQ="$(sed -n 's/.*"seq":\([0-9]*\).*/\1/p' <<<"$pin")"
  LEDGER_COUNT="$(sed -n 's/.*"ledger_count":\([0-9]*\).*/\1/p' <<<"$pin")"
  mapfile -t last < <("$PYTHON" -c "$PY_TAKE_OVER" "$STATUS_FILE" 2>>"$LOG_FILE" || true)
  ATTEST_SUMMARY="${last[0]:-}"
  ATTEST_ENTRY="${last[1]:-}"
  for line in "${last[@]:2}"; do
    [[ $line == attest* ]] || continue
    ATTENTION+=("$line")
    warn "attest" "from the last run: ${line#attest: }"
  done
  ok "anchor" "#${SEQ:-?} over ${LEDGER_COUNT:-?} ledger entries is signed and pinned already"
}

do_catch_up() {
  acquire_lock
  keep_awake once
  if ! overdue; then
    # Under cron, silence: it asks 48 times a day.
    [[ ! -t 1 ]] || ok "catch-up" "nothing to do now (last run: ${LAST_ENDED:-none yet})"
    # The backup has the same second chance, and one after an anchor made since the last.
    local rc=0
    ask_for_backup || rc=$?
    exit "$rc"
  fi
  MODE="run"
  do_run
}

# termux-services: every service that is enabled, started the way that opening Termux does it.
start_services() {
  local profile="$PREFIX/etc/profile.d/start-services.sh"
  [[ -r $profile ]] || return 1
  "$BASH" -c '. "$1"' start-services "$profile" >/dev/null 2>&1 || true
}

# What Android's alarm runs. Its output would be lost, so it goes where cron's goes.
do_wake() {
  local tries=10
  [[ -t 1 ]] || exec >>"$CRON_OUT" 2>&1
  : >"$RANG_FILE"
  rm -f -- "$UNRUNG_FILE"
  if ! pgrep -x "$CROND_RE" >/dev/null 2>&1; then
    if start_services; then
      while ((tries--)) && ! pgrep -x "$CROND_RE" >/dev/null 2>&1; do sleep 0.5; done
    fi
    if ! pgrep -x "$CROND_RE" >/dev/null 2>&1 && command -v crond >/dev/null 2>&1; then crond >/dev/null 2>&1 || true; fi
  fi
  MODE="catch-up"
  do_catch_up
}

# ---------------------------------------------------------------- status ---
# This script's cron lines: the daily run, or with "catch-up" the line that asks for it.
cron_line() {
  local lines
  lines="$( (crontab -l 2>/dev/null || true) | grep -v '^[[:space:]]*#' | grep -E -- "$OURS_CRON_RE" || true)"
  if [[ ${1:-} == catch-up ]]; then lines="$(grep -- "$CATCH_UP_TAG\$" <<<"$lines" || true)"
  else lines="$(grep -v -- "$CATCH_UP_TAG\$" <<<"$lines" || true)"; fi
  printf '%s' "${lines%%$'\n'*}"
}
cron_fields() { awk '{ print $1, $2, $3, $4, $5 }' <<<"$1"; }
alarm_status() {
  local rang="not yet"
  if [[ -e $RANG_FILE ]]; then rang="$(date -u -r "$RANG_FILE" +%Y-%m-%dT%H:%M:%SZ)"; fi
  if [[ -e $NO_ALARM_FILE ]]; then
    note "alarm" "Android's own is off, as you chose (on again: RF_DAILY_ALARM=on bash $(tilde "$SELF") --install)"
  elif [[ ! -e $ALARM_FILE ]]; then
    if command -v termux-job-scheduler >/dev/null 2>&1; then warn "alarm" "Android's own is not set; run: bash $(tilde "$SELF") --install"
    else note "alarm" "after a restart of the phone, or once Android has stopped Termux, nothing runs until you open it; with the Termux:API app and pkg install termux-api, Android itself wakes the job"; fi
  elif (($(unrung) > UNRUNG_MAX)); then
    warn "alarm" "Android's own has not rung for two days (last: $rang): Android's settings, Apps, Termux:API, Battery, Unrestricted"
  else
    ok "alarm" "Android's own, also after a restart or once it has stopped Termux (last rang: $rang)"
  fi
}

do_status() {
  printf '%s\n' "── RightsFrames daily $RF_DAILY_VERSION ── status"
  if [[ -f $STATUS_FILE ]] && command -v "$PYTHON" >/dev/null 2>&1; then
    "$PYTHON" -c "$PY_SHOW" "$STATUS_FILE" || warn "last run" "$(tilde "$STATUS_FILE") is unreadable"
  else
    note "last run" "none yet"
  fi
  local line schedule restarted
  restarted="$(restarted_since "$(last_run finished_at)")"
  [[ -z $restarted ]] || note "restarted" "the phone was restarted at $restarted, after the last run"
  line="$(cron_line)"
  schedule="$(cron_fields "$line")"
  if [[ -n $line ]]; then ok "schedule" "$schedule (cron)"; else warn "schedule" "not scheduled; run: bash $(tilde "$SELF") --install"; fi
  if [[ -n $(cron_line catch-up) ]]; then ok "catch-up" "a night the phone sleeps through is made up once it wakes"
  elif [[ $schedule =~ $ONCE_A_DAY_RE ]]; then warn "catch-up" "a night the phone sleeps through is lost; run: bash $(tilde "$SELF") --install"; fi
  if pgrep -x "$CROND_RE" >/dev/null 2>&1; then ok "crond" "running"; else warn "crond" "not running; run: sv-enable crond"; fi
  alarm_status
  local tip=""
  tip="$(g rev-parse -q --verify "refs/remotes/origin/$RF_DAILY_BRANCH^{commit}" 2>/dev/null || true)"
  printf '  %-12s %s: %s pin(s)\n' "pins" "$(tilde "$RF_PINS_FILE")" "$(count_pins "$RF_PINS_FILE")"
  if [[ -n $tip ]]; then
    printf '  %-12s %s %s, %s\n' "github" "$RF_DAILY_BRANCH" "${tip:0:12}" "$(g log -1 --format=%cr "$tip")"
    local proofs=0
    if g cat-file -e "$tip:proofs" 2>/dev/null; then
      proofs="$(g ls-tree --name-only "$tip:proofs" | grep -c .)" || proofs=0
    fi
    printf '  %-12s %s append-only proof(s) on GitHub\n' "proofs" "$proofs"
    local stamps=0
    if g cat-file -e "$tip:timestamps" 2>/dev/null; then
      stamps="$(g ls-tree --name-only "$tip:timestamps" | grep -c .)" || stamps=0
    fi
    printf '  %-12s %s independent time-stamp(s) on GitHub\n' "timestamps" "$stamps"
    local evidence=0
    if g cat-file -e "$tip:revocation" 2>/dev/null; then
      evidence="$(g ls-tree --name-only "$tip:revocation" | grep -c .)" || evidence=0
    fi
    printf '  %-12s %s of them with revocation evidence (OCSP or CRL)\n' "revocation" "$evidence"
    local checkpoints=0
    if g cat-file -e "$tip:checkpoints" 2>/dev/null; then
      checkpoints="$(g ls-tree --name-only "$tip:checkpoints" | grep -c '\.checkpoint$')" || checkpoints=0
    fi
    printf '  %-12s %s witness-cosigned checkpoint(s) on GitHub\n' "checkpoints" "$checkpoints"
  fi
}

# --------------------------------------------------------------- install ---
start_crond() {
  local tries=10
  if pgrep -x "$CROND_RE" >/dev/null 2>&1; then ok "crond" "running"; return 0; fi
  if command -v sv-enable >/dev/null 2>&1; then
    # Only a shell that Termux opened has SVDIR, which sv-enable needs, and the services running.
    export SVDIR="${SVDIR:-$PREFIX/var/service}" LOGDIR="${LOGDIR:-$PREFIX/var/log}"
    start_services || true
    while ((tries--)) && ! sv-enable crond >/dev/null 2>&1; do sleep 0.5; done
    sleep 1
    pgrep -x "$CROND_RE" >/dev/null 2>&1 && { ok "crond" "enabled with termux-services"; return 0; }
  fi
  if command -v crond >/dev/null 2>&1 && crond >/dev/null 2>&1; then
    ok "crond" "started; restart Termux once so termux-services keeps it running"
    return 0
  fi
  warn "crond" "not running; restart Termux, then run: sv-enable crond"
}

do_install() {
  local link_dir="$PREFIX/bin"
  [[ -d $link_dir && -w $link_dir ]] || link_dir="$HOME/bin"
  mkdir -p -- "$link_dir"
  ln -sfn -- "$SELF" "$link_dir/rf-daily"
  chmod 0700 -- "$SELF"
  ok "installed" "$link_dir/rf-daily -> $SELF (updates with every pull)"
  [[ :$PATH: == *":$link_dir:"* ]] || warn "PATH" "add $link_dir to PATH"

  if ! command -v crontab >/dev/null 2>&1; then
    command -v pkg >/dev/null 2>&1 || die "crontab not found (install cronie)"
    note "cron" "installing cronie and termux-services"
    pkg install -y cronie termux-services >/dev/null || die "pkg install cronie termux-services failed"
    hash -r
    command -v crontab >/dev/null 2>&1 || die "crontab still not found after installing cronie"
  fi

  # The time chosen before stays, unless RF_DAILY_SCHEDULE names one now.
  local schedule=$RF_DAILY_SCHEDULE job catch_up="" minute
  [[ -n $schedule ]] || schedule="$(cron_fields "$(cron_line)")"
  [[ $schedule =~ $CRON_FIELDS_RE ]] || schedule="17 3 * * *"
  job="$schedule $BASH $SELF >>$CRON_OUT 2>&1 $CRON_TAG"
  [[ $job != *%* ]] || die "a path contains %, which cron cannot run"
  # Cron skips what a sleeping phone missed, except jobs at fixed hours that it finds within
  # three hours. So this line names its hours (0-23, not *), and asks 20 minutes after the
  # daily run, then every half hour.
  if [[ $schedule =~ $ONCE_A_DAY_RE ]]; then
    minute=$(((10#${BASH_REMATCH[1]} + 20) % 30))
    catch_up="$minute,$((minute + 30)) 0-23 * * * $BASH $SELF catch-up >>$CRON_OUT 2>&1 $CATCH_UP_TAG"
  fi
  # Read the whole crontab before writing it back. Only this script's own line is
  # replaced; every other job is kept as it is, and the old crontab is saved first.
  # One that is already as it should be is neither written nor saved again.
  local previous others wanted kept backup=""
  previous="$(crontab -l 2>/dev/null || true)"
  others="$(printf '%s\n' "$previous" | grep -vE -- "$OURS_CRON_RE" | grep -v '^$' || true)"
  wanted="${others:+$others$'\n'}$job${catch_up:+$'\n'$catch_up}"
  if [[ $previous != "$wanted" ]]; then
    if [[ -n $previous ]]; then
      backup="$RF_DAILY_HOME/crontab.before-$(date -u +%Y%m%dT%H%M%SZ)"
      printf '%s\n' "$previous" >"$backup"
    fi
    printf '%s\n' "$wanted" | crontab - || die "crontab could not be written"
  fi
  ok "schedule" "$schedule (cron, phone's local time)"
  if [[ -n $catch_up ]]; then ok "catch-up" "a night the phone sleeps through is made up once it wakes"; fi
  kept="$(printf '%s\n' "$others" | grep -cvE '^(#|$)' || true)"
  if [[ -n $backup ]]; then
    note "cron" "kept ${kept:-0} other job(s); previous crontab saved to $(tilde "$backup")"
  fi
  start_crond
  if command -v termux-wake-lock >/dev/null 2>&1; then
    # If Android still restricts Termux, taking the lock makes Android ask on the screen.
    keep_awake
    note "battery" "if Android asks whether Termux or Termux:API may run in the background, allow it (its settings: Apps, Battery, Unrestricted)"
  fi
  install_alarm

  # Interactive rf-attest should check the same pins file the daily job keeps.
  local rc_file="$HOME/.bashrc" value=$RF_PINS_FILE
  [[ $value == "$HOME"/* ]] && value="\$HOME/${value#"$HOME"/}"
  if [[ -f $rc_file ]]; then
    sed -i -E "/$OURS_RC_RE/d" "$rc_file"
  fi
  printf 'export RF_PINS_FILE="%s" %s\n' "$value" "$CRON_TAG" >>"$rc_file"
  ok "bashrc" "RF_PINS_FILE=$(tilde "$RF_PINS_FILE") (open a new shell or: source ~/.bashrc)"
}

install_alarm() {
  case $RF_DAILY_ALARM in
    on) rm -f -- "$NO_ALARM_FILE" ;;
    off) : >"$NO_ALARM_FILE" ;;
  esac
  if [[ -e $NO_ALARM_FILE ]] || ! command -v termux-job-scheduler >/dev/null 2>&1; then
    # Without its script, an alarm that Android still holds does nothing.
    if [[ -e $ALARM_FILE ]]; then
      with_timeout 30 termux-job-scheduler --cancel --job-id "$ALARM_ID" >/dev/null 2>&1 || true
      rm -f -- "$ALARM_FILE" "$RANG_FILE" "$UNRUNG_FILE"
    fi
  else
    if ! set_alarm; then
      rm -f -- "$ALARM_FILE"
      warn "alarm" "the Termux:API app did not set Android's own: install the app or open it once, then run this again"
      return 0
    fi
    # Asked on the screen, unless it is allowed already.
    if [[ -t 1 ]] && command -v am >/dev/null 2>&1; then
      with_timeout 20 am start -a android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS -d package:com.termux.api >/dev/null 2>&1 || true
    fi
  fi
  alarm_status
}

# ------------------------------------------------------------------ main ---
mkdir -p -- "$RF_DAILY_HOME"
case $MODE in
  install) do_install ;;
  status) do_status ;;
  catch-up)
    [[ -t 1 ]] || count_unrung
    do_catch_up
    ;;
  wake) do_wake ;;
  run|anchor) do_run ;;
esac
