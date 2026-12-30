#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf-backup.sh — off-phone backups of the node, proven to restore every day
# =============================================================================
#  Lose the phone and the ledger goes with it: the public record proves what was
#  anchored, but the entries, the sealed keys and the run logs exist only on the phone.
#  rf-backup takes one consistent snapshot of the data directory and of the node's own
#  records in ~/.rightsframes (pins, reports, logs, signed papers; never the passphrase file, nor
#  what other tools keep there: each run lists that in ~/.rightsframes/backup/left-out
#  and points out keys; to add a name, write it in backup/also), seals it with the key passphrase you already keep off
#  the phone (the sealed keys' own Argon2id or scrypt, then AES-256-GCM) and copies it
#  to every target: an rclone remote (Google Drive, OneDrive, Dropbox, S3, your PC over
#  SFTP) or a folder on an SD card. Before anything is sent, the archive is
#  proven: opened with the passphrase, unpacked into a new folder, every sealed key in
#  it opened and matched to its public key, and the ledger checked by the independent
#  verifier against the public pins on rf-node-pins (every published anchor, no other
#  history, nothing missing). Each copy is then read back and must match byte for byte.
#  A proven backup goes into the ledger (node.backup), so the backup history is itself
#  tamper-evident. Old copies go only after a new one is proven: the newest
#  RF_BACKUP_KEEP (14) stay, the last one of each of as many days, and the first of each of
#  RF_BACKUP_MONTHS (12) months. A ledger of any size can be saved, in little memory; the work
#  takes free storage of about twice its size, in TMPDIR or RF_BACKUP_TMP.
#
#    bash termux/rf-backup.sh --install TARGET...  # once: the rf-backup command, a daily job at 05:23
#    rf-backup                          # back up now and prove every copy
#    rf-backup status                   # each target's backups, and the newest one's age
#    rf-backup catch-up                 # back up now if the last one is overdue (cron asks)
#    rf-backup anchor N                 # back up now unless a proven backup holds anchor N (rf-daily asks)
#    rf-backup drill [TARGET]           # as after a loss: fetch the newest backup and restore it, to throw away
#    rf-backup restore [TARGET|FILE]    # on a new phone too: the newest backup, proven, restored
#
#  TARGET: gdrive:RightsFrames, an rclone remote (pkg install rclone, then for Google Drive:
#  rclone --config ~/.rightsframes/backup/rclone.conf config create --no-output gdrive drive
#  scope=drive.file; without --no-output rclone shows the login token on the screen),
#  or a folder such as ~/storage/external-1/RightsFrames on an SD card (termux-setup-storage).
#  A public anchor that no backup holds is a danger: if the phone is lost then, no backup can
#  continue the record. So rf-daily makes the backup before an anchor becomes public. If that
#  failed, rf-daily catch-up, which cron runs twice an hour, asks for one after every anchor.
#  The same way a phone that sleeps through 05:23 makes the backup once it is awake, a target
#  that was out of reach gets its copy once it answers, and a run that broke off is repeated.
#  The job at 05:23 also saves what came into the ledger after the last anchor.
#  Exit codes: 0 done; 2 incomplete, the next run retries (a target unreachable); 4 needs
#  attention (an archive that does not prove, a copy that reads back different, a record
#  over RF_BACKUP_MAX_MB (512) left out so that the ledger still goes, no recent backup, a ledger
#  behind or off the public pins); 1 usage or setup error. rf-backup anchor N ends with 0 once
#  one proven copy holds that anchor, and with 3 if no target has been set up.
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
readonly RF_BACKUP_VERSION="1.4.0" EXPECTED_REPO="cloydRightsFrames/RightsFrames-Termux" CRON_TAG="# RightsFrames-Termux rf-backup"
SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
CODE_DIR="$(cd -- "$(dirname -- "$SELF")/.." && pwd -P)"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
# cron starts jobs with a bare PATH and no TMPDIR, and Android has no writable /tmp.
[[ -d $PREFIX/bin ]] && export PATH="$PREFIX/bin:$PATH"
if [[ -z ${TMPDIR:-} && -d $PREFIX/tmp ]]; then export TMPDIR="$PREFIX/tmp"; fi
export RF_DATA_DIR="${RF_DATA_DIR:-$HOME/rightsframes-data}"                # the ledger and keys
export RF_STATE_DIR="${RF_STATE_DIR:-$HOME/.rightsframes}"                  # pins, logs, proofs
export RF_REPO_DIR="${RF_REPO_DIR:-$CODE_DIR}"                               # the checkout, for the public pins
export RF_BACKUP_HOME="${RF_BACKUP_HOME:-$RF_STATE_DIR/backup}"             # targets, log, lock
if [[ -z ${RCLONE_CONFIG:-} && -f $RF_BACKUP_HOME/rclone.conf ]]; then export RCLONE_CONFIG="$RF_BACKUP_HOME/rclone.conf"; fi  # no password: cron types none
if [[ -z ${RF_BACKUP_ALSO:-} && -s $RF_BACKUP_HOME/also ]]; then RF_BACKUP_ALSO="$(<"$RF_BACKUP_HOME/also")"; fi
export RF_BACKUP_ALSO="${RF_BACKUP_ALSO:-}"                                 # more names in ~/.rightsframes to take
RF_PINS_FILE="${RF_PINS_FILE:-$RF_STATE_DIR/node-pins.jsonl}"               # if GitHub is out of reach
RF_BACKUP_SCHEDULE="${RF_BACKUP_SCHEDULE:-23 5 * * *}"                      # after rf-daily's 03:17
export RF_BACKUP_KEEP="${RF_BACKUP_KEEP:-14}" RF_BACKUP_MONTHS="${RF_BACKUP_MONTHS:-12}"
export RF_BACKUP_MAX_MB="${RF_BACKUP_MAX_MB:-512}"                          # of ~/.rightsframes; the ledger always goes
export RF_BACKUP_MAX_AGE_HOURS="${RF_BACKUP_MAX_AGE_HOURS:-48}"             # for status
export RF_BACKUP_RECORD="${RF_BACKUP_RECORD:-1}" RF_BACKUP_VERSION          # 0: no node.backup entry
if [[ -z ${RF_KEY_PASSPHRASE_FILE:-} && -z ${RF_KEY_PASSPHRASE:-} && -f $RF_STATE_DIR/secrets/rf_key_passphrase ]]; then
  export RF_KEY_PASSPHRASE_FILE="$RF_STATE_DIR/secrets/rf_key_passphrase"
fi
PYTHON="${PYTHON:-python3}" LOG_FILE="$RF_BACKUP_HOME/rf-backup.log" UNREACHED="$RF_BACKUP_HOME/unreached" DRILLED="$RF_BACKUP_HOME/drilled"
# catch-up: for a backup once a day at a fixed time, a day and five minutes after the last one, or two hours after one
# that broke off or did not reach a target (in seconds)
readonly ONCE_A_DAY_RE='^[0-9]{1,2} [0-9]{1,2}( \*){3} ' OVERDUE_AFTER=86700 RETRY_AFTER=7200 LOCK_WAIT=900
MAKING_UP="" STARTED="" LOCKED="" NEEDED="" AWAY=() LAST_STARTED="" LAST_AGE=0 LAST_END="" HELD=0 TRIED=0 ANCHORS=0
if [[ -t 1 ]]; then G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' D=$'\e[2m' N=$'\e[0m'; else G="" Y="" R="" D="" N=""; fi
ok()   { printf '  %s●%s %-10s %s\n' "$G" "$N" "$1" "$2"; }
warn() { printf '  %s▲%s %-10s %s\n' "$Y" "$N" "$1" "$2"; }
bad()  { printf '  %s✖%s %-10s %s\n' "$R" "$N" "$1" "$2"; }
note() { printf '  %s○ %-10s %s%s\n' "$D" "$1" "$2" "$N"; }
notify() { if command -v termux-notification >/dev/null 2>&1; then timeout 20 termux-notification --id rf-backup ${MAKING_UP:+--alert-once} \
  --title "RightsFrames backup: exit $1" --content "$2" >/dev/null 2>&1 || true; fi; }  # cron's only voice on the phone
unnotify() { if command -v termux-notification-remove >/dev/null 2>&1; then timeout 20 termux-notification-remove rf-backup >/dev/null 2>&1 || true; fi; }
die()  { printf 'rf-backup: %s\n' "$1" >&2; [[ -z $STARTED ]] || log "END rc=1"; [[ -t 1 ]] || notify 1 "$1"; exit 1; }
log()  { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG_FILE"; }
g()    { GIT_TERMINAL_PROMPT=0 git -C "$RF_REPO_DIR" "$@"; }  # never waits for a password
gnet() { g -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 "$@"; }  # give up on a stalled connection

# The engine, core/rf_backup.py, uses the node's own modules (anchor lock, key loaders, KDF policy)
# and its independent verifier. An archive read from a target is untrusted until proven.
py() { "$PYTHON" -I "$CODE_DIR/tools/rf_backup.py" "$@"; }
render() {  # the engine's lines to the screen and the log
  local kind label text
  while IFS=$'\t' read -r kind label text; do
    log "$kind $label $text"; case $kind in ok|warn|bad|note) "$kind" "$label" "$text" ;; esac
  done
}
pins() {  # the public pins from rf-node-pins on GitHub, else this phone's own copy
  local url
  url="$(g config --get remote.origin.url 2>/dev/null | tr '[:upper:]' '[:lower:]' \
    | sed -E 's#^(https?://|ssh://)?([^/@]*@)?##; s#^github\.com[:/]#github.com/#; s#\.git$##; s#/+$##' || true)"
  if [[ $url == "github.com/${EXPECTED_REPO,,}" ]] \
      && gnet fetch -q --no-tags origin "+refs/heads/rf-node-pins:refs/remotes/origin/rf-node-pins" 2>>"$LOG_FILE" \
      && g show "refs/remotes/origin/rf-node-pins:node-pins.jsonl" >"$WORK/pins" 2>/dev/null; then
    note "pins" "checked against the public record: rf-node-pins on GitHub"
  elif [[ -s $RF_PINS_FILE ]]; then
    cp -- "$RF_PINS_FILE" "$WORK/pins"; warn "pins" "rf-node-pins not fetched from GitHub: checked against this phone's own pins"
  else
    : >"$WORK/pins"; warn "pins" "no pins to check against: the archive is checked only against itself"
  fi
}
finish() {  # the exit code, then its name in the log: END closes a backup, which look_back reads
  local outcome=([2]="${Y}incomplete: the next run retries"); log "${2:-END} rc=$1"
  if (($1)); then printf '\n── %s (exit %d)%s ──\n' "${outcome[$1]:-${R}needs attention}" "$1" "$N"; notify "$1" "log: $LOG_FILE"; else printf '\n── %sdone%s ──\n' "$G" "$N"; [[ $MODE != run ]] || unnotify; fi
  if [[ -n $NEEDED ]]; then  # rf-daily asks for one proven copy: another target may have failed
    look_back; ((HELD < NEEDED)) || exit 0
    exit $(($1 ? $1 : 4))
  fi
  exit "$1"
}
needs() {
  "$PYTHON" -c 'import cryptography' >/dev/null 2>&1 || die "needs $PYTHON with cryptography: pkg install python python-cryptography"
  command -v git >/dev/null 2>&1 || die "needs git: pkg install git"
}
lock() { exec 9>"$RF_BACKUP_HOME/lock"; if command -v flock >/dev/null 2>&1; then flock -w "${1:-0}" 9 || return 1; fi; LOCKED=1; }
anchors() { cat -- "$RF_DATA_DIR/anchors.jsonl" 2>/dev/null | grep -c '}$' || true; }  # how many this phone has
look_back() {  # the last run, as the log has it: when it began, how it ended, and which anchor was the newest then
  LAST_STARTED="$(grep -E '^[0-9TZ:-]+ START ' -- "$LOG_FILE" 2>/dev/null | tail -n 1 | cut -d ' ' -f 1 || true)"
  [[ -n $LAST_STARTED ]] || return 1
  LAST_AGE=$(($(date +%s) - $(date -d "$LAST_STARTED" +%s)))
  LAST_END="$(grep -E '^[0-9TZ:-]+ (START|END) ' -- "$LOG_FILE" | tail -n 1 | cut -d ' ' -f 2-3)"
  [[ $LAST_END == END* ]] || LAST_END=""  # it never ended
  # HELD: the newest anchor in the last backup of which a target has a proven copy
  read -r HELD TRIED < <(awk '$2 == "START" { made = tried = 0; if (match($0, / anchors=[0-9]+/)) tried = substr($0, RSTART + 9, RLENGTH - 9) }
    $2 == "ok" && $3 == "archive" && match($0, /-a[0-9]+\.rfb/) { made = substr($0, RSTART + 2, RLENGTH - 6) }
    $2 == "ok" && made && / copy read back byte for byte/ { held = made }
    END { print held + 0, tried + 0 }' "$LOG_FILE")
  ANCHORS="$(anchors)"
}
overdue() {  # whether the last run leaves a backup to make up for
  local job target rc
  local -a answers=()
  job="$( (crontab -l 2>/dev/null || true) | grep -F -- "$CRON_TAG" || true)"
  [[ -z $job || $job =~ $ONCE_A_DAY_RE ]] || return 1  # you chose another rhythm, or none (commented out)
  # A crontab that lost the line stops nothing, and nor does a phone that has just been set up.
  look_back || { MAKING_UP="this phone has made no backup yet"; [[ -s $RF_DATA_DIR/anchors.jsonl ]]; return; }
  MAKING_UP="the last backup began at $LAST_STARTED: making up for it now"
  if ((LAST_AGE > OVERDUE_AFTER)); then return 0; fi
  # Once for each new anchor: what failed for another reason than a target out of reach needs you, not a try every half hour.
  if [[ -n $LAST_END && ( $LAST_END != "END rc=2" || $LAST_AGE -gt $RETRY_AFTER ) ]] && ((ANCHORS > HELD && ANCHORS > TRIED)); then
    MAKING_UP="anchor #$ANCHORS is in no backup yet"; return 0
  fi
  ((LAST_AGE > RETRY_AFTER)) || return 1
  [[ -n $LAST_END ]] || return 0
  for target in "${TARGETS[@]}"; do
    grep -qxF -- "$target" "$UNREACHED" 2>/dev/null || continue
    rc=0; py status "$target" >/dev/null 2>&1 || rc=$?
    if ((rc == 2)); then AWAY+=("$target"); else answers+=("$target"); fi
  done
  ((${#answers[@]})) || return 1
  TARGETS=("${answers[@]}") MAKING_UP="out of reach at $LAST_STARTED, and answering now: ${answers[*]}"
}
do_run() {
  local rc=0
  [[ -n $LOCKED ]] || lock || die "another rf-backup is running"
  printf '── RightsFrames backup %s ── %s\n' "$RF_BACKUP_VERSION" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  log "START rf-backup $RF_BACKUP_VERSION anchors=$(anchors) data=$RF_DATA_DIR targets=${TARGETS[*]}"; STARTED=1
  if [[ -n $MAKING_UP ]]; then log "note catch-up $MAKING_UP"; note "catch-up" "$MAKING_UP"; fi
  if ((${#AWAY[@]})); then printf '%s\n' "${AWAY[@]}"; fi >"$UNREACHED"  # the engine adds those it does not reach
  needs
  [[ -f $RF_DATA_DIR/ledger.db ]] || die "no ledger at $RF_DATA_DIR/ledger.db (set RF_DATA_DIR)"
  [[ -n ${RF_KEY_PASSPHRASE_FILE:-}${RF_KEY_PASSPHRASE:-} ]] || die "no key passphrase file: the archive is sealed with it (RF_KEY_PASSPHRASE_FILE)"
  pins
  py backup "$WORK/pins" "${TARGETS[@]}" 2>>"$LOG_FILE" | render || rc=$?
  finish "$rc"
}
do_anchor() {  # rf-daily publishes an anchor once this ends with 0: whoever loses the phone then can go on with the record
  NEEDED=$1
  lock "$LOCK_WAIT" || die "another rf-backup has been running for $((LOCK_WAIT / 60)) minutes"
  if look_back && ((HELD >= NEEDED)); then ok "backup" "anchor #$NEEDED is in a proven backup already"; exit 0; fi
  MODE=run
  do_run
}
do_drill() {
  local rc=0
  printf '── RightsFrames backup drill %s ── %s\n' "$RF_BACKUP_VERSION" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  pins
  py drill "$WORK/pins" "${TARGETS[@]}" 2>>"$LOG_FILE" | render || rc=$?
  ((rc)) || printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${TARGETS[@]}" >"$DRILLED"
  finish "$rc" DRILL
}
do_restore() {  # never overwrites: the data directory and each state file are put back only where none is
  local rc=0 source="${1:-${TARGETS[0]:-}}"
  [[ -n $source ]] || die "restore from where? rf-backup restore gdrive:RightsFrames, or a .rfb file"
  printf '── RightsFrames restore %s ── %s\n' "$RF_BACKUP_VERSION" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  pins
  py restore "$source" "$WORK/pins" "${2:-}" | render || rc=$?
  finish "$rc" RESTORE
}
do_install() {
  local dir="$PREFIX/bin" job="$RF_BACKUP_SCHEDULE $BASH $SELF >>$RF_BACKUP_HOME/cron.out 2>&1 $CRON_TAG" previous target here=1
  (($#)) || die "name at least one target: --install gdrive:RightsFrames (an rclone remote) or a folder on an SD card"
  [[ $RF_BACKUP_SCHEDULE =~ ^[0-9*/,-]+( [0-9*/,-]+){4}$ && $job != *%* ]] || die "RF_BACKUP_SCHEDULE needs five cron fields, and no path a %"
  command -v crontab >/dev/null 2>&1 || die "no crontab: run rf-daily --install first, it sets up cron"
  for target; do
    if [[ $target == *:* && ${target%%/*} == *:* ]]; then
      command -v rclone >/dev/null 2>&1 || die "rclone is not installed: pkg install rclone, then rclone config"; here=0
      [[ $target == :* ]] || grep -qxF -- "${target%%:*}:" < <(rclone --ask-password=false listremotes 2>/dev/null) || die "no rclone remote ${target%%:*}: here, or rclone's config is password-locked (see --help, TARGET)"
    elif [[ $target != /* || $target == *$'\n'* ]]; then die "a folder target needs an absolute path: $target"; fi
  done
  mkdir -p -- "$RF_BACKUP_HOME" && printf '%s\n' "$@" >"$RF_BACKUP_HOME/targets" && ok "targets" "$* (in $RF_BACKUP_HOME/targets)"
  [[ -d $dir && -w $dir ]] || dir="$HOME/bin"
  mkdir -p -- "$dir" && chmod 0700 -- "$SELF" && ln -sfn -- "$SELF" "$dir/rf-backup" && ok "installed" "$dir/rf-backup -> $SELF"
  previous="$(crontab -l 2>/dev/null || true)" && printf '%s\n' "$previous" >"$RF_BACKUP_HOME/crontab.before-$(date -u +%Y%m%dT%H%M%SZ)"
  { printf '%s\n' "$previous" | grep -vF -- "$CRON_TAG" | grep -v '^$' || true; printf '%s\n' "$job"; } | crontab - || die "crontab could not be written"
  ok "schedule" "cron: $RF_BACKUP_SCHEDULE (other jobs kept, the old crontab saved)"
  if ((here)); then warn "targets" "every target is on this phone or its card: add an rclone remote, so a lost phone does not take the backups too"; fi
  note "next" "run rf-backup now"
}
MODE=${1:-run}
case $MODE in
  run|status|restore|drill|catch-up|anchor|--install) shift $(($# > 0)) ;;
  --version) printf 'rf-backup %s\n' "$RF_BACKUP_VERSION"; exit 0 ;;
  -h|--help) sed -n '/^#  Lose the phone/,/^#  one proven copy holds/p' "$SELF" | sed -E 's/^# {0,2}//'; exit 0 ;;
  *) die "unknown argument: $1 (see --help)" ;;
esac
[[ $MODE != anchor || $* =~ ^[1-9][0-9]{0,14}$ ]] || die "which anchor? rf-backup anchor N (see --help)"
[[ $MODE == --install || $MODE == restore && $# -le 2 || $MODE == drill && $# -le 1 || $MODE == anchor || $# -eq 0 ]] || die "unexpected argument: ${!#} (see --help)"
[[ $RF_BACKUP_KEEP =~ ^[1-9][0-9]{0,3}$ && $RF_BACKUP_MONTHS =~ ^[0-9]{1,4}$ && $RF_BACKUP_MAX_MB =~ ^[1-9][0-9]{0,5}$ && $RF_BACKUP_MAX_AGE_HOURS =~ ^[1-9][0-9]{0,5}$ ]] \
  || die "a malformed RF_BACKUP_ setting (see --help)"
TARGETS=()
if [[ -n ${RF_BACKUP_TARGETS:-} ]]; then read -r -a TARGETS <<<"$RF_BACKUP_TARGETS"
elif [[ -s $RF_BACKUP_HOME/targets ]]; then mapfile -t TARGETS < <(grep -v '^[[:space:]]*$' "$RF_BACKUP_HOME/targets"); fi
if [[ $MODE == catch-up ]]; then  # asked 48 times a day: quick, and silent under cron, while there is nothing to do
  ((${#TARGETS[@]})) && mkdir -p -- "$RF_BACKUP_HOME" && lock || exit 0
  overdue || { [[ ! -t 1 ]] || ok "backup" "nothing to make up for now"; exit 0; }
  MODE=run
elif [[ $MODE == anchor ]] && ((${#TARGETS[@]} == 0)); then note "backup" "no target is set up yet: rf-backup --install TARGET"; exit 3
elif [[ $MODE == drill && ${1:-} == --monthly ]]; then  # rf-all asks: once a month is enough, as long as the targets stay
  if [[ -n $(find "$DRILLED" -mtime -30 2>/dev/null) && $(tail -n +2 -- "$DRILLED") == "$(printf '%s\n' "${TARGETS[@]}")" ]]; then
    ok "drill" "the last one was at $(head -n 1 -- "$DRILLED")"; exit 0
  fi
  shift
elif [[ $MODE == drill && $# -eq 1 && ${TARGETS[*]} != "$1" ]]; then TARGETS=("$1") DRILLED=/dev/null; fi  # one of several: not the month's
[[ $MODE == run || $MODE == anchor ]] || needs
mkdir -p -- "$RF_BACKUP_HOME"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rf-backup.XXXXXX")"; trap 'rm -rf -- "${WORK:?}"' EXIT
[[ $MODE != run && $MODE != status && $MODE != drill ]] || ((${#TARGETS[@]})) || die "no target yet: bash termux/rf-backup.sh --install TARGET (see --help)"
case $MODE in
  run) do_run ;;
  anchor) do_anchor "$1" ;;
  status) printf '── RightsFrames backups %s ──\n' "$RF_BACKUP_VERSION"; rc=0; py status "${TARGETS[@]}" | render || rc=$?; exit "$rc" ;;
  drill) do_drill ;;
  restore) do_restore "$@" ;;
  --install) do_install "$@" ;;
esac
