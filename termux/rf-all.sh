#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf-all.sh — everything RightsFrames on this phone, updated and checked by one command
# =============================================================================
#    rf-all                 do all of it; run it again at any time
#    rf-all --no-packages   leave Termux's own packages for another time
#    rf-all --install       only add the command rf-all
#
#  One line for each step, and at the end ALL DONE or NOT ALL DONE. A step that says NO
#  says why, and the steps after it still run:
#    1 backup    a backup first, if the last one is over a day old (rf-backup)
#    2 packages  Termux's packages, all together as pkg upgrade does, because updating only
#                some of them can leave a program without a library it needs. Settings files
#                you edited stay. Nothing is changed, and the step says so, when a program
#                you installed would be removed, when Python or PostgreSQL would move to a
#                version that cannot use what is here, or on a battery below 30% without
#                a charger
#    3 code      RightsFrames from GitHub main and its locked Python packages (rf sync),
#                the commands and the daily jobs (rf install)
#    4 verifier  rightsframes-verify, if pip installed it here: the release that verifier/
#                is a copy of, compared with that copy file by file
#    5 node      rf up --full: the anchor if one is due, published, and the public record
#                then checked as anyone outside checks it. Advice on the phone's own settings
#                (rf attest) is shown here and does not count as a NO
#    6 health    rf verify, rf doctor --strict, the backups, the recorded agent runs, and
#                no edited file in the checkout
#    7 website   whether rightsframes.online shows the page in site/
#    8 GitHub    the open pull requests, when gh is signed in; this only tells
#
#  Exit codes: 0 all done, 4 a step needs a look, 1 usage or setup error.
#  Log: ~/.rightsframes/rf/rf-all.log, everything the steps printed.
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

set -uo pipefail
umask 077

readonly RF_ALL_VERSION="1.0.0"
readonly REPO="cloydRightsFrames/RightsFrames-Termux"
readonly MIN_BATTERY=30 MAX_LOG_BYTES=1048576

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
[[ -d $PREFIX/bin ]] && PATH="$PREFIX/bin:$PATH"
if [[ -z ${TMPDIR:-} && -d $PREFIX/tmp ]]; then export TMPDIR="$PREFIX/tmp"; fi  # Android has no writable /tmp
export PATH PREFIX

SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
CODE="$(dirname -- "$(dirname -- "$SELF")")"                                     # the checkout it is in,
[[ -f $CODE/termux/rf.sh ]] || CODE="${RF_REPO_DIR:-$HOME/RightsFrames-Termux}"  # or the phone's, for a copy
export RF_REPO_DIR="${RF_REPO_DIR:-$CODE}"
RF_CLI_HOME="${RF_CLI_HOME:-$HOME/.rightsframes/rf}"
PYTHON="${PYTHON:-python3}"
LOG="$RF_CLI_HOME/rf-all.log"
OUT="$RF_CLI_HOME/rf-all.out"    # what the step at hand prints
APT="$RF_CLI_HOME/rf-all.apt"    # how far apt says it is
WATCHDOG="${RF_PINNACLE_HOME:-$HOME/.rightsframes/pinnacle}/state/watchdog.json"
PACKAGES=1 HEAL=() STEP=0 MISSED=0 NOTE="" SKIP="" TICKER=""

if [[ -t 1 ]]; then
  G=$'\e[32m' R=$'\e[31m' D=$'\e[2m' B=$'\e[1m' N=$'\e[0m' BACK=$'\r\e[K'
else
  G="" R="" D="" B="" N="" BACK=""
fi

die()  { printf 'rf-all: %s\n' "$1" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
g()    { git -C "$RF_REPO_DIR" "$@"; }
rf()   { "$BASH" "$CODE/termux/rf.sh" "$@"; }
pip()  { (cd -- "$CODE" && "$PYTHON" -m pip install --quiet --disable-pip-version-check "$@"); }
usage() { sed -n '/^#    rf-all  /,/^#  Log:/p' "$SELF" | sed -E 's/^# {0,2}//'; }

# ----------------------------------------------------------------- steps ---
# Each prints as much as it likes: that goes to the log. In NOTE it leaves what to say on its
# line, and it sets SKIP when there is nothing for it to do on this phone.

backup() {
  if [[ ! -s $HOME/.rightsframes/backup/targets ]]; then
    SKIP=1 NOTE="none set up yet (README, rf backup)"; return 0
  fi
  # catch-up makes up for the timer; one that is late all the same, or missing, is made at once.
  if rf backup status; then rf backup catch-up || return; else rf backup || return; fi
  if grep -q '^── RightsFrames backup ' "$OUT"; then NOTE="made a new one"; else NOTE="the last one is recent"; fi
}

# Whether something in the upgrade PLAN takes the place of the package NAME, as its makers say.
replaced() {
  local -a coming
  mapfile -t coming < <(sed -n -E 's/^Inst ([^ ]+).*/\1/p' <<<"$1")
  ((${#coming[@]})) || return 1
  apt-cache show --no-all-versions "${coming[@]}" | sed -n 's/^Replaces: //p' | tr ',' '\n' \
    | awk '{ print $1 }' | grep -xF -- "$2" >/dev/null
}

# Why the upgrade PLAN (apt-get -s) should not run. Nothing when it may.
refusal() {
  local what name old new series cannot
  while read -r what name old new _; do
    case $what:$name in
      Remv:*)
        [[ -z $(apt-mark showauto "$name") ]] || continue  # only came along with another package
        ! replaced "$1" "$name" || continue
        printf '%s would be removed: nothing was updated' "$name"; return ;;
      Inst:python) series='[0-9]+\.[0-9]+' cannot="the Python packages here would stay behind" ;;
      Inst:postgresql) series='[0-9]+' cannot="it cannot read the database here" ;;
      *) continue ;;
    esac
    [[ $old =~ ^\[([0-9]+:)?($series) ]] || continue  # not here yet
    old=${BASH_REMATCH[2]}
    [[ $new =~ ^\(([0-9]+:)?($series) ]] && new=${BASH_REMATCH[2]}
    [[ $new != "$old" ]] || continue
    printf '%s would move from %s to %s, and %s: nothing was updated' "$name" "$old" "$new" "$cannot"
    return
  done <<<"$1"
}

battery_too_low() {
  local json percent
  have termux-battery-status || return 1
  json="$(timeout 10 termux-battery-status 2>/dev/null || true)"
  percent="$(sed -n 's/.*"percentage": *\([0-9]*\).*/\1/p' <<<"$json" | head -n 1)"
  [[ -n $percent && $json == *UNPLUGGED* ]] && ((percent < MIN_BATTERY)) || return 1
  NOTE="battery at $percent% and no charger: plug the phone in, then run rf-all again"
}

# The programs RightsFrames needs, and those a node's services run on, that no longer start
# for want of a library.
broken() {
  local program names=""
  for program in git python3 gh curl rclone flock nginx postgres redis-server cloudflared tailscale; do
    have "$program" || continue
    ! grep -q 'CANNOT LINK EXECUTABLE' < <(timeout 20 "$program" --version </dev/null 2>&1) || names+=" $program"
  done
  printf '%s' "${names# }"
}

packages() {
  if ((!PACKAGES)); then SKIP=1 NOTE="left for another time"; return 0; fi
  if ! have apt-get || ! have dpkg || [[ $(type -P apt-get) != "$PREFIX"/* ]]; then
    SKIP=1 NOTE="this is not Termux"; return 0
  fi
  local plan count whole=1
  local -a keep=(--force-confdef --force-confold)  # asks nothing, and keeps the settings files you edited
  local -a apt=(apt-get -y -o APT::Get::Fix-Broken=true -o Acquire::Retries=3 -o DPkg::Lock::Timeout=60
                "${keep[@]/#/-oDpkg::Options::=}")
  export DEBIAN_FRONTEND=noninteractive
  dpkg "${keep[@]}" --configure -a || whole=0  # an update that broke off is finished, here or by apt below
  "${apt[@]}" update || return
  plan="$(LC_ALL=C "${apt[@]}" -s dist-upgrade)" || { printf '%s\n' "$plan"; return 1; }
  printf '%s\n' "$plan"
  count="$(grep -c '^Inst ' <<<"$plan" || true)"
  if ((count == 0 && whole)); then
    # Without a network apt goes by the lists it has and calls that a success.
    ! grep -q '^W: Failed to fetch' "$OUT" || return 1
    NOTE="all up to date"; return 0
  fi
  NOTE="$(refusal "$plan")"
  [[ -z $NOTE ]] || return 1
  ! battery_too_low || return 1
  "${apt[@]}" -o APT::Status-Fd=3 dist-upgrade 3>"$APT" || return
  apt-get clean || true  # the downloaded files are of no more use
  NOTE="$(broken)"
  if [[ -n $NOTE ]]; then NOTE="$count updated, but these no longer start: $NOTE"; return 1; fi
  NOTE="$count updated"
}

code() {
  local before after
  before="$(g rev-parse --short HEAD)" || return
  rf sync || return
  pip --require-hashes -r core/requirements.txt || return
  rf install || return
  # A phone whose services rf-pinnacle looks after gets its new version with the next step.
  if grep -q 'rf-pinnacle.sh changed' "$OUT" && [[ -f $WATCHDOG ]]; then HEAL=(--heal); fi
  after="$(g rev-parse --short HEAD)"
  if [[ $after == "$before" ]]; then NOTE="up to date ($after)"; else NOTE="updated from $before to $after"; fi
}

# What pip installed as rightsframes-verify against verifier/UPSTREAM.json: "absent", "same" or
# "other", then the version and the address of the release that it should be.
read -r -d '' PY_VERIFIER <<'PY' || true
import hashlib, importlib.metadata as md, json, sys
up = json.load(open(sys.argv[1], encoding='utf-8'))
version, folder = up['version'], up['path']
state = 'same'
try:
    dist = md.distribution(up['package'])
    for name, digest in up['sha256'].items():
        if hashlib.sha256(dist.locate_file(folder + name).read_bytes()).hexdigest() != digest:
            state = 'other'
    if dist.version != version:
        state = 'other'
except md.PackageNotFoundError:
    state = 'absent'
except OSError:
    state = 'other'
wheel = f'{folder.strip("/")}-{version}-py3-none-any.whl'
print(state, version, f'{up["repository"]}/releases/download/v{version}/{wheel}')
PY

verifier() {
  local state version wheel upstream="$CODE/verifier/UPSTREAM.json"
  if [[ ! -f $upstream ]]; then SKIP=1 NOTE="this checkout does not name one"; return 0; fi
  read -r state version wheel < <("$PYTHON" -P -c "$PY_VERIFIER" "$upstream") || return
  case $state in
    absent) SKIP=1 NOTE="not installed on its own"; return 0 ;;
    same) NOTE="up to date ($version)"; return 0 ;;
  esac
  pip --force-reinstall --no-deps "$wheel" || return
  read -r state version wheel < <("$PYTHON" -P -c "$PY_VERIFIER" "$upstream") || return
  if [[ $state != same ]]; then NOTE="installed, but its files are not those of $version"; return 1; fi
  NOTE="updated to $version"
}

node() {
  local rc=0 advice
  rf up --no-sync "${HEAL[@]}" --full --quiet || rc=$?
  # Exit 4 with nothing but the attestation's warnings: advice, which the daily run passes over too.
  if ((rc == 4)) && ! grep -qE '✖|\[FAIL\]|^  ▲ (sync|heal|anchor|check) ' "$OUT"; then rc=0; fi
  ((rc == 0)) || return "$rc"
  NOTE="$(sed -n -E 's/^ *(●|○) anchor +(not due: )?//p' "$OUT" | tail -n 1 | sed 's/ (--anchor forces one)$//')"
  advice="$(sed -n -E 's/^    ▲ ([a-z]+\.[a-z._-]+) .*/\1/p' "$OUT" | paste -sd, - | sed 's/,/, /g')"
  NOTE+="${advice:+$'\n'▲ advice on $advice (rf-attest shows it)}"
}

health() {
  local rc=0
  if ! g diff --quiet origin/main; then
    printf '✖ files edited in %s:\n' "$RF_REPO_DIR"; g --no-pager diff --stat origin/main; rc=1
  fi
  rf verify || rc=1
  rf doctor --strict || rc=1
  if [[ -s $HOME/.rightsframes/backup/targets ]]; then rf backup status || rc=1; fi
  rf oversight verify || rc=1
  return "$rc"
}

website() {
  if [[ ! -f $CODE/site/check.py ]]; then SKIP=1 NOTE="no site/ in this checkout"; return 0; fi
  if "$PYTHON" "$CODE/site/check.py"; then NOTE="shows the newest page"; return 0; fi
  grep -q '^NOT LIVE' "$OUT" || return 1
  NOTE="takes the newest page from GitHub by itself, within half an hour"
}

github() {
  local repo open list=""
  if ! have gh || ! gh auth token >/dev/null 2>&1; then SKIP=1 NOTE="gh is not signed in here (gh auth login)"; return 0; fi
  # Whoever opened a pull request wrote its title: only plain characters of it reach the terminal.
  for repo in "$REPO" "${REPO%/*}/rightsframes-verify"; do
    open="$(timeout 60 gh api "repos/$repo/pulls?state=open&per_page=50" \
      --jq '.[] | "\(.html_url) \(.title | gsub("[^ -~]"; "?") | .[:70])"')" || { SKIP=1 NOTE="did not answer"; return 0; }
    list+="${open:+$'\n'$open}"
  done
  if [[ -z $list ]]; then NOTE="no pull request is open"; else NOTE="open pull requests:$list"; fi
}

# ------------------------------------------------------------------- run ---
# While a step runs: for how long, and how far Termux's packages are.
tick() {
  local start=$SECONDS shown kind percent
  while kill -0 "$$" 2>/dev/null && printf '%s  … %s %s' "$BACK" "$1" "${shown:-}" && sleep 2; do
    shown="$((SECONDS - start))s"
    kind="" percent=""
    [[ ! -s $APT ]] || IFS=: read -r kind _ percent _ < <(tail -n 1 -- "$APT")
    case $kind in
      dlstatus) shown="downloading, ${percent%%.*}%" ;;
      pmstatus) shown="installing, ${percent%%.*}%" ;;
    esac
  done
}

hush() {
  [[ -n $TICKER ]] || return 0
  { kill "$TICKER" && wait "$TICKER"; } 2>/dev/null
  TICKER=""
  printf '%s' "$BACK"
}

# The next step, FUNCTION, called NAME: one line on the screen, the rest in the log.
step() {
  local rc=0 name
  STEP=$((STEP + 1)) NOTE="" SKIP=""
  name="$(printf '%d %-9s' "$STEP" "$1")"
  printf '\n%s ── %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$name" >>"$LOG"
  : >"$OUT"
  rm -f -- "$APT"
  if [[ -t 1 ]]; then tick "$name" 9>&- & TICKER=$!; fi
  "$2" >>"$OUT" 2>&1 </dev/null 9>&- || rc=$?
  hush
  cat -- "$OUT" >>"$LOG"
  NOTE="${NOTE//$'\n'/$'\n'                   }"
  if ((rc)); then
    MISSED=$((MISSED + 1))
    printf '  %s✖%s %s %sNO%s  %s\n' "$R" "$N" "$name" "$R" "$N" "$NOTE"
    [[ -n $NOTE ]] || reasons
  elif [[ -n $SKIP ]]; then
    printf '  %s○ %s --  %s%s\n' "$D" "$name" "$NOTE" "$N"
  else
    printf '  %s●%s %s %sOK%s  %s\n' "$G" "$N" "$name" "$G" "$N" "$NOTE"
  fi
  printf 'exit %s %s\n' "$rc" "$NOTE" >>"$LOG"
}

# What a step that failed printed about it: its failures and warnings, else its last lines.
reasons() {
  local text
  text="$(grep -E '✖|▲|fix:|^[EW]: |\b(error|ERROR|fatal):|error processing|[a-z]Error:' "$OUT" || tail -n 6 -- "$OUT")"
  tail -n 6 <<<"$text" | sed -E 's/^ */      /; s/^(.{200}).+/\1…/'
}

install_command() {
  local dir="$PREFIX/bin" there
  [[ -d $dir && -w $dir ]] || dir="$HOME/bin"
  there="$(type -P rf-all || true)"
  if [[ -n $there && $(readlink -- "$there") != */termux/rf-all.sh ]]; then
    die "rf-all is another command on this phone ($there), so nothing was changed; start this one with: bash $SELF"
  fi
  mkdir -p -- "$dir" && chmod 0700 -- "$SELF" && ln -sfn -- "$SELF" "$dir/rf-all" || exit 1
  printf 'installed: %s -> %s\n' "$dir/rf-all" "$SELF"
}

main() {
  case ${1:-} in
    "") ;;
    --no-packages) PACKAGES=0 ;;
    --install) install_command; return ;;
    --version) printf 'rf-all %s\n' "$RF_ALL_VERSION"; return ;;
    -h|--help|help) usage; return ;;
    *) die "unknown option: $1 (see rf-all --help)" ;;
  esac
  (($# <= 1)) || die "unknown option: $2 (see rf-all --help)"
  [[ -f $CODE/termux/rf.sh ]] || die "no RightsFrames at $CODE: git clone https://github.com/$REPO ~/RightsFrames-Termux"
  mkdir -p -- "$RF_CLI_HOME" || exit 1
  if have flock; then
    exec 9>"$RF_CLI_HOME/rf-all.lock"
    flock -n 9 || die "it is already running"
  fi
  if [[ -f $LOG ]] && (($(stat -c %s -- "$LOG") > MAX_LOG_BYTES)); then mv -f -- "$LOG" "$LOG.1"; fi
  trap 'hush; rm -f -- "$OUT" "$APT"' EXIT
  trap 'exit 130' INT TERM HUP
  # Held like rf-sync's, so that Android does not put the phone to sleep half way.
  if have termux-wake-lock; then timeout 20 termux-wake-lock >/dev/null 2>&1 || true; fi

  printf '%s── RightsFrames, all of it ──%s %s\n' "$B" "$N" "$(date -u '+%Y-%m-%d %H:%M UTC')"
  step backup backup
  step packages packages
  step code code
  step verifier verifier
  step node node
  step health health
  step website website
  step GitHub github
  if ((MISSED)); then
    printf '\n%sNOT ALL DONE%s: look at each NO above (the whole output: %s)\n' "$R" "$N" "${LOG/#"$HOME"/\~}"
    return 4
  fi
  printf '\n%sALL DONE%s\n' "$G" "$N"
}

# All of it is read before anything runs, so an update of this file by its own third step
# cannot change what the running shell reads next.
main "$@"; exit "$?"
