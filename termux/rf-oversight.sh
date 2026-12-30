#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf-oversight.sh — run logs nobody can delete, edit or skip unnoticed
# =============================================================================
#  For test runs, security scans and AI coding agents on this node. A run goes into
#  the RightsFrames ledger twice: before its command starts, and when it has ended,
#  with the exit code and the SHA-256 of everything it printed. rf oversight verify
#  then catches a log that was deleted or edited (a failing security test's log above
#  all), and a run that started and has no end, because something stopped its recorder.
#
#  On a node that publishes its anchors, each of the two is sealed at once: anchored,
#  pinned, time-stamped and pushed to GitHub (rf-daily anchor). The start is sealed
#  BEFORE the command begins, so not even the command itself can make the run disappear.
#  That takes up to a minute each time, and about as long again for the backup that holds
#  the anchor, if rf-backup is set up. It adds two anchors (about 0.2 MB) to the public
#  record, which show when a run took place, never what it was.
#
#    rf oversight run [--label NAME] [--no-seal] -- COMMAND [ARGS]
#                         run COMMAND, show its output as usual, keep the output,
#                         record it in the ledger; exits with COMMAND's exit code
#    rf oversight verify  every recorded run: did it end, and is its log still here and
#                         unchanged? Exit 1 if not, or if the ledger does not verify
#    rf oversight list [N]   the last N runs (default 20), how each ended, its log
#    rf oversight show ID    a run's log, after checking it is the recorded one; of a
#                            run without an end, what is left of it
#    rf oversight close ID...  once you know why a run has no end (the battery died,
#                            say): verify stops failing for it and lists it as closed
#
#  (bash termux/rf-oversight.sh ... runs the same commands.)
#
#  The ledger holds the label, the program name, a SHA-256 of the full command line
#  (which may hold secrets), the exit code, the times and the log's SHA-256 and size;
#  never the output or the command line itself, which stay in the log on this phone.
#  Logs are read-only files in ~/.rightsframes/oversight/logs, named by their hash.
#
#  The end is signed with a key that exists only in the recorder's memory, and the start
#  holds its public half: a command cannot write its own end, nor change it later. The
#  recorder keeps its own copy of the output, so a command that cleans up its log while
#  it runs changes nothing but the record, which then says that it tried.
#
#  What it cannot do: know whether what a command prints is true, or record what it
#  does without printing it, or in the background after it has ended, or run a program
#  that needs the terminal to itself (an agent's chat screen). Whoever can write
#  this phone's files as you can also delete a log, close a run (verify names every
#  closed one for 30 days) and change these tools: compare the checkout with GitHub.
#
#  A run inside another run is sealed with the outer one's end. Stop a run by stopping
#  its command (Ctrl-C); the recorder waits for that and writes the end.
#
#  Environment: RF_DATA_DIR (default ~/rightsframes-data), RF_OVERSIGHT_DIR
#  (default ~/.rightsframes/oversight), RF_OVERSIGHT_SEAL=off (never seal).
#  Exit codes: run passes COMMAND's code on (1 if it could not be recorded);
#  verify 0 all is well, 1 something to look at, or the ledger is broken.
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
OUTER_UMASK="$(umask)"   # for the command, which runs as if it had been typed
umask 077

SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
CODE_DIR="$(cd -- "$(dirname -- "$SELF")/.." && pwd)" || exit 1
export RF_DATA_DIR="${RF_DATA_DIR:-$HOME/rightsframes-data}"
export RF_OVERSIGHT_DIR="${RF_OVERSIGHT_DIR:-$HOME/.rightsframes/oversight}"
[[ $RF_DATA_DIR == /* ]] || RF_DATA_DIR="$PWD/$RF_DATA_DIR"
[[ $RF_OVERSIGHT_DIR == /* ]] || RF_OVERSIGHT_DIR="$PWD/$RF_OVERSIGHT_DIR"
# rf.sh sets this to the name rf answers to on this phone.
export RF_OVERSIGHT_COMMAND="${RF_OVERSIGHT_COMMAND:-bash $SELF}"
PYTHON="${PYTHON:-$(command -v python || command -v python3 || echo python)}"
readonly USAGE="usage: $RF_OVERSIGHT_COMMAND run [--label NAME] [--no-seal] -- COMMAND [ARGS]"

stop() { printf 'rf-oversight: %s\n' "$*" >&2; exit 1; }
tool() {
  [[ -f $RF_DATA_DIR/ledger.db ]] || stop "no ledger in $RF_DATA_DIR (RF_DATA_DIR)"
  exec "$PYTHON" "$CODE_DIR/tools/rf_oversight.py" "$@"
}
number() { [[ $1 =~ ^[1-9][0-9]{0,11}$ ]]; }

cmd_run() {
  local label='' seal=yes
  while (($#)); do
    case "$1" in
      --label) label=${2:-}; shift 2 || stop "$USAGE" ;;
      --no-seal) seal=no; shift ;;
      --) shift; break ;;
      *) break ;;
    esac
  done
  (($#)) || stop "$USAGE"
  [[ ${RF_OVERSIGHT_SEAL:-on} != off ]] || seal=no
  tool run "$BASH" "$OUTER_UMASK" "$seal" "$label" "$@"
}

usage() { sed -n '/^#    rf oversight run/,/^#  (bash/p' "$SELF" | sed "s|^#||; s|rf oversight|$RF_OVERSIGHT_COMMAND|"; }

case "${1:-}" in
  run) shift; cmd_run "$@" ;;
  verify) tool verify ;;
  list) n=${2:-20}; [[ $n =~ ^[1-9][0-9]{0,5}$ ]] || stop "usage: $RF_OVERSIGHT_COMMAND list [N]"; tool list "$n" ;;
  show) number "${2:-}" || stop "usage: $RF_OVERSIGHT_COMMAND show ID"; tool show "$2" ;;
  close)
    shift; (($#)) || stop "usage: $RF_OVERSIGHT_COMMAND close ID..."
    for id in "$@"; do number "$id" || stop "usage: $RF_OVERSIGHT_COMMAND close ID..."; done
    tool close "$@" ;;
  help|-h|--help) usage ;;
  *) usage; exit 1 ;;
esac
