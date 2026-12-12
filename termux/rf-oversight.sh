#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf-oversight.sh — run logs nobody can delete or edit unnoticed
# =============================================================================
#  For test runs, security scans and AI coding agents on this node. A run's whole
#  output is kept, and its SHA-256 goes into the RightsFrames ledger the moment the
#  run ends, together with its exit code. From then on, a log that is deleted or
#  edited (a failing security test's log above all) is caught by rf oversight
#  verify, and the ledger entry itself is covered by the hash chain, by the next
#  anchor and, once rf-daily has published that anchor, by the public record.
#
#    rf oversight run [--label NAME] -- COMMAND [ARGS]
#                         run COMMAND, show its output as usual, keep the output,
#                         record it in the ledger; exits with COMMAND's exit code
#    rf oversight verify  every recorded run: is its log still here and unchanged?
#                         Exit 1 if any log is missing or changed, or the ledger
#                         does not verify
#    rf oversight list [N]   the last N runs (default 20) and the state of each log
#    rf oversight show ID    a run's log, after checking it is the recorded one
#
#  (bash termux/rf-oversight.sh ... runs the same commands.)
#
#  The ledger holds the label, the program name, a SHA-256 of the full command line
#  (which may hold secrets), the exit code, the times and the log's SHA-256 and size;
#  never the output or the command line itself, which stay in the log on this phone.
#  Logs are read-only files in ~/.rightsframes/oversight/logs, named by their hash.
#
#  What it cannot do: whoever can write this phone's files as you can also delete a
#  log, and entries newer than the last anchor can be cut off the ledger with it.
#  The newer and the more important the run, the sooner it should be anchored:
#  rf up --anchor seals it now; rf-daily seals it at 03:17 and publishes it.
#
#  Environment: RF_DATA_DIR (default ~/rightsframes-data), RF_OVERSIGHT_DIR
#  (default ~/.rightsframes/oversight).
#  Exit codes: run passes COMMAND's code on (1 if it could not be recorded);
#  verify 0 all logs intact, 1 a log missing or changed, or the ledger broken.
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

CODE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1
export RF_DATA_DIR="${RF_DATA_DIR:-$HOME/rightsframes-data}"
OVERSIGHT_DIR="${RF_OVERSIGHT_DIR:-$HOME/.rightsframes/oversight}"
LOGS="$OVERSIGHT_DIR/logs"
PYTHON="${PYTHON:-$(command -v python || command -v python3 || echo python)}"

say() { printf '%s\n' "$*"; }
stop() { say "rf-oversight: $*" >&2; exit 1; }
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# The ledger side, in Python: rf_core's own append and chain check.
ledger() {  # ledger record|verify|list|show ARGS...
  (cd "$CODE_DIR" && "$PYTHON" - "$LOGS" "$@" <<'PY'
import hashlib, json, os, sqlite3, sys
from core import rf_core

logs, action, args = sys.argv[1], sys.argv[2], sys.argv[3:]
KIND = 'oversight.run'


def runs():
    conn = sqlite3.connect(f'file:{rf_core.DB_PATH}?mode=ro', uri=True)
    try:
        rows = conn.execute('SELECT id, ts, payload FROM ledger_entries WHERE entry_type = ? ORDER BY id',
                            (KIND,)).fetchall()
    finally:
        conn.close()
    return [(i, ts, json.loads(p)) for i, ts, p in rows]


def state(run):
    path = os.path.join(logs, run['log_sha256'] + '.log')
    if not os.path.isfile(path):
        return 'DELETED', path
    with open(path, 'rb') as f:
        data = f.read()
    if hashlib.sha256(data).hexdigest() != run['log_sha256'] or len(data) != run['log_bytes']:
        return 'CHANGED', path
    return 'intact', path


if action == 'record':
    label, program, command_sha, code, started, ended, digest, size = args
    entry = rf_core.append_entry(KIND, {
        'label': label, 'program': program, 'command_sha256': command_sha, 'exit_code': int(code),
        'started_at': started, 'ended_at': ended, 'log_sha256': digest, 'log_bytes': int(size)})
    print(entry['id'])
elif action == 'verify':
    ok, reason = rf_core.verify_chain()
    print(('ledger    ' if ok else 'LEDGER    BROKEN: ') + reason)
    bad = 0
    found = runs()
    for entry_id, ts, run in found:
        what, path = state(run)
        if what != 'intact':
            bad += 1
            failing = ' (a FAILING run, exit %d)' % run['exit_code'] if run['exit_code'] else ''
            print(f'{what:9} run #{entry_id} {run["label"]}{failing}, recorded {ts}: {path}')
    print(f'runs      {len(found)} recorded, {len(found) - bad} logs intact, {bad} missing or changed')
    sys.exit(0 if ok and not bad else 1)
elif action == 'list':
    for entry_id, ts, run in runs()[-int(args[0]):]:
        what, _ = state(run)
        print(f'#{entry_id:<6} {ts[:19]}  exit {run["exit_code"]:<3} {what:8} {run["label"]}')
elif action == 'show':
    for entry_id, ts, run in runs():
        if str(entry_id) == args[0]:
            what, path = state(run)
            if what != 'intact':
                print(f'rf-oversight: run #{entry_id} log is {what}: {path}', file=sys.stderr)
                sys.exit(1)
            sys.stdout.buffer.write(open(path, 'rb').read())
            sys.exit(0)
    print(f'rf-oversight: no recorded run #{args[0]}', file=sys.stderr)
    sys.exit(1)
PY
  )
}

cmd_run() {
  local label=''
  while (($#)); do
    case "$1" in
      --label) label=${2:-}; shift 2 || stop "usage: rf oversight run [--label NAME] -- COMMAND [ARGS]" ;;
      --) shift; break ;;
      *) break ;;
    esac
  done
  (($#)) || stop "usage: rf oversight run [--label NAME] -- COMMAND [ARGS]"
  [[ -f $RF_DATA_DIR/ledger.db ]] || stop "no ledger in $RF_DATA_DIR (RF_DATA_DIR)"
  mkdir -p -- "$LOGS" || stop "cannot create $LOGS"
  local program=${1##*/} command started ended tmp rc digest size id
  label=${label:-$program}
  command="$(printf '%q ' "$@")"
  started="$(utc)"
  tmp="$(mktemp "$LOGS/.run.XXXXXX")" || stop "cannot write to $LOGS"
  printf '# rf-oversight run\n# label: %s\n# started: %s\n# cwd: %s\n# command: %s\n\n' \
    "$label" "$started" "$PWD" "$command" > "$tmp"
  # tee -p: a reader that stops early (| head) does not cut the log; a log that cannot be
  # written in full (a full disk) fails tee, and an incomplete log is never recorded as a run.
  "$@" 2>&1 | tee -p -a -- "$tmp"
  local -a status=("${PIPESTATUS[@]}")
  rc=${status[0]}
  ended="$(utc)"
  if ((status[1] != 0)) || ! printf '\n# exit code: %s\n# ended: %s\n' "$rc" "$ended" >> "$tmp"; then
    say "rf-oversight: the run finished (exit $rc) but its log could NOT be written in full: not recorded; the part written is in $tmp" >&2
    exit $((rc ? rc : 1))
  fi
  digest="$(sha256sum -- "$tmp" | cut -d' ' -f1)"
  size="$(wc -c < "$tmp" | tr -d ' ')"
  mv -f -- "$tmp" "$LOGS/$digest.log" && chmod 0400 -- "$LOGS/$digest.log" || stop "could not keep the log"
  id="$(ledger record "$label" "$program" \
        "$(printf '%s' "$command" | sha256sum | cut -d' ' -f1)" "$rc" "$started" "$ended" "$digest" "$size")" \
    || { say "rf-oversight: the run finished (exit $rc) but could NOT be recorded in the ledger" >&2; exit 1; }
  say "rf-oversight: run #$id recorded, exit $rc, log $digest" >&2
  exit "$rc"
}

usage() { sed -n '/^#    rf oversight run/,/^#  (bash/p' "${BASH_SOURCE[0]}" | sed 's/^#//'; }

case "${1:-}" in
  run) shift; cmd_run "$@" ;;
  verify) ledger verify ;;
  list) n=${2:-20}; [[ $n =~ ^[1-9][0-9]{0,5}$ ]] || stop "usage: rf oversight list [N]"; ledger list "$n" ;;
  show) [[ ${2:-} =~ ^[1-9][0-9]{0,11}$ ]] || stop "usage: rf oversight show ID"; ledger show "$2" ;;
  help|-h|--help) usage ;;
  *) usage; exit 1 ;;
esac
