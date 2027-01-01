#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf.sh — one command for the whole RightsFrames Termux node
# =============================================================================
#  Every node tool behind one command, and one command that runs them all.
#
#    rf                     dashboard: code, ledger, pins, daily run, security,
#                           services and phone on one screen, and the next command
#    rf up                  update, verify, attest, anchor, pin, publish, report
#    rf up --dry-run        what rf up would do; changes nothing
#    rf all                 everything on this phone updated and checked in one go: a
#                           backup, Termux's packages, the code, the node (rf-all.sh)
#    rf doctor              what this phone is missing, and the fix for each
#    rf install             rf, rf-all, rf-sync, rf-attest and rf-daily as commands,
#                           the daily run scheduled with cron, tab completion. An
#                           rf that is already yours (a launcher, an alias) is
#                           never replaced: this one is then installed as rfn
#    rf tailscale [renew]   Tailscale's state and node key expiry; renew the key
#
#  rf up runs the existing tools in order, so each keeps its own safety rules:
#    1 sync    rf-sync: fast-forward to GitHub main, reinstall changed locked
#              dependencies, verify the ledger. If GitHub is unreachable or the
#              histories diverged it is reported and the run goes on with the
#              code it has. When the update changes rf itself, the new rf runs
#              the remaining steps
#    2 heal    --heal only: rf-pinnacle repairs and supervises the service stack
#    3 anchor  rf-daily: pins against GitHub, ledger against pins, rf-attest
#              --record, a new anchor and pin, the append-only proof, RFC 3161
#              time-stamps, witnesses, push. Runs when the last daily run did not
#              succeed or is older than RF_UP_ANCHOR_HOURS (default 20), or with
#              --anchor. Otherwise rf-attest checks the node read-only instead
#    4 check   --full only: the buyer check of the published record, exactly as
#              anyone outside runs it (no tamper demo, 30-hour age limit)
#    5 report  a summary of the steps and the dashboard
#
#  rf up options: --dry-run (-n), --anchor, --no-anchor, --no-sync, --heal,
#  --full, --force (sync below the battery minimum), --restart SERVICE (after a
#  verified sync), --verbose (-v: every line of every tool), --quiet (-q: no
#  dashboard at the end).
#
#  Every other tool, with the node's settings (the defaults cron uses too):
#    rf sync|attest|daily|pinnacle [ARGS]  the node scripts, unchanged
#    rf reclaim [--apply] [--git] [--dupes]  free storage: caches, unfinished
#                                          downloads (rf-reclaim.sh; dry run first)
#    rf backup [status|drill|restore]      backups off the phone, each proven to
#                                          restore (rf-backup.sh; --install first)
#    rf verify                             ledger, anchor log and pins, read-only
#    rf verify FILE [ARGS]                 a bundle, receipt or proof, offline
#    rf receipt ENTRY_ID [OUT]             prove one entry, disclose nothing else
#    rf proof FROM_SEQ [OUT]               prove nothing was rewritten since an anchor
#    rf evidence [OUT]                     export a signed evidence bundle
#    rf demo | check [ARGS]                tamper demo; buyer check of the record
#    rf rotate|seal|witness|repair|pin [ARGS]  key rotation, key sealing,
#                                          witnesses, anchor-log repair, pins
#    rf kit status|send|take|rotate|passphrase|rekey  next-key kits kept OFF the phone,
#                                          in two places, with a PC or without (rf-kit.sh)
#    rf oversight run|verify|list|show|close  test, scan and AI-agent runs that cannot
#                                          disappear, nor their logs be edited, unnoticed
#    rf logs [up|sync|daily|attest|pinnacle] [LINES]
#    rf completion                         bash tab completion (rf install adds it)
#    rf install --name NAME                install under another command name
#
#  Settings (environment): RF_DATA_DIR (default ~/rightsframes-data),
#  RF_KEY_PASSPHRASE_FILE (~/.rightsframes/secrets/rf_key_passphrase),
#  RF_REQUIRE_SEALED_KEYS (1), RF_PINS_FILE (~/.rightsframes/node-pins.jsonl),
#  RF_REPO_DIR (the checkout holding this script), RF_UP_ANCHOR_HOURS (20),
#  RF_TAILSCALE_SOCKET (default: the --socket of the running tailscaled).
#
#  Exit codes: rf up 0 all good, 4 needs attention, 5 anchored and pinned on the
#  phone but not pushed, 1 usage or setup error; rf and rf doctor 0 or 4 (with
#  --strict a warning counts); every other command passes its tool's code on.
#  Log: ~/.rightsframes/rf/rf-up.log  Last run: ~/.rightsframes/rf/last-up.json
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

readonly RF_CLI_VERSION="1.2.0"
readonly EXPECTED_REPO="cloydRightsFrames/RightsFrames-Termux"
# rf-daily's cron line ends with this tag, and the one that makes up for a missed night with
# this tag and "catch-up" (termux/rf-daily.sh, CRON_TAG and CATCH_UP_TAG).
readonly DAILY_CRON_TAG="# RightsFrames-Termux rf-daily"
readonly SEALED_MARK="-----BEGIN RF SEALED PRIVATE KEY-----"

SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
CODE_DIR="$(cd -- "$(dirname -- "$SELF")/.." && pwd -P)"
TERMUX_DIR="$CODE_DIR/termux"

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
[[ -d $PREFIX/bin ]] && PATH="$PREFIX/bin:$PATH"
export PATH PREFIX
# Android has no writable /tmp.
if [[ -z ${TMPDIR:-} && -d $PREFIX/tmp ]]; then export TMPDIR="$PREFIX/tmp"; fi

# The node's settings: the same defaults rf-daily applies under cron, so what rf
# shows and checks interactively is what the scheduled run does.
export RF_DATA_DIR="${RF_DATA_DIR:-$HOME/rightsframes-data}"
export RF_REQUIRE_SEALED_KEYS="${RF_REQUIRE_SEALED_KEYS:-1}"
if [[ -z ${RF_KEY_PASSPHRASE_FILE:-} && -z ${RF_KEY_PASSPHRASE:-} \
      && -f $HOME/.rightsframes/secrets/rf_key_passphrase ]]; then
  export RF_KEY_PASSPHRASE_FILE="$HOME/.rightsframes/secrets/rf_key_passphrase"
fi
export RF_PINS_FILE="${RF_PINS_FILE:-$HOME/.rightsframes/node-pins.jsonl}"
export RF_REPO_DIR="${RF_REPO_DIR:-$CODE_DIR}"
[[ $RF_DATA_DIR == /* ]] || RF_DATA_DIR="$PWD/$RF_DATA_DIR"
[[ $RF_PINS_FILE == /* ]] || RF_PINS_FILE="$PWD/$RF_PINS_FILE"

RF_CLI_HOME="${RF_CLI_HOME:-$HOME/.rightsframes/rf}"
RF_SYNC_HOME="${RF_SYNC_HOME:-$HOME/.rightsframes/sync}"
RF_DAILY_HOME="${RF_DAILY_HOME:-$HOME/.rightsframes/daily}"
RF_ATTEST_HOME="${RF_ATTEST_HOME:-$HOME/.rightsframes/attest}"
RF_BACKUP_HOME="${RF_BACKUP_HOME:-$HOME/.rightsframes/backup}"
RF_PINNACLE_HOME="${RF_PINNACLE_HOME:-$HOME/.rightsframes/pinnacle}"
RF_DAILY_BRANCH="${RF_DAILY_BRANCH:-rf-node-pins}"
RF_UP_ANCHOR_HOURS="${RF_UP_ANCHOR_HOURS:-20}"
PYTHON="${PYTHON:-python3}"
UP_LOG="$RF_CLI_HOME/rf-up.log"
UP_STATUS="$RF_CLI_HOME/last-up.json"
STEP_OUT="$RF_CLI_HOME/step.out"
readonly MAX_LOG_BYTES=1048576

if [[ -t 1 ]]; then
  C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'; C_DIM=$'\e[2m'; C_B=$'\e[1m'; C_OFF=$'\e[0m'
else
  C_OK=""; C_WARN=""; C_ERR=""; C_DIM=""; C_B=""; C_OFF=""
fi

# ---------------------------------------------------------------- output ---
die()  { printf 'rf: %s\n' "$1" >&2; exit "${2:-1}"; }
ok()   { printf '  %s●%s %-10s %s\n' "$C_OK" "$C_OFF" "$1" "$2"; }
warn() { printf '  %s▲%s %-10s %s\n' "$C_WARN" "$C_OFF" "$1" "$2"; }
bad()  { printf '  %s✖%s %-10s %s\n' "$C_ERR" "$C_OFF" "$1" "$2"; }
note() { printf '  %s○ %-10s %s%s\n' "$C_DIM" "$1" "$2" "$C_OFF"; }
# One status line: ok, warn, fail, info or skip.
line() {
  case $1 in
    ok) ok "$2" "$3" ;;
    warn) warn "$2" "$3" ;;
    fail) bad "$2" "$3" ;;
    *) note "$2" "$3" ;;
  esac
}
have() { command -v "$1" >/dev/null 2>&1; }
# shellcheck disable=SC2088  # a literal ~ for display, never expanded
tilde() { local p=$1; [[ $p == "$HOME"/* ]] && p="~/${p#"$HOME"/}"; printf '%s' "$p"; }
g() { git -C "$RF_REPO_DIR" "$@"; }
py() { "$PYTHON" "$@"; }
need_python() { have "$PYTHON" || die "$PYTHON is not installed (pkg install python), or set PYTHON"; }
rotate_log() {
  local size
  [[ -f $1 ]] || return 0
  size="$(stat -c %s -- "$1" 2>/dev/null || printf '0')"
  ((size <= MAX_LOG_BYTES)) || mv -f -- "$1" "$1.1"
}
human_secs() {
  local s=$1
  if ((s < 60)); then printf '%ds' "$s"; else printf '%dm%02ds' "$((s / 60))" "$((s % 60))"; fi
}

# Where commands are linked: Termux's bin, else ~/bin.
link_dir() {
  local dir="$PREFIX/bin"
  [[ -d $dir && -w $dir ]] || dir="$HOME/bin"
  printf '%s' "$dir"
}

# The name this command answers to, for the commands it suggests: the name it was
# started by, else the name it is installed under, else its path. A phone can have
# an rf of its own (a stack launcher, an alias), and rf install then picks rfn.
cli_name() {
  local base cand dir
  base="$(basename -- "$0")"
  if [[ $base != *.sh && $base =~ ^[A-Za-z0-9._-]+$ ]]; then printf '%s' "$base"; return 0; fi
  dir="$(link_dir)"
  for cand in rf rfn rf-node; do
    if [[ $(readlink -f -- "$dir/$cand" 2>/dev/null || true) == "$SELF" ]]; then
      printf '%s' "$cand"; return 0
    fi
  done
  printf 'bash %s' "$(tilde "$SELF")"
}
RF_NAME="$(cli_name)"
# A suggested command such as `rf up`, spelled with the name rf answers to here.
cmd() { printf '%s' "${1/#rf /"$RF_NAME "}"; }

usage() {
  local text
  while IFS= read -r text; do
    [[ $RF_NAME == *' '* ]] || text="${text// rf / $RF_NAME }"
    printf '%s\n' "$text"
  done < <(sed -n '/^#  Every node tool/,/^#  Log:/p' "$SELF" | sed -E 's/^# {0,2}//')
  [[ $RF_NAME != *' '* ]] || printf '\nNot installed as a command yet: %s install\n' "$RF_NAME"
}

# ------------------------------------------------------------- dashboard ---
# Everything the dashboard shows, read in one Python process (a phone pays for each
# process): no network, no signing key, nothing written. Full verification of the
# ledger is rf verify and rf up; the dashboard reports the last time it was done.
read -r -d '' PY_DASHBOARD <<'PY' || true
import contextlib, glob, json, os, re, sqlite3, subprocess, sys, time
from datetime import datetime

(repo, data_dir, pins_file, daily_home, attest_home, pinnacle_home, cli_home,
 pins_branch, sealed_mark) = sys.argv[1:10]
home = os.environ.get('HOME', '')
now = time.time()
KEY_FILES = ('signing_key.pem', 'signing_key_mldsa65.pem', 'signing_key_mldsa87.pem',
             'signing_key_slhdsa.pem')
SUITES = {'rf.anchor.v6': 'Ed25519 + ML-DSA-87 + SLH-DSA', 'rf.anchor.v5': 'Ed25519 + ML-DSA-65',
          'rf.anchor.v4': 'Ed25519 + ML-DSA-65', 'rf.anchor.v3': 'Ed25519 + ML-DSA-65'}


def out(status, label, detail, fix=''):
    print('\t'.join((status, label, ' '.join(str(detail).split()), fix)), flush=True)


def tilde(path):
    path = str(path)
    return '~/' + path[len(home) + 1:] if home and path.startswith(home + '/') else path


def ago(stamp):
    if stamp is None:
        return 'at an unknown time'
    s = max(0, int(now - stamp))
    if s < 90:
        return 'just now'
    if s < 5400:
        return f'{s // 60}m ago'
    if s < 172800:
        return f'{s // 3600}h ago'
    return f'{s // 86400}d ago'


def parse_time(text):
    if not isinstance(text, str) or not text:
        return None
    try:
        return datetime.fromisoformat(text.replace('Z', '+00:00')).timestamp()
    except ValueError:
        return None


def run(*args, timeout=20):
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


def git(*args):
    return run('git', '-C', repo, *args)


def read_json(path):
    try:
        with open(path, encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def newest_line(path):
    """The last whole line of a file of JSON lines, read from its end: an anchor log can have
    hundreds of megabytes. None if there is none."""
    with contextlib.suppress(OSError, ValueError), open(path, 'rb') as handle:
        position, tail = handle.seek(0, os.SEEK_END), b''
        while position:
            step = min(position, 1 << 18)
            position -= step
            handle.seek(position)
            tail = handle.read(step) + tail
            lines = tail[:tail.rfind(b'\n') + 1].split(b'\n')  # without a torn line at the end
            whole = [line for line in (lines if position == 0 else lines[1:]) if line.strip()]
            if whole:
                return json.loads(whole[-1])
    return None


def jsonl(path):
    rows = []
    try:
        with open(path, encoding='utf-8') as handle:
            for raw in handle:
                if raw.strip():
                    with contextlib.suppress(ValueError):
                        rows.append(json.loads(raw))
    except OSError:
        return None
    return rows


def plural(n, word):
    return f'{n} {word}' + ('' if n == 1 else 's')


# code: where the checkout stands against the last fetched GitHub main.
head = git('rev-parse', 'HEAD')
if head is None:
    out('fail', 'code', f'{tilde(repo)} is not a git checkout', 'rf doctor')
else:
    branch = git('symbolic-ref', '--quiet', '--short', 'HEAD') or 'a detached HEAD'
    behind = git('rev-list', '--count', 'HEAD..refs/remotes/origin/main')
    ahead = git('rev-list', '--count', 'refs/remotes/origin/main..HEAD')
    dirty = len((git('status', '--porcelain', '--untracked-files=no') or '').splitlines())
    gitdir = git('rev-parse', '--absolute-git-dir') or ''
    fetched = None
    with contextlib.suppress(OSError):
        fetched = os.path.getmtime(os.path.join(gitdir, 'FETCH_HEAD'))
    problems, fix = [], ''
    if branch != 'main':
        problems.append(f'on {branch}, not main')
        fix = fix or f'git -C {tilde(repo)} switch main'
    if behind is None:
        problems.append('GitHub main never fetched')
        fix = fix or 'rf up'
    elif behind != '0':
        problems.append(f'{plural(int(behind), "commit")} behind GitHub')
        fix = fix or 'rf up'
    if ahead not in (None, '0'):
        problems.append(f'{plural(int(ahead), "local commit")} not on GitHub')
        fix = fix or f'git -C {tilde(repo)} log --oneline origin/main..HEAD'
    if dirty:
        problems.append(f'{plural(dirty, "edited file")}')
        fix = fix or f'git -C {tilde(repo)} status'
    if fetched is not None and now - fetched > 2 * 86400 and behind is not None:
        problems.append(f'last fetched {ago(fetched)}')
        fix = fix or 'rf up'
    if problems:
        out('warn', 'code', f'{head[:10]}: ' + '; '.join(problems), fix)
    else:
        when = f'fetched {ago(fetched)}' if fetched is not None else 'as last fetched'
        out('ok', 'code', f'{head[:10]} on main, up to date with GitHub ({when})')

# The newest attestation report: the last full check of the ledger and the node.
reports = glob.glob(os.path.join(attest_home, 'reports', 'attest-*.json'))
report = read_json(max(reports, key=os.path.getmtime)) if reports else None
checks = {c.get('id'): c for c in (report or {}).get('checks', []) if isinstance(c, dict)}
report_time = parse_time((report or {}).get('generated_at'))

# ledger: size, newest anchor, suite, key custody, and the last verification.
db = os.path.join(data_dir, 'ledger.db')
newest_anchor = None
if not os.path.isfile(db):
    out('fail', 'ledger', f'no ledger at {tilde(db)} (set RF_DATA_DIR)', 'rf doctor')
else:
    entries = None
    with contextlib.suppress(sqlite3.Error):
        uri = 'file:' + db.replace('?', '%3f').replace('#', '%23') + '?mode=ro'
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5)) as conn:
            entries = conn.execute('SELECT COALESCE(MAX(id), 0) FROM ledger_entries').fetchone()[0]
    newest_anchor = newest_line(os.path.join(data_dir, 'anchors.jsonl'))
    parts, status, fix = [], 'ok', ''
    parts.append('unreadable' if entries is None else f'{entries} ' + ('entry' if entries == 1 else 'entries'))
    if entries is None:
        status, fix = 'fail', 'rf verify'
    if newest_anchor:
        made = parse_time(newest_anchor.get('created_at'))
        parts.append(f'anchor #{newest_anchor.get("seq")} {ago(made)} '
                     f'({SUITES.get(newest_anchor.get("schema"), "Ed25519 only")})')
        unanchored = (entries or 0) - int(newest_anchor.get('ledger_count') or 0)
        if unanchored > 0:
            parts.append(f'{unanchored} newer unsigned')
        if made is not None and now - made > 30 * 3600:
            status, fix = 'warn', fix or 'rf up'
    else:
        parts.append('no anchors yet')
        status, fix = 'warn', fix or 'rf up --anchor'
    present = [name for name in KEY_FILES if os.path.isfile(os.path.join(data_dir, name))]
    plain = []
    for name in present:
        with contextlib.suppress(OSError), open(os.path.join(data_dir, name), 'rb') as handle:
            if not handle.read(64).lstrip().startswith(sealed_mark.encode()):
                plain.append(name)
    if plain:
        parts.append(f'{plural(len(plain), "plaintext key")}')
        if status == 'ok':
            status, fix = 'warn', 'rf seal'
    elif present:
        parts.append('keys sealed')
    integrity = checks.get('ledger.integrity', {}).get('status')
    if integrity == 'fail':
        parts.append(f'did NOT verify {ago(report_time)}')
        status, fix = 'fail', 'rf verify'
    elif integrity == 'pass':
        parts.append(f'verified {ago(report_time)}')
    out(status, 'ledger', '; '.join(parts), fix)

# pins: the off-device record, local and as last fetched from GitHub.
pins = jsonl(pins_file)
published = git('cat-file', 'blob', f'refs/remotes/origin/{pins_branch}:node-pins.jsonl')
if not pins:
    out('warn', 'pins', f'none in {tilde(pins_file)}', 'rf up --anchor')
else:
    newest = pins[-1]
    parts = [f'{plural(len(pins), "pin")}, newest #{newest.get("seq")} {ago(parse_time(newest.get("pinned_at")))}']
    status, fix = 'ok', ''
    if newest_anchor and isinstance(newest.get('seq'), int) and newest_anchor.get('seq', 0) > newest['seq']:
        parts.append(f'anchor #{newest_anchor["seq"]} not pinned')
        status, fix = 'warn', 'rf up --anchor'
    if published is None:
        parts.append(f'{pins_branch} not fetched from GitHub yet')
        status, fix = 'warn', fix or 'rf up'
    else:
        with open(pins_file, 'rb') as handle:
            local = handle.read()
        remote = (published + '\n').encode() if published else b''
        count = len([raw for raw in published.splitlines() if raw.strip()])
        if not local.startswith(remote):
            parts.append(f'does NOT extend the {count} on GitHub')
            status, fix = 'fail', 'rf daily status'
        elif len(pins) > count:
            parts.append(f'{len(pins) - count} not on GitHub yet')
            status, fix = 'warn', fix or 'rf up'
        else:
            parts.append('all on GitHub')
    out(status, 'pins', '; '.join(parts), fix)

# daily: the last scheduled run and whether the next one will happen.
last = read_json(os.path.join(daily_home, 'last-run.json'))
crontab = run('crontab', '-l', timeout=10) or ''
scheduled = next((raw.split()[:5] for raw in crontab.splitlines()
                  if raw.rstrip().endswith(sys.argv[10]) and not raw.lstrip().startswith('#')), None)
crond = run('pgrep', '-x', '(.*/)?crond', timeout=10) is not None
parts, status, fix = [], 'ok', ''
if not last:
    parts.append('no run yet')
    status, fix = 'warn', 'rf up'
else:
    finished = parse_time(last.get('finished_at'))
    result = last.get('result')
    message = last.get('message') or result
    parts.append(f'{result} {ago(finished)}: {message}')
    if result == 'error':
        status, fix = 'fail', 'rf up'
    elif result != 'ok':
        status, fix = 'warn', 'rf up'
    elif finished is None or now - finished > 30 * 3600:
        status, fix = 'warn', 'rf up'
if scheduled:
    parts.append(f'cron {":".join(f"{int(v):02d}" if v.isdigit() else v for v in scheduled[1::-1])}')
    if not crond:
        parts.append('crond NOT running')
        if status == 'ok':
            status, fix = 'warn', 'sv-enable crond'
else:
    parts.append('not scheduled')
    if status == 'ok':
        status, fix = 'warn', 'rf install'
out(status, 'daily', '; '.join(parts), fix)

# security: the newest attestation's verdict.
if not report:
    out('warn', 'security', 'never attested', 'rf attest')
else:
    summary = report.get('summary') or {}
    fails = [i for i, c in checks.items() if c.get('status') == 'fail']
    warns = [i for i, c in checks.items() if c.get('status') == 'warn']
    text = f'{summary.get("pass", 0)} pass, {summary.get("warn", 0)} warn, {summary.get("fail", 0)} fail ({ago(report_time)})'
    if fails:
        out('fail', 'security', f'{text}: {", ".join(fails[:3])}', 'rf attest')
    elif warns:
        out('warn', 'security', f'{text}: {", ".join(warns[:3])}', 'rf attest')
    elif report_time is None or now - report_time > 2 * 86400:
        out('warn', 'security', text, 'rf attest')
    else:
        out('ok', 'security', text)

# services: rf-pinnacle's watchdog, when the stack is managed by it.
state = read_json(os.path.join(pinnacle_home, 'state', 'watchdog.json'))
if not state:
    out('info', 'services', 'not supervised by rf-pinnacle', '')
else:
    services = [s for s in state.get('services') or [] if isinstance(s, dict)]
    healthy = [s for s in services if s.get('status') == 'healthy']
    down = [str(s.get('label')) for s in services if s.get('status') != 'healthy']
    seen = parse_time(state.get('ts'))
    text = f'{len(healthy)}/{len(services)} healthy (watchdog {ago(seen)})'
    if state.get('paused'):
        text += '; actions paused'
    if seen is None or now - seen > 600:
        out('warn', 'services', f'{text}; watchdog silent', 'rf pinnacle status')
    elif down:
        out('warn', 'services', f'{text}; not healthy: {", ".join(down[:4])}', 'rf pinnacle status')
    else:
        out('ok', 'services', text)

# phone: the battery, through Termux:API (which hangs without its app: hence the timeout).
battery = run('termux-battery-status', timeout=8)
try:
    info = json.loads(battery) if battery else None
except ValueError:
    info = None
if not isinstance(info, dict) or 'percentage' not in info:
    out('info', 'phone', 'battery unknown (Termux:API not installed)', '')
else:
    pct, plugged = info.get('percentage'), str(info.get('plugged', '')).lower().replace('_', ' ')
    if plugged == 'unplugged' and isinstance(pct, int) and pct < 15:
        out('warn', 'phone', f'battery {pct}%, discharging', 'charge the phone')
    else:
        out('ok', 'phone', f'battery {pct}%, {plugged or "unknown"}')

up = read_json(os.path.join(cli_home, 'last-up.json'))
if up:
    out('info', 'rf up', f'last run {ago(parse_time(up.get("finished_at")))}: {up.get("result")}', '')
PY

# Prints the dashboard. Returns 0, or 4 when anything needs attention (any warning
# too with --strict).
dashboard() {
  local strict=${1:-0} status label detail fix rows next="" worst=ok
  printf '%s── RightsFrames node ──%s %s · rf %s\n' "$C_B" "$C_OFF" "$(date -u '+%Y-%m-%d %H:%M UTC')" "$RF_CLI_VERSION"
  if ! have "$PYTHON"; then
    bad "python" "$PYTHON is not installed: pkg install python"
    return 4
  fi
  rows="$(py -c "$PY_DASHBOARD" "$RF_REPO_DIR" "$RF_DATA_DIR" "$RF_PINS_FILE" "$RF_DAILY_HOME" \
    "$RF_ATTEST_HOME" "$RF_PINNACLE_HOME" "$RF_CLI_HOME" "$RF_DAILY_BRANCH" "$SEALED_MARK" \
    "$DAILY_CRON_TAG" 2>&1)" || { bad "dashboard" "could not read the node state: ${rows##*$'\n'}"; return 4; }
  local ts_row
  ts_row="$(tailscale_rows row)"
  if [[ -n $ts_row ]]; then
    rows="$(printf '%s\n' "$rows" | awk -v row="$ts_row" '{ print } $2 == "services" { print row }' FS='\t')"
  fi
  local first_warn="" first_fail=""
  while IFS=$'\t' read -r status label detail fix; do
    [[ -n $label ]] || continue
    line "$status" "$label" "$detail"
    case $status in
      fail) worst=fail; [[ -n $first_fail || -z $fix ]] || first_fail=$fix ;;
      warn) [[ $worst == fail ]] || worst=warn; [[ -n $first_warn || -z $fix ]] || first_warn=$fix ;;
    esac
  done <<<"$rows"
  next="$(cmd "${first_fail:-$first_warn}")"
  if [[ $worst == ok ]]; then
    printf '  %s→ all good%s\n' "$C_OK" "$C_OFF"
    return 0
  fi
  if [[ -n $next ]]; then
    printf '  %s→ next:%s %s\n' "$C_B" "$C_OFF" "$next"
  fi
  if [[ $worst == fail ]] || ((strict)); then return 4; fi
  return 0
}

# ----------------------------------------------------------------- rf up ---
DRY_RUN=0; FORCE_ANCHOR=0; NO_ANCHOR=0; NO_SYNC=0; HEAL=0; FULL=0; FORCE=0
VERBOSE=0; QUIET=0
declare -a RESTARTS=() ORIG_ARGS=()
declare -a STEP_NAMES=() STEP_STATUS=() STEP_DETAIL=() STEP_SECS=()
DAILY_RC=""
UP_LOCK_FD=""
UP_T0=$SECONDS

# Records a step's outcome and prints it as the step's result line.
record_step() {
  local secs=${4:-0} shown=$3
  STEP_NAMES+=("$1"); STEP_STATUS+=("$2"); STEP_DETAIL+=("$3"); STEP_SECS+=("$secs")
  ((secs < 2)) || shown="$shown $C_DIM($(human_secs "$secs"))$C_OFF"
  line "$2" "$1" "$shown"
}

step_title() {
  printf '%s▸ %s%s %s%s%s\n' "$C_B" "$1" "$C_OFF" "$C_DIM" "$2" "$C_OFF"
}

# Shows what needs a look while a tool runs: its warnings and failures (every line
# with --verbose). Every line goes to the log and to $STEP_OUT for the summary.
show_tool_output() {
  local text
  : >"$STEP_OUT"
  while IFS= read -r text || [[ -n $text ]]; do
    printf '%s\n' "$text" >>"$STEP_OUT"
    printf '%s\n' "$text" >>"$UP_LOG" 2>/dev/null || true
    if ((VERBOSE)); then
      printf '    %s\n' "$text"
    elif [[ $text == *▲* || $text == *✖* || $text == *'[WARN]'* || $text == *'[FAIL]'* ]]; then
      text="${text#"${text%%[![:space:]]*}"}"
      printf '    %s%s%s\n' "$C_DIM" "$text" "$C_OFF"
    fi
  done
}

run_tool() {
  printf '\n%s $ %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$UP_LOG" 2>/dev/null || true
  local rc=0
  "$@" </dev/null 2>&1 | show_tool_output || rc=$?
  printf '%s exit %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$rc" >>"$UP_LOG" 2>/dev/null || true
  return "$rc"
}

# The text after a tool's status label, e.g. `  ● Update   a → b` → `a → b`.
# Alternation, not a bracket expression: the marks are multibyte, and a C locale
# would match them byte by byte.
tool_field() {
  sed -n -E "s/^ *(●|▲|✖|○) +$1 +//p" "$STEP_OUT" | tail -n 1
}
# The tool's last failure line, else its last warning, without the mark and padding.
tool_problem() {
  { grep -E '✖' "$STEP_OUT" || grep -E '▲' "$STEP_OUT" || true; } | tail -n 1 \
    | sed -E 's/^ *(✖|▲) *//; s/  +/ /g'
}
# Why a tool failed: its last failure line, else its last line of output (a shell
# error such as "pkg: command not found" has no mark), and the exit code.
tool_failure() {
  local why
  why="$({ grep -E '✖' "$STEP_OUT" || true; } | tail -n 1 | sed -E 's/^ *✖ *//; s/  +/ /g')"
  [[ -n $why ]] || why="$({ grep -v '^[[:space:]]*$' "$STEP_OUT" || true; } | tail -n 1 | sed -E 's/^ +//; s/  +/ /g')"
  printf '%s (exit %s)' "${why:-no output}" "$1"
}

self_digest() { cksum <"$SELF" 2>/dev/null || true; }

step_sync() {
  if [[ -n ${RF_UP_RESUMED:-} ]]; then
    # The rf that ran the sync updated this file and handed the rest of the run over.
    local st detail secs
    IFS=$'\t' read -r st detail secs <<<"$RF_UP_RESUMED"
    unset RF_UP_RESUMED
    step_title "1 sync" "update from GitHub main"
    record_step sync "${st:-info}" "${detail:-done by the previous rf} (rf updated itself)" "${secs:-0}"
    return 0
  fi
  if ((NO_SYNC)); then
    record_step sync skip "skipped (--no-sync)"
    return 0
  fi
  step_title "1 sync" "update from GitHub main"
  local -a args=() ; local rc=0 t0=$SECONDS before status detail
  ((DRY_RUN)) && args+=(--dry-run)
  ((FORCE)) && args+=(--force)
  local svc
  for svc in ${RESTARTS[@]+"${RESTARTS[@]}"}; do args+=(--restart "$svc"); done
  before="$(self_digest)"
  run_tool "$BASH" "$TERMUX_DIR/rf-sync.sh" ${args[@]+"${args[@]}"} || rc=$?
  case $rc in
    0)
      status=ok
      detail="$(tool_field Update)"
      if ((DRY_RUN)); then
        local incoming
        incoming="$(tool_field Incoming)"
        detail="${incoming:+$incoming to pull; }nothing changed (dry run)"
        [[ -n $incoming ]] || detail="already up to date (dry run)"
      fi
      if grep -q 'rf-pinnacle.sh changed' "$STEP_OUT"; then
        status=warn; detail="$detail; rf-pinnacle.sh changed: $(cmd 'rf up --heal') applies it"
      fi ;;
    2) status=fail; detail="your local edits conflict with the update; rolled back, nothing lost" ;;
    3) status=fail; detail="local history diverged from GitHub; nothing changed" ;;
    4) status=fail; detail="updated, but verification needs attention: $(tool_problem)" ;;
    *) status=fail; detail="$(tool_failure "$rc")" ;;
  esac
  record_step sync "$status" "${detail:-done}" "$((SECONDS - t0))"
  # rf itself changed: let the new version run the rest, so a fix to rf applies now.
  if ((rc == 0 && !DRY_RUN)) && [[ $before != "$(self_digest)" && -f $SELF ]]; then
    note "rf" "updated itself; the new version runs the remaining steps"
    export RF_UP_RESUMED="$status"$'\t'"${detail:-done}"$'\t'"$((SECONDS - t0))"
    [[ -z $UP_LOCK_FD ]] || exec {UP_LOCK_FD}>&-
    exec "$BASH" "$SELF" up --no-sync ${ORIG_ARGS[@]+"${ORIG_ARGS[@]}"}
  fi
}

step_heal() {
  if ((!HEAL)); then
    record_step heal skip "not requested (--heal repairs and supervises the service stack)"
    return 0
  fi
  step_title "2 heal" "repair and supervise the service stack"
  local -a args=(install); local rc=0 t0=$SECONDS
  ((DRY_RUN)) && args+=(--dry-run)
  run_tool "$BASH" "$TERMUX_DIR/rf-pinnacle.sh" "${args[@]}" || rc=$?
  if ((rc == 0)); then
    if ((DRY_RUN)); then record_step heal ok "changes shown, none made (dry run)" "$((SECONDS - t0))"
    else record_step heal ok "stack repaired and supervised" "$((SECONDS - t0))"; fi
  else
    record_step heal fail "$(tool_failure "$rc")" "$((SECONDS - t0))"
  fi
}

# The last daily run: result, age in seconds, anchor and message, tab-separated.
read -r -d '' PY_LAST_DAILY <<'PY' || true
import json, sys, time
from datetime import datetime
try:
    d = json.load(open(sys.argv[1], encoding='utf-8'))
    age = int(time.time() - datetime.fromisoformat(d['finished_at'].replace('Z', '+00:00')).timestamp())
except Exception:
    sys.exit(0)
fields = (d.get('result') or '', str(max(age, 0)), str(d.get('anchor_seq') or ''), d.get('message') or '')
print('\t'.join(' '.join(f.split()) for f in fields))
PY

step_anchor() {
  local last="" result="" age="" seq="" message="" due=1 why="" t0=$SECONDS rc=0
  if have "$PYTHON" && [[ -f $RF_DAILY_HOME/last-run.json ]]; then
    last="$(py -c "$PY_LAST_DAILY" "$RF_DAILY_HOME/last-run.json" 2>/dev/null || true)"
  fi
  if [[ -n $last ]]; then
    IFS=$'\t' read -r result age seq message <<<"$last"
  fi
  local limit=$((RF_UP_ANCHOR_HOURS * 3600))
  if [[ -z $result ]]; then why="no daily run yet"
  elif [[ $result != ok ]]; then why="the last daily run ended '$result'"
  elif ((age > limit)); then why="the last anchor is $((age / 3600))h old"
  else
    due=0
    if ((age < 3600)); then why="anchor #${seq:-?} published $((age / 60))m ago"
    else why="anchor #${seq:-?} published $((age / 3600))h ago"; fi
  fi
  if ((FORCE_ANCHOR)); then due=1; why="--anchor"; fi
  if ((NO_ANCHOR)); then due=0; why="skipped (--no-anchor)"; fi

  if ((due && !DRY_RUN)); then
    step_title "3 anchor" "attest, anchor, pin, prove, time-stamp, publish ($why)"
    run_tool "$BASH" "$TERMUX_DIR/rf-daily.sh" run || rc=$?
    DAILY_RC=$rc
    last="$(py -c "$PY_LAST_DAILY" "$RF_DAILY_HOME/last-run.json" 2>/dev/null || true)"
    IFS=$'\t' read -r result age seq message <<<"$last"
    case $rc in
      0) record_step anchor ok "${message:-anchor published}" "$((SECONDS - t0))" ;;
      4) record_step anchor warn "${message:-needs attention}" "$((SECONDS - t0))" ;;
      5) record_step anchor warn "${message:-anchored and pinned on the phone, not pushed}; the next run pushes it" "$((SECONDS - t0))" ;;
      *) record_step anchor fail "${message:-$(tool_failure "$rc")}" "$((SECONDS - t0))" ;;
    esac
    return 0
  fi

  if ((DRY_RUN && due)); then
    record_step anchor skip "would anchor and publish: $why (dry run)"
  elif ((NO_ANCHOR)); then
    record_step anchor skip "$why"
  else
    record_step anchor skip "not due: $why (--anchor forces one)"
  fi
  # No anchor this time: check the node read-only instead, so rf up always verifies.
  step_title "3 attest" "check the node and the ledger against its pins (read-only)"
  rc=0; t0=$SECONDS
  run_tool "$BASH" "$TERMUX_DIR/rf-attest.sh" || rc=$?
  local summary
  summary="$(sed -n 's/^── \(.* skip\) ──$/\1/p' "$STEP_OUT" | tail -n 1)"
  case $rc in
    0)
      if grep -q '▲' "$STEP_OUT"; then record_step attest warn "${summary:-done}" "$((SECONDS - t0))"
      else record_step attest ok "${summary:-every check passed}" "$((SECONDS - t0))"; fi ;;
    4) record_step attest fail "${summary:-a check failed}: $(tool_problem)" "$((SECONDS - t0))" ;;
    *) record_step attest fail "$(tool_failure "$rc")" "$((SECONDS - t0))" ;;
  esac
}

step_check() {
  if ((!FULL)); then
    record_step check skip "not requested (--full runs the public buyer check)"
    return 0
  fi
  step_title "4 check" "the published record, as anyone outside checks it"
  if ((DRY_RUN)); then
    record_step check skip "would run: python tools/rf_buyer_check.py --skip-demo --max-age-hours 30 (dry run)"
    return 0
  fi
  local rc=0 t0=$SECONDS verdict
  run_tool "$PYTHON" "$CODE_DIR/tools/rf_buyer_check.py" --repo "$RF_REPO_DIR" --branch "$RF_DAILY_BRANCH" \
    --skip-demo --max-age-hours 30 || rc=$?
  verdict="$({ grep -E '^[A-Z][A-Z ]*: ' "$STEP_OUT" || true; } | tail -n 1)"
  case $rc in
    0) record_step check ok "${verdict:-VERIFIED}" "$((SECONDS - t0))" ;;
    1) record_step check fail "${verdict:-the published record did not verify}" "$((SECONDS - t0))" ;;
    *) record_step check fail "could not run: $(tool_failure "$rc")" "$((SECONDS - t0))" ;;
  esac
}

read -r -d '' PY_UP_STATUS <<'PY' || true
import json, os, sys
path, version, finished, rc, result, seconds = sys.argv[1:7]
names, statuses, details, secs = (a.split('\x1f') if a else [] for a in sys.argv[7:11])
data = {'schema': 'rf.up-run.v1', 'version': version, 'finished_at': finished, 'exit_code': int(rc),
        'result': result, 'seconds': int(seconds),
        'steps': [{'name': n, 'status': s, 'detail': d, 'seconds': int(t or 0)}
                  for n, s, d, t in zip(names, statuses, details, secs)]}
tmp = path + '.tmp'
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, 'w', encoding='utf-8') as handle:
    json.dump(data, handle, indent=2, sort_keys=True)
    handle.write('\n')
os.replace(tmp, path)
PY

# The verdict of the run: 5 when the day's anchor is on the phone but not on GitHub,
# 4 when any step needs attention, otherwise 0. A real run is saved for the dashboard.
up_summary() {
  local rc=0 i result color=$C_OK elapsed=$((SECONDS - UP_T0))
  for i in "${!STEP_STATUS[@]}"; do
    [[ ${STEP_STATUS[$i]} != fail && ${STEP_STATUS[$i]} != warn ]] || rc=4
  done
  [[ $DAILY_RC != 5 ]] || rc=5
  case $rc in 0) result=ok ;; 5) result=not_pushed ;; *) result=attention ;; esac
  ((rc == 0)) || color=$C_WARN
  printf '%s── rf up: %s%s%s in %s%s ──%s\n' "$C_B" "$color" "$result" "$C_OFF$C_B" "$(human_secs "$elapsed")" \
    "$( ((DRY_RUN)) && printf ' (dry run)')" "$C_OFF"
  printf '%s rf up done: %s (exit %s, %ss)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$result" "$rc" "$elapsed" >>"$UP_LOG"
  if ((!DRY_RUN)); then
    local IFS=$'\x1f'
    py -c "$PY_UP_STATUS" "$UP_STATUS" "$RF_CLI_VERSION" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      "$rc" "$result" "$elapsed" "${STEP_NAMES[*]}" "${STEP_STATUS[*]}" \
      "${STEP_DETAIL[*]}" "${STEP_SECS[*]}" 2>>"$UP_LOG" || true
  fi
  return "$rc"
}

cmd_up() {
  ORIG_ARGS=("$@")
  while (($#)); do
    case "$1" in
      --dry-run|-n) DRY_RUN=1 ;;
      --anchor) FORCE_ANCHOR=1 ;;
      --no-anchor) NO_ANCHOR=1 ;;
      --no-sync) NO_SYNC=1 ;;
      --heal) HEAL=1 ;;
      --full) FULL=1 ;;
      --force) FORCE=1 ;;
      --verbose|-v) VERBOSE=1 ;;
      --quiet|-q) QUIET=1 ;;
      --restart)
        [[ $# -ge 2 && $2 =~ ^[A-Za-z0-9._-]+$ && $2 != . && $2 != .. ]] \
          || die "--restart needs a runit service name"
        RESTARTS+=("$2"); shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "rf up: unknown option: $1 (see $(cmd 'rf help'))" ;;
    esac
    shift
  done
  ((FORCE_ANCHOR && NO_ANCHOR)) && die "--anchor and --no-anchor contradict each other"
  [[ $RF_UP_ANCHOR_HOURS =~ ^[0-9]{1,4}$ ]] || die "RF_UP_ANCHOR_HOURS must be a whole number of hours"
  need_python
  have git || die "git is not installed (pkg install git)"
  UP_T0=$SECONDS
  mkdir -p -- "$RF_CLI_HOME"
  rotate_log "$UP_LOG"
  if have flock; then
    exec {UP_LOCK_FD}>"$RF_CLI_HOME/up.lock"
    flock -n "$UP_LOCK_FD" || die "another rf up is running"
  fi
  printf '%s── rf up ──%s %s · rf %s%s\n' "$C_B" "$C_OFF" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')" \
    "$RF_CLI_VERSION" "$( ((DRY_RUN)) && printf ' · dry run: nothing is changed')"
  printf '%s rf up %s (rf %s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${ORIG_ARGS[*]}" "$RF_CLI_VERSION" >>"$UP_LOG"

  step_sync
  step_heal
  step_anchor
  step_check
  local rc=0
  up_summary || rc=$?
  if ((!QUIET)); then
    printf '\n'
    dashboard 0 || true
  fi
  exit "$rc"
}

# ---------------------------------------------------------------- doctor ---
read -r -d '' PY_DOCTOR <<'PY' || true
import importlib.metadata as md, os, re, sys
lock = sys.argv[1]
home = os.environ.get('HOME', '')
shown_lock = '~/' + lock[len(home) + 1:] if home and lock.startswith(home + '/') else lock


def out(status, label, detail, fix=''):
    print('\t'.join((status, label, ' '.join(str(detail).split()), fix)), flush=True)


v = sys.version_info
if v < (3, 12):
    out('fail', 'python', f'{v.major}.{v.minor}: RightsFrames needs 3.12 or later', 'pkg upgrade python')
else:
    out('ok', 'python', f'{v.major}.{v.minor}.{v.micro}')

def norm(name):
    return re.sub(r'[-_.]+', '-', name).lower()

wanted = {}
with open(lock, encoding='utf-8') as handle:
    for raw in handle:
        m = re.match(r'^([A-Za-z0-9][A-Za-z0-9_.-]*)==([^\s;\\]+)\s*(;)?', raw)
        if m and not m.group(3):
            wanted[norm(m.group(1))] = m.group(2)
missing, other = [], []
for name, version in sorted(wanted.items()):
    try:
        have = md.version(name)
    except md.PackageNotFoundError:
        missing.append(name)
        continue
    if have != version:
        other.append(f'{name} {have} (locked {version})')
fix = f'python -m pip install --require-hashes -r {shown_lock}'
if missing:
    out('fail', 'packages', f'not installed: {", ".join(missing)}', fix)
elif other:
    out('warn', 'packages', f'differ from the lock: {", ".join(other[:3])}'
        f'{f" and {len(other) - 3} more" if len(other) > 3 else ""} (installing the lock also'
        ' changes them for every other app on this Python)', fix)
else:
    out('ok', 'packages', f'all {len(wanted)} match core/requirements.txt')

try:
    import cryptography
    from cryptography.hazmat.primitives.asymmetric import mldsa
    mldsa.MLDSA87PrivateKey.generate()
    out('ok', 'pq-crypto', f'cryptography {cryptography.__version__}: ML-DSA-65 and ML-DSA-87 available')
except ImportError as exc:
    out('fail' if 'cryptography' in str(exc) and 'mldsa' not in str(exc) else 'warn', 'pq-crypto',
        f'no ML-DSA in this cryptography build ({exc}); anchors would be Ed25519 only', fix)
except Exception as exc:
    out('warn', 'pq-crypto', f'ML-DSA-87 unavailable: {type(exc).__name__}', fix)
PY

cmd_doctor() {
  local strict=0
  while (($#)); do
    case "$1" in
      --strict) strict=1 ;;
      -h|--help) usage; exit 0 ;;
      *) die "rf doctor: unknown option: $1" ;;
    esac
    shift
  done
  local -a rows=()
  add() { rows+=("$1"$'\t'"$2"$'\t'"$3"$'\t'"${4:-}"); }
  printf '%s── rf doctor ──%s %s\n' "$C_B" "$C_OFF" "$(date -u '+%Y-%m-%d %H:%M UTC')"

  # Tools
  add ok bash "$BASH_VERSION"
  if have git; then add ok git "$(git --version | cut -d' ' -f3)"; else add fail git "not installed" "pkg install git"; fi
  if have "$PYTHON"; then
    local pyrow
    while IFS= read -r pyrow; do [[ $pyrow != *$'\t'* ]] || rows+=("$pyrow"); done \
      < <(py -c "$PY_DOCTOR" "$CODE_DIR/core/requirements.txt" 2>&1 || true)
  else
    add fail python "$PYTHON not found" "pkg install python"
  fi
  if have flock; then add ok flock "present (rf-sync needs it)"; else add fail flock "missing: rf-sync cannot run" "pkg install util-linux"; fi
  if have crontab; then
    if pgrep -x '(.*/)?crond' >/dev/null 2>&1; then add ok cron "crontab present, crond running"
    else add warn cron "crond is not running: the daily run will not fire" "sv-enable crond"; fi
  else
    add warn cron "no crontab: the daily run cannot be scheduled" "pkg install cronie termux-services"
  fi
  if have sv; then add ok runit "termux-services present"; else add info runit "termux-services not installed (needed by rf pinnacle and rf sync --restart)" "pkg install termux-services"; fi
  if have termux-battery-status; then
    if timeout 10 termux-battery-status >/dev/null 2>&1; then add ok termux-api "responding"
    else add warn termux-api "installed but not responding: is the Termux:API app installed?" "install the Termux:API app"; fi
  else
    add info termux-api "not installed (battery checks and failure notifications)" "pkg install termux-api"
  fi

  local ts_row
  while IFS= read -r ts_row; do [[ $ts_row != *$'\t'* ]] || rows+=("$ts_row"); done < <(tailscale_rows row)

  # Checkout
  if g rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    local url normalized
    url="$(g config --get remote.origin.url 2>/dev/null || true)"
    normalized="$(printf '%s' "$url" | tr '[:upper:]' '[:lower:]' | sed -E 's#^(https?://|ssh://)?([^/@]*@)?##; s#^github\.com[:/]#github.com/#; s#\.git$##; s#/+$##')"
    if [[ $url =~ ^https?://[^/]*@ ]]; then
      add fail origin "the origin URL embeds a credential" "git -C $(tilde "$RF_REPO_DIR") remote set-url origin https://github.com/$EXPECTED_REPO.git"
    elif [[ $normalized == "github.com/${EXPECTED_REPO,,}" ]]; then
      add ok origin "github.com/$EXPECTED_REPO"
    else
      add fail origin "origin is '${url:-none}'" "git -C $(tilde "$RF_REPO_DIR") remote set-url origin https://github.com/$EXPECTED_REPO.git"
    fi
  else
    add fail checkout "$(tilde "$RF_REPO_DIR") is not a git checkout" "git clone https://github.com/$EXPECTED_REPO.git ~/RightsFrames-Termux"
  fi

  # Data and keys
  if [[ -f $RF_DATA_DIR/ledger.db ]]; then
    local mode
    mode="$(stat -c %a -- "$RF_DATA_DIR" 2>/dev/null || printf '?')"
    if [[ $mode == 700 ]]; then add ok data "$(tilde "$RF_DATA_DIR") (owner-only)"
    else add warn data "$(tilde "$RF_DATA_DIR") is mode $mode, not 700" "chmod 700 $(tilde "$RF_DATA_DIR")"; fi
    case $RF_DATA_DIR in
      /sdcard/*|/storage/*|"$HOME"/storage/*) add fail data "on Android shared storage, readable by other apps" "move it under ~ and set RF_DATA_DIR" ;;
    esac
    local key first plain=0 sealed=0
    for key in signing_key.pem signing_key_mldsa65.pem signing_key_mldsa87.pem signing_key_slhdsa.pem; do
      [[ -f $RF_DATA_DIR/$key ]] || continue
      first="$(head -n 1 -- "$RF_DATA_DIR/$key" 2>/dev/null || true)"
      if [[ $first == "$SEALED_MARK" ]]; then sealed=$((sealed + 1)); else plain=$((plain + 1)); fi
    done
    if ((plain)); then add warn keys "$plain signing key(s) in plaintext" "rf seal"
    elif ((sealed)); then add ok keys "$sealed signing key(s) sealed at rest"
    else add info keys "no signing key files (external signer, or no anchor yet)"; fi
  else
    add fail data "no ledger at $(tilde "$RF_DATA_DIR")/ledger.db" "set RF_DATA_DIR, or create the node's ledger"
  fi
  case ${RF_REQUIRE_SEALED_KEYS,,} in
    1|true|yes|on)
      if [[ -n ${RF_KEY_PASSPHRASE_FILE:-} ]]; then
        if [[ ! -r $RF_KEY_PASSPHRASE_FILE ]]; then
          add fail passphrase "$(tilde "$RF_KEY_PASSPHRASE_FILE") is not readable" "create it (owner-only, 16+ characters)"
        else
          local pmode; pmode="$(stat -c %a -- "$RF_KEY_PASSPHRASE_FILE" 2>/dev/null || printf '?')"
          if [[ $pmode == 600 || $pmode == 400 ]]; then add ok passphrase "$(tilde "$RF_KEY_PASSPHRASE_FILE") (owner-only)"
          else add warn passphrase "$(tilde "$RF_KEY_PASSPHRASE_FILE") is mode $pmode" "chmod 600 $(tilde "$RF_KEY_PASSPHRASE_FILE")"; fi
        fi
      elif [[ -z ${RF_KEY_PASSPHRASE:-} ]]; then
        add fail passphrase "sealed keys are required but no passphrase file is set" "create ~/.rightsframes/secrets/rf_key_passphrase (chmod 600)"
      fi ;;
    *) add warn passphrase "RF_REQUIRE_SEALED_KEYS is off: plaintext keys are accepted" "export RF_REQUIRE_SEALED_KEYS=1" ;;
  esac
  if [[ -s $RF_PINS_FILE ]]; then add ok pins "$(tilde "$RF_PINS_FILE") ($(grep -c . "$RF_PINS_FILE") pin(s))"
  else add warn pins "no pins file at $(tilde "$RF_PINS_FILE")" "rf up --anchor"; fi

  # Commands and schedule
  local dir name="" tool missing=() taken
  dir="$(link_dir)"
  for tool in rf rfn rf-node; do
    if [[ $(readlink -f -- "$dir/$tool" 2>/dev/null || true) == "$SELF" ]]; then name=$tool; break; fi
  done
  [[ -n $name ]] || missing+=(rf)
  for tool in rf-sync rf-attest rf-daily; do
    [[ $(readlink -f -- "$dir/$tool" 2>/dev/null || true) == "$TERMUX_DIR/$tool.sh" ]] || missing+=("$tool")
  done
  if ((${#missing[@]} == 0)); then add ok commands "$name, rf-sync, rf-attest, rf-daily in $(tilde "$dir")"
  else add warn commands "not installed: ${missing[*]}" "rf install"; fi
  if [[ -n $name && $name != rf ]]; then
    taken="$(name_taken_by rf "$SELF")"
    add info name "rf is taken by ${taken:-another command} on this phone, so this command is $name"
  fi
  local jobs daily
  jobs="$( (crontab -l 2>/dev/null || true) | grep -v '^[[:space:]]*#' || true)"  # one commented out never runs
  daily="$(grep -- "$DAILY_CRON_TAG\$" <<<"$jobs" || true)"
  if [[ -z $daily ]]; then add warn schedule "the daily run is not scheduled" "rf install"
  elif [[ $jobs == *"$DAILY_CRON_TAG catch-up"* ]]; then add ok schedule "daily run in crontab; a night the phone sleeps through is made up"
  elif [[ $daily =~ ^[0-9]+\ [0-9]+(\ \*){3}\  ]]; then add warn schedule "daily run in crontab, but a night the phone sleeps through is lost" "rf install"
  else add ok schedule "daily run in crontab"; fi
  # Android's own alarm, which rf-daily sets: once Android has stopped Termux, there is no cron.
  local unrung
  unrung="$(cat -- "$RF_DAILY_HOME/unrung" 2>/dev/null || true)"
  if [[ -z $daily ]]; then :
  elif [[ -e $RF_DAILY_HOME/no-alarm ]]; then add info alarm "Android's own is off, as you chose"
  elif ! have termux-job-scheduler; then add info alarm "after a restart of the phone, or once Android has stopped Termux, nothing runs until you open it" "install the app Termux:API, then: pkg install termux-api"
  elif [[ ! -e $RF_DAILY_HOME/wake ]]; then add warn alarm "Android itself does not wake the daily run yet" "rf install"
  elif [[ $unrung =~ ^[1-9][0-9]{2,5}$ ]]; then add warn alarm "Android's own has not rung for two days" "Android's settings, Apps, Termux:API, Battery, Unrestricted"
  else add ok alarm "Android itself wakes the daily run, also after a restart of the phone"; fi
  if [[ -s $RF_BACKUP_HOME/targets ]]; then add ok backup "goes to $(paste -sd ' ' -- "$RF_BACKUP_HOME/targets")"
  else add info backup "none set up: if this phone is lost, its record ends (README, rf backup)" "rf backup --install gdrive:RightsFrames"; fi

  local row status label detail fix fails=0 warns=0 next=""
  for row in "${rows[@]}"; do
    IFS=$'\t' read -r status label detail fix <<<"$row"
    line "$status" "$label" "$detail"
    if [[ -n $fix && $status != ok ]]; then
      printf '               %sfix:%s %s\n' "$C_DIM" "$C_OFF" "$(cmd "$fix")"
    fi
    case $status in
      fail) fails=$((fails + 1)); [[ -n $next ]] || next=$fix ;;
      warn) warns=$((warns + 1)) ;;
    esac
  done
  printf '\n── %d fail · %d warn ──\n' "$fails" "$warns"
  if ((fails || (strict && warns))); then exit 4; fi
  exit 0
}

# --------------------------------------------------------------- install ---
# What already answers to NAME, other than TARGET: a file in the link directory or
# on PATH, or an alias or function in a shell start-up file. Prints nothing when the
# name is free. A link into termux/ of a RightsFrames checkout (an older clone) is
# this project's own, and free to replace.
name_taken_by() {
  local name=$1 target=$2 dir found rc raw
  dir="$(link_dir)"
  if [[ -e $dir/$name || -L $dir/$name ]]; then
    raw="$(readlink -- "$dir/$name" 2>/dev/null || true)"
    if [[ $(readlink -f -- "$dir/$name" 2>/dev/null || true) == "$target" \
          || $raw == */termux/"$(basename -- "$target")" ]]; then
      return 0
    fi
    printf '%s' "$(tilde "$dir/$name")"
    return 0
  fi
  found="$(type -P -- "$name" 2>/dev/null || true)"
  if [[ -n $found && $(readlink -f -- "$found" 2>/dev/null || true) != "$target" ]]; then
    printf '%s' "$(tilde "$found")"
    return 0
  fi
  for rc in "$HOME/.bashrc" "$HOME/.bash_aliases" "$HOME/.bash_profile" "$HOME/.profile" \
            "$HOME/.zshrc" "$PREFIX/etc/bash.bashrc"; do
    [[ -f $rc ]] || continue
    if grep -qE "^[[:space:]]*(alias[[:space:]]+${name}=|function[[:space:]]+${name}([[:space:](){]|\$)|${name}[[:space:]]*\(\))" -- "$rc"; then
      printf 'an alias or function in %s' "$(tilde "$rc")"
      return 0
    fi
  done
}

cmd_install() {
  local cron=1 wanted="" name="" cand taken
  while (($#)); do
    case "$1" in
      --no-cron) cron=0 ;;
      --name)
        [[ $# -ge 2 && $2 =~ ^[a-z][a-z0-9_-]{0,31}$ ]] || die "--name needs a command name (a-z, 0-9, - and _)"
        wanted=$2; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "rf install: unknown option: $1" ;;
    esac
    shift
  done
  printf '%s── rf install ──%s\n' "$C_B" "$C_OFF"
  local dir
  dir="$(link_dir)"
  mkdir -p -- "$dir"
  # Never replace a command, alias or function that is not this one.
  if [[ -n $wanted ]]; then
    taken="$(name_taken_by "$wanted" "$SELF")"
    [[ -z $taken ]] || die "'$wanted' is taken by $taken; nothing was changed. Choose another --name"
    name=$wanted
  else
    for cand in rf rfn rf-node; do
      taken="$(name_taken_by "$cand" "$SELF")"
      if [[ -z $taken ]]; then name=$cand; break; fi
      warn "$cand" "taken by $taken: left alone"
    done
    [[ -n $name ]] || die "rf, rfn and rf-node are all taken; choose a name with --name"
  fi
  ln -sfn -- "$SELF" "$dir/$name"
  chmod 0700 -- "$SELF"
  RF_NAME=$name
  ok "$name" "$dir/$name -> $SELF (updates with every pull)"
  [[ $name == rf ]] || note "$name" "this command is $name here: $name up, $name doctor, $name tailscale, ..."
  [[ :$PATH: == *":$dir:"* ]] || warn "PATH" "add $dir to PATH"
  local tool rc=0
  for tool in rf-all rf-sync rf-attest; do
    taken="$(name_taken_by "$tool" "$TERMUX_DIR/$tool.sh")"
    if [[ -n $taken ]]; then warn "$tool" "taken by $taken: left alone"; continue; fi
    rc=0
    "$BASH" "$TERMUX_DIR/$tool.sh" --install >/dev/null 2>&1 || rc=$?
    if ((rc == 0)); then ok "$tool" "$dir/$tool"; else bad "$tool" "--install failed (exit $rc)"; fi
  done
  rc=0
  if ((!cron)); then
    note "rf-daily" "not scheduled (--no-cron)"
  elif taken="$(name_taken_by rf-daily "$TERMUX_DIR/rf-daily.sh")" && [[ -n $taken ]]; then
    warn "rf-daily" "taken by $taken: left alone, so the daily run was not scheduled"
  else
    printf '  %s○ rf-daily   scheduling the daily run…%s\n' "$C_DIM" "$C_OFF"
    "$BASH" "$TERMUX_DIR/rf-daily.sh" --install 2>&1 | sed 's/^/  /' || rc=$?
    ((rc == 0)) || bad "rf-daily" "--install failed (exit $rc)"
  fi
  local completions="$PREFIX/share/bash-completion/completions"
  if [[ -d $completions && -w $completions ]]; then
    cmd_completion "$name" >"$completions/$name"
    ok "completion" "$completions/$name (new shells complete $name <TAB>)"
  else
    note "completion" "add to ~/.bashrc: source <($name completion)"
  fi
  printf '\n  next: %s%s doctor%s, then %s%s up%s\n' "$C_B" "$name" "$C_OFF" "$C_B" "$name" "$C_OFF"
  ((rc == 0)) || exit 1
}

cmd_completion() {
  local name=${1:-$RF_NAME}
  [[ $name =~ ^[A-Za-z0-9._-]+$ ]] || name=rf
  sed "s/@NAME@/$name/" <<'COMPLETION'
# bash completion for @NAME@ (RightsFrames node)
_rf() {
  local cur=${COMP_WORDS[COMP_CWORD]} cmd=${COMP_WORDS[1]:-}
  if ((COMP_CWORD == 1)); then
    COMPREPLY=($(compgen -W "status up all doctor install tailscale sync attest daily pinnacle reclaim backup verify receipt proof evidence demo check rotate kit oversight seal witness repair pin logs completion version help" -- "$cur"))
    return
  fi
  case $cmd in
    up) COMPREPLY=($(compgen -W "--dry-run --anchor --no-anchor --no-sync --heal --full --force --restart --verbose --quiet" -- "$cur")) ;;
    all) COMPREPLY=($(compgen -W "--no-packages --install --help" -- "$cur")) ;;
    logs) COMPREPLY=($(compgen -W "up sync daily attest pinnacle" -- "$cur")) ;;
    doctor|status) COMPREPLY=($(compgen -W "--strict" -- "$cur")) ;;
    install) COMPREPLY=($(compgen -W "--no-cron --name" -- "$cur")) ;;
    tailscale) COMPREPLY=($(compgen -W "status renew" -- "$cur")) ;;
    sync) COMPREPLY=($(compgen -W "status --dry-run --force --restart --install" -- "$cur")) ;;
    attest) COMPREPLY=($(compgen -W "--json --strict --record" -- "$cur")) ;;
    daily) COMPREPLY=($(compgen -W "run anchor catch-up status" -- "$cur")) ;;
    pinnacle) COMPREPLY=($(compgen -W "install diagnose status pause resume uninstall --dry-run" -- "$cur")) ;;
    reclaim) COMPREPLY=($(compgen -W "--apply --yes --git --dupes --big --help" -- "$cur")) ;;
    backup) COMPREPLY=($(compgen -W "run status drill restore catch-up --install" -- "$cur")) ;;
    rotate) COMPREPLY=($(compgen -W "status prepare rotate upgrade check-kit replace-lost-kit" -- "$cur")) ;;
    kit) COMPREPLY=($(compgen -W "status send take rotate passphrase rekey" -- "$cur")) ;;
    oversight) COMPREPLY=($(compgen -W "run verify list show close" -- "$cur")) ;;
    witness) COMPREPLY=($(compgen -W "init show request add-witness remove-witness quorum submit" -- "$cur")) ;;
    verify) COMPREPLY=($(compgen -f -- "$cur")) ;;
  esac
}
complete -F _rf @NAME@
COMPLETION
}

# ------------------------------------------------------------- tailscale ---
# Tailscale's state as tailscaled itself reports it: `tailscale status --json` on the
# socket the running daemon answers on. A running process alone says nothing about
# whether the node is still logged in: an expired node key leaves tailscaled up and
# the tailnet unreachable. Rows: status, label, detail, fix (the report adds detail).
read -r -d '' PY_TAILSCALE <<'PY' || true
import json, re, subprocess, sys, time
from datetime import datetime, timezone
mode, cli, socket, pids = sys.argv[1:5]
now = time.time()


def out(status, label, detail, fix=''):
    print('\t'.join((status, label, ' '.join(str(detail).split()), fix)), flush=True)


def ask(with_socket):
    argv = [cli] + (['--socket', socket] if with_socket and socket else []) + ['status', '--json']
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, type(exc).__name__
    if proc.returncode != 0:
        lines = (proc.stderr or proc.stdout).strip().splitlines()
        return None, lines[-1] if lines else f'exit {proc.returncode}'
    try:
        return json.loads(proc.stdout), ''
    except ValueError:
        return None, 'unreadable status'


def until(seconds):
    if seconds < 2 * 3600:
        return f'{max(int(seconds // 60), 0)}m'
    if seconds < 2 * 86400:
        return f'{int(seconds // 3600)}h'
    return f'{int(seconds // 86400)}d'


if not cli and not pids:
    out('info', 'tailscale', 'not installed', '')
    sys.exit(0)
if not cli:
    out('warn', 'tailscale', f'tailscaled runs (pid {pids}) but the tailscale command is not on PATH',
        'pkg install tailscale')
    sys.exit(0)
where = socket or 'the default socket'
data, err = ask(True)
wrapped = False
if data is None and socket and 'provided multiple times' in err:
    # The tailscale on PATH is a wrapper that passes --socket itself.
    wrapped = True
    data, err = ask(False)
if data is None:
    if pids:
        out('fail', 'tailscale', f'tailscaled runs (pid {pids}) but does not answer on {where}: {err}',
            'rf tailscale')
    else:
        out('warn', 'tailscale', f'tailscaled is not running ({err})', 'rf tailscale')
    sys.exit(0)

state = data.get('BackendState') or 'unknown'
me = data.get('Self') or {}
host = me.get('HostName') or (me.get('DNSName') or '').split('.')[0] or 'this node'
ips = me.get('TailscaleIPs') or []
name = f'{host} {ips[0]}' if ips else host
expiry = None
if me.get('KeyExpiry'):
    try:
        expiry = datetime.fromisoformat(me['KeyExpiry'].replace('Z', '+00:00')).timestamp()
    except ValueError:
        expiry = None
expired = bool(me.get('Expired')) or (expiry is not None and expiry <= now)
renew = 'rf tailscale renew'

if expired or state == 'NeedsLogin':
    why = 'the node key has expired' if expired else 'logged out (the node key expired or was revoked)'
    out('fail', 'tailscale', f'tailscaled runs, but {why}: the tailnet is unreachable', renew)
elif state == 'NeedsMachineAuth':
    out('warn', 'tailscale', 'waiting for approval in the Tailscale admin console', '')
elif state == 'Stopped':
    out('warn', 'tailscale', 'stopped (tailscale down)', 'tailscale' + (f' --socket {socket}' if socket else '') + ' up')
elif state != 'Running':
    out('warn', 'tailscale', f'state {state}', 'rf tailscale')
elif expiry is None:
    out('ok', 'tailscale', f'running as {name}; key expiry disabled')
else:
    left = expiry - now
    when = datetime.fromtimestamp(expiry, timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    text = f'running as {name}; node key expires in {until(left)} ({when})'
    if left < 86400:
        out('fail', 'tailscale', text, renew)
    elif left < 14 * 86400:
        out('warn', 'tailscale', text, renew)
    else:
        out('ok', 'tailscale', text)

if mode != 'report':
    sys.exit(0)
out('info', 'daemon', f'tailscaled pid {pids or "not found"}; socket {where}')
if wrapped:
    out('ok', 'scripts', f'{cli} passes --socket itself, so scripts that call it reach tailscaled')
elif socket:
    plain, plain_err = ask(False)
    if plain is None:
        tried = re.search(r'dial unix (\S+?):', plain_err)
        out('warn', 'scripts', 'plain `tailscale status` cannot reach tailscaled'
            + (f' (it tries {tried.group(1)})' if tried else '')
            + ', so a script that runs it reports Tailscale down. A wrapper or alias that adds'
            ' --socket helps only where it comes first in PATH (a script that puts'
            f' $PREFIX/bin first gets the real tailscale): give scripts --socket {socket}', '')
    else:
        out('ok', 'scripts', 'plain `tailscale status` reaches tailscaled too')
for warning in data.get('Health') or []:
    out('warn', 'health', warning, '')
if expiry is not None:
    out('info', 'expiry', 'for an always-on node, turn key expiry off: Tailscale admin console > Machines > '
        f'{host} > ... > Disable key expiry (login.tailscale.com/admin/machines)', '')
PY

# The running tailscaled's process ids. Newer versions of pgrep name it by the path it was started with.
tailscaled_pids() { { pgrep -x '(.*/)?tailscaled' 2>/dev/null || true; } | tr '\n' ' ' | sed 's/ *$//'; }

# The socket tailscaled answers on: RF_TAILSCALE_SOCKET, else the --socket on the
# running daemon's command line (a userspace tailscaled on Android always has one:
# the CLI's default /var/run path does not exist there), else a socket at Termux's
# or the CLI's default path.
tailscale_socket() {
  if [[ -n ${RF_TAILSCALE_SOCKET:-} ]]; then printf '%s' "$RF_TAILSCALE_SOCKET"; return 0; fi
  local pid arg prev path
  for pid in $(tailscaled_pids); do
    [[ -r /proc/$pid/cmdline ]] || continue
    prev=""
    while IFS= read -r -d '' arg; do
      case $arg in
        --socket=*|-socket=*) printf '%s' "${arg#*=}"; return 0 ;;
      esac
      if [[ $prev == --socket || $prev == -socket ]]; then printf '%s' "$arg"; return 0; fi
      prev=$arg
    done <"/proc/$pid/cmdline"
  done
  for path in "$PREFIX/var/run/tailscale/tailscaled.sock" /var/run/tailscale/tailscaled.sock \
              /run/tailscale/tailscaled.sock; do
    if [[ -S $path ]]; then printf '%s' "$path"; return 0; fi
  done
  return 0
}

tailscale_rows() {
  have "$PYTHON" || return 0
  py -c "$PY_TAILSCALE" "$1" "$(command -v tailscale 2>/dev/null || true)" "$(tailscale_socket)" \
    "$(tailscaled_pids)" 2>/dev/null || true
}

cmd_tailscale() {
  local sub=${1:-status}
  (($#)) && shift
  need_python
  case $sub in
    status)
      printf '%s── rf tailscale ──%s %s\n' "$C_B" "$C_OFF" "$(date -u '+%Y-%m-%d %H:%M UTC')"
      local rows status label detail fix fails=0 next=""
      rows="$(tailscale_rows report)"
      while IFS=$'\t' read -r status label detail fix; do
        [[ -n $label ]] || continue
        line "$status" "$label" "$detail"
        if [[ $status == fail ]]; then fails=$((fails + 1)); fi
        if [[ -z $next && -n $fix && ( $status == fail || $status == warn ) ]]; then next=$fix; fi
      done <<<"$rows"
      [[ -z $next ]] || printf '  %s→ next:%s %s\n' "$C_B" "$C_OFF" "$(cmd "$next")"
      ((fails == 0)) || exit 4 ;;
    renew) tailscale_renew "$@" ;;
    -h|--help) usage ;;
    *) die "usage: $(cmd 'rf tailscale') [status|renew]" ;;
  esac
}

# Renews this node's key: tailscale up --force-reauth on the daemon's socket, with
# the node's other settings kept. Tailscale prints a login link; signing in there
# renews the key. The tailnet can drop while it runs, so never over Tailscale SSH.
tailscale_renew() {
  local cli socket tmp rc=0 suggested
  cli="$(command -v tailscale 2>/dev/null || true)"
  [[ -n $cli ]] || die "the tailscale command is not installed (pkg install tailscale)"
  socket="$(tailscale_socket)"
  local -a ts=("$cli")
  # A tailscale that is a wrapper passing --socket itself refuses a second one.
  local probe=""
  [[ -z $socket ]] || probe="$("$cli" --socket "$socket" version 2>&1 || true)"
  if [[ -n $socket && $probe != *'provided multiple times'* ]]; then ts+=(--socket "$socket"); fi
  printf '%s── rf tailscale renew ──%s socket %s\n' "$C_B" "$C_OFF" "${socket:-default}"
  warn "heads-up" "the tailnet can drop for a moment: do not run this over Tailscale SSH"
  note "how" "Tailscale prints a login link: open it on this phone, sign in, and the key is renewed"
  mkdir -p -- "$RF_CLI_HOME"
  tmp="$(mktemp "$RF_CLI_HOME/tailscale.XXXXXX")"
  "${ts[@]}" up --force-reauth "$@" 2>&1 | tee "$tmp" || rc=$?
  # tailscale up refuses to change one setting without restating the others, and
  # prints the full command that keeps them: run that one, if it is plain flags.
  if ((rc != 0)) && grep -q 'requires mentioning all' "$tmp"; then
    suggested="$(grep -E '^[[:space:]]*tailscale up( |$)' "$tmp" | tail -n 1 | sed -E 's/^[[:space:]]+//')"
    local -a words=()
    read -r -a words <<<"$suggested"
    local word plain=1
    for word in "${words[@]:2}"; do
      [[ $word =~ ^--?[A-Za-z0-9][A-Za-z0-9-]*(=[^[:space:]\"\'\\]*)?$ ]] || plain=0
    done
    if ((${#words[@]} >= 2 && plain)); then
      [[ " ${words[*]} " == *' --force-reauth '* ]] || words+=(--force-reauth)
      note "settings" "keeping this node's settings: ${words[*]}"
      rc=0
      "${ts[@]}" up "${words[@]:2}" 2>&1 | tee "$tmp" || rc=$?
    else
      bad "settings" "run the command Tailscale printed above, adding${socket:+ --socket $socket}"
    fi
  fi
  rm -f -- "$tmp"
  if ((rc != 0)); then
    bad "renew" "tailscale up exited $rc"
    exit 4
  fi
  ok "renew" "done"
  printf '\n'
  cmd_tailscale status
}

# ----------------------------------------------------------------- tools ---
read -r -d '' PY_VERIFY <<'PY' || true
import json, sys
sys.path.insert(0, sys.argv[1])
from core import rf_core
chain, anchors = rf_core.verify_existing_ledger()
print(json.dumps({'chain': chain, 'anchors': anchors}))
sys.exit(0 if chain[0] and anchors[0] else 1)
PY

# rf verify with no file: the ledger, its anchor log and the pins, read-only.
cmd_verify_node() {
  need_python
  printf '%s── rf verify ──%s %s\n' "$C_B" "$C_OFF" "$(tilde "$RF_DATA_DIR")"
  [[ -f $RF_DATA_DIR/ledger.db ]] || die "no ledger at $(tilde "$RF_DATA_DIR")/ledger.db (set RF_DATA_DIR)"
  local rc=0 out fails=0
  out="$(py "$CODE_DIR/tools/rf_repair_anchor_log.py" --data-dir "$RF_DATA_DIR" --check 2>&1)" || rc=$?
  case $rc in
    0) ok "anchor log" "intact" ;;
    2) bad "anchor log" "torn by an interrupted write: $(cmd 'rf repair')"; fails=1 ;;
    *) bad "anchor log" "check failed: ${out##*$'\n'}"; fails=1 ;;
  esac
  rc=0
  out="$(py -c "$PY_VERIFY" "$CODE_DIR" 2>&1)" || rc=$?
  local chain anchors
  chain="$(printf '%s' "$out" | sed -n -E 's/.*"chain": \[(true|false), "([^"]*)"\].*/\2/p')"
  anchors="$(printf '%s' "$out" | sed -n -E 's/.*"anchors": \[(true|false), "([^"]*)"\].*/\2/p')"
  if ((rc == 0)); then
    ok "chain" "${chain:-verified}"
    ok "anchors" "${anchors:-verified} (public keys only)"
  else
    bad "ledger" "does NOT verify: ${anchors:-${chain:-${out##*$'\n'}}}"
    fails=1
  fi
  if [[ -s $RF_PINS_FILE ]]; then
    rc=0
    out="$(py "$CODE_DIR/tools/rf_pin_anchor.py" check --pins "$RF_PINS_FILE" 2>&1)" || rc=$?
    local trust pinned
    trust="$(printf '%s\n' "$out" | sed -n 's/^trust_level: //p')"
    pinned="$(printf '%s\n' "$out" | sed -n 's/^pins: //p')"
    case $rc in
      0) ok "pins" "verifies against ${pinned:-?} pin(s) in $(tilde "$RF_PINS_FILE") (${trust:-?})" ;;
      10) warn "pins" "no pin covers this ledger yet (${trust:-?}): $(cmd 'rf up --anchor')" ;;
      *) bad "pins" "does NOT match $(tilde "$RF_PINS_FILE"): $(printf '%s\n' "$out" | tail -n 1)"; fails=1 ;;
    esac
  else
    warn "pins" "no pins file at $(tilde "$RF_PINS_FILE"): $(cmd 'rf up --anchor')"
  fi
  local published
  if published="$(g cat-file blob "refs/remotes/origin/$RF_DAILY_BRANCH:node-pins.jsonl" 2>/dev/null)"; then
    local size
    size="$(g cat-file -s "refs/remotes/origin/$RF_DAILY_BRANCH:node-pins.jsonl")"
    if [[ -s $RF_PINS_FILE ]] && [[ "$(head -c "$size" -- "$RF_PINS_FILE" | cksum)" == "$(g cat-file blob "refs/remotes/origin/$RF_DAILY_BRANCH:node-pins.jsonl" | cksum)" ]]; then
      ok "github" "local pins extend the $(printf '%s\n' "$published" | grep -c .) published on $RF_DAILY_BRANCH (as last fetched)"
    else
      bad "github" "local pins do NOT extend the published copy on $RF_DAILY_BRANCH"; fails=1
    fi
  else
    note "github" "$RF_DAILY_BRANCH not fetched yet; $(cmd 'rf up') publishes and fetches it"
  fi
  if ((fails)); then printf '\n── %sNOT VERIFIED%s ──\n' "$C_ERR" "$C_OFF"; exit 4; fi
  printf '\n── %sverified%s ──\n' "$C_OK" "$C_OFF"
}

# The newest pin as SEQ:HASH, for the command an auditor runs.
newest_pin() {
  [[ -s $RF_PINS_FILE ]] || return 0
  tail -n 1 -- "$RF_PINS_FILE" | sed -n -E 's/.*"anchor_hash": *"([0-9a-f]{64})".*"seq": *([0-9]+).*/\2:\1/p'
}

abs_path() { if [[ $1 == /* ]]; then printf '%s' "$1"; else printf '%s/%s' "$PWD" "$1"; fi; }

cmd_receipt() {
  [[ ${1:-} =~ ^[0-9]+$ ]] || die "usage: rf receipt ENTRY_ID [OUT] [--anchor-seq N]"
  local id=$1 out="receipt-$1.json"; shift
  if [[ $# -gt 0 && $1 != -* ]]; then out=$1; shift; fi
  need_python
  out="$(abs_path "$out")"
  py "$CODE_DIR/tools/rf_export_receipt.py" --data-dir "$RF_DATA_DIR" --entry-id "$id" --out "$out" "$@"
  local pin; pin="$(newest_pin)"
  printf '\nGive the auditor %s. They verify it, against a pin they hold, with:\n' "$(tilde "$out")"
  printf '  python verifier/rf_verify.py %s --receipt --pin-anchor %s\n' "$(basename -- "$out")" "${pin:-SEQ:HASH}"
}

cmd_proof() {
  [[ ${1:-} =~ ^[0-9]+$ ]] || die "usage: rf proof FROM_SEQ [OUT] [--to-seq N]"
  local from=$1 out="since-$1.json"; shift
  if [[ $# -gt 0 && $1 != -* ]]; then out=$1; shift; fi
  need_python
  out="$(abs_path "$out")"
  py "$CODE_DIR/tools/rf_export_consistency.py" --data-dir "$RF_DATA_DIR" --from-seq "$from" --out "$out" "$@"
  printf '\nThe reviewer who pinned anchor #%s verifies it with:\n' "$from"
  printf '  python verifier/rf_verify.py %s --consistency --pin-anchor %s:HASH\n' "$(basename -- "$out")" "$from"
}

cmd_evidence() {
  local out
  out="rf-evidence-$(date -u +%Y%m%dT%H%M%SZ).zip"
  if [[ $# -gt 0 && $1 != -* ]]; then out=$1; shift; fi
  need_python
  out="$(abs_path "$out")"
  py "$CODE_DIR/tools/rf_export_evidence.py" --data-dir "$RF_DATA_DIR" --out "$out" "$@"
  local pin; pin="$(newest_pin)"
  printf '\nAnyone verifies it offline with:\n'
  printf '  python verifier/rf_verify.py %s --pin-anchor %s\n' "$(basename -- "$out")" "${pin:-SEQ:HASH}"
}

cmd_logs() {
  local which=${1:-up} lines=${2:-40} file
  [[ $lines =~ ^[0-9]{1,6}$ ]] || die "usage: rf logs [up|sync|daily|attest|pinnacle] [LINES]"
  case $which in
    up) file="$UP_LOG" ;;
    sync) file="$RF_SYNC_HOME/rf-sync.log" ;;
    daily) file="$RF_DAILY_HOME/rf-daily.log" ;;
    attest) file="$RF_ATTEST_HOME/rf-attest.log" ;;
    pinnacle)
      # Named by UTC time, so the last in glob order is the newest.
      file=""
      local f
      for f in "$RF_PINNACLE_HOME"/reports/pinnacle-*.txt; do [[ -f $f ]] && file=$f; done ;;
    *) die "usage: rf logs [up|sync|daily|attest|pinnacle] [LINES]" ;;
  esac
  [[ -n $file && -f $file ]] || die "no $which log yet${file:+ ($(tilde "$file"))}"
  printf '%s── %s ──%s\n' "$C_DIM" "$(tilde "$file")" "$C_OFF"
  tail -n "$lines" -- "$file"
}

cmd_version() {
  printf 'rf %s\n' "$RF_CLI_VERSION"
  local tool
  for tool in rf-all rf-sync rf-attest rf-daily rf-backup; do
    "$BASH" "$TERMUX_DIR/$tool.sh" --version 2>/dev/null | sed 's/^/  /' || true
  done
  printf '  checkout %s at %s\n' "$(tilde "$RF_REPO_DIR")" "$(g rev-parse --short=10 HEAD 2>/dev/null || printf 'unknown')"
}

# ------------------------------------------------------------------ main ---
main() {
  local cmd=${1:-status}
  (($#)) && shift
  case $cmd in
    status|dash|dashboard)
      local strict=0
      [[ ${1:-} == --strict ]] && strict=1
      local rc=0; dashboard "$strict" || rc=$?; exit "$rc" ;;
    up) cmd_up "$@" ;;
    all) exec "$BASH" "$TERMUX_DIR/rf-all.sh" "$@" ;;
    doctor) cmd_doctor "$@" ;;
    install|--install) cmd_install "$@" ;;
    sync) exec "$BASH" "$TERMUX_DIR/rf-sync.sh" "$@" ;;
    attest) exec "$BASH" "$TERMUX_DIR/rf-attest.sh" "$@" ;;
    daily) exec "$BASH" "$TERMUX_DIR/rf-daily.sh" "$@" ;;
    pinnacle|heal) exec "$BASH" "$TERMUX_DIR/rf-pinnacle.sh" "$@" ;;
    reclaim) exec "$BASH" "$TERMUX_DIR/rf-reclaim.sh" "$@" ;;
    backup) exec "$BASH" "$TERMUX_DIR/rf-backup.sh" "$@" ;;
    verify)
      if (($#)) && [[ $1 != -* ]]; then
        need_python; exec "$PYTHON" "$CODE_DIR/verifier/rf_verify.py" "$@"
      fi
      cmd_verify_node ;;
    receipt) cmd_receipt "$@" ;;
    proof|consistency) cmd_proof "$@" ;;
    evidence|bundle) cmd_evidence "$@" ;;
    demo) need_python; exec "$PYTHON" "$CODE_DIR/tools/rf_demo.py" "$@" ;;
    check|buyer-check) need_python; exec "$PYTHON" "$CODE_DIR/tools/rf_buyer_check.py" --repo "$RF_REPO_DIR" "$@" ;;
    rotate) need_python; exec "$PYTHON" "$CODE_DIR/tools/rf_rotate_keys.py" --data-dir "$RF_DATA_DIR" "$@" ;;
    kit) exec "$BASH" "$TERMUX_DIR/rf-kit.sh" "$@" ;;
    oversight) RF_OVERSIGHT_COMMAND="$RF_NAME oversight" exec "$BASH" "$TERMUX_DIR/rf-oversight.sh" "$@" ;;
    seal) need_python; exec "$PYTHON" "$CODE_DIR/tools/rf_seal_keys.py" --data-dir "$RF_DATA_DIR" "$@" ;;
    witness) need_python; exec "$PYTHON" "$CODE_DIR/tools/rf_checkpoint.py" --data-dir "$RF_DATA_DIR" "$@" ;;
    repair) need_python; exec "$PYTHON" "$CODE_DIR/tools/rf_repair_anchor_log.py" --data-dir "$RF_DATA_DIR" "$@" ;;
    pin) need_python; exec "$PYTHON" "$CODE_DIR/tools/rf_pin_anchor.py" "$@" ;;
    logs|log) cmd_logs "$@" ;;
    completion) cmd_completion "$@" ;;
    tailscale|ts) cmd_tailscale "$@" ;;
    --version|-V) printf 'rf %s\n' "$RF_CLI_VERSION" ;;
    version) cmd_version ;;
    help|-h|--help) usage ;;
    *) die "unknown command: $cmd (see $(cmd 'rf help'))" ;;
  esac
}

# Everything above is definitions, read before anything runs; this one line is the
# whole program. An update of this file during `rf up` (rf-sync) cannot change what
# the running shell reads next.
main "$@"; exit "$?"
