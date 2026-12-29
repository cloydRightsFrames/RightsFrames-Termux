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
#  RF_BACKUP_KEEP stay, the last one of each of as many days, and the first of each
#  month for a year.
#
#    bash termux/rf-backup.sh --install TARGET...  # once: the rf-backup command, a daily job at 05:23
#    rf-backup                          # back up now and prove every copy
#    rf-backup status                   # each target's backups, and the newest one's age
#    rf-backup catch-up                 # back up now if the last one is overdue (cron asks)
#    rf-backup drill [TARGET]           # as after a loss: fetch the newest backup and restore it, to throw away
#    rf-backup restore [TARGET|FILE]    # on a new phone too: the newest backup, proven, restored
#
#  TARGET: gdrive:RightsFrames, an rclone remote (pkg install rclone, then for Google Drive:
#  rclone --config ~/.rightsframes/backup/rclone.conf config create --no-output gdrive drive
#  scope=drive.file; without --no-output rclone shows the login token on the screen),
#  or a folder such as ~/storage/external-1/RightsFrames on an SD card (termux-setup-storage).
#  A public anchor that no backup holds is a danger: if the phone is lost then, no backup can
#  continue the record. So rf-daily asks for a backup as soon as the day's anchor is public,
#  and rf-daily catch-up, which cron runs twice an hour, asks for one after any other anchor.
#  The same way a phone that sleeps through 05:23 makes the backup once it is awake, a target
#  that was out of reach gets its copy once it answers, and a run that broke off is repeated.
#  The job at 05:23 also saves what came into the ledger after the last anchor.
#  Exit codes: 0 done; 2 incomplete, the next run retries (a target unreachable); 4 needs
#  attention (an archive that does not prove, a copy that reads back different, a record
#  over RF_BACKUP_MAX_MB left out so that the ledger still goes, no recent backup, a ledger
#  behind or off the public pins); 1 usage or setup error.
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
readonly RF_BACKUP_VERSION="1.3.0" EXPECTED_REPO="cloydRightsFrames/RightsFrames-Termux" CRON_TAG="# RightsFrames-Termux rf-backup"
SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
# cron starts jobs with a bare PATH and no TMPDIR, and Android has no writable /tmp.
[[ -d $PREFIX/bin ]] && export PATH="$PREFIX/bin:$PATH"
if [[ -z ${TMPDIR:-} && -d $PREFIX/tmp ]]; then export TMPDIR="$PREFIX/tmp"; fi
export RF_DATA_DIR="${RF_DATA_DIR:-$HOME/rightsframes-data}"                # the ledger and keys
export RF_STATE_DIR="${RF_STATE_DIR:-$HOME/.rightsframes}"                  # pins, logs, proofs
export RF_REPO_DIR="${RF_REPO_DIR:-$(cd -- "$(dirname -- "$SELF")/.." && pwd -P)}"
export RF_BACKUP_HOME="${RF_BACKUP_HOME:-$RF_STATE_DIR/backup}"             # targets, log, lock
if [[ -z ${RCLONE_CONFIG:-} && -f $RF_BACKUP_HOME/rclone.conf ]]; then export RCLONE_CONFIG="$RF_BACKUP_HOME/rclone.conf"; fi  # no password: cron types none
if [[ -z ${RF_BACKUP_ALSO:-} && -s $RF_BACKUP_HOME/also ]]; then RF_BACKUP_ALSO="$(<"$RF_BACKUP_HOME/also")"; fi
export RF_BACKUP_ALSO="${RF_BACKUP_ALSO:-}"                                 # more names in ~/.rightsframes to take
RF_PINS_FILE="${RF_PINS_FILE:-$RF_STATE_DIR/node-pins.jsonl}"               # if GitHub is out of reach
RF_BACKUP_SCHEDULE="${RF_BACKUP_SCHEDULE:-23 5 * * *}"                      # after rf-daily's 03:17
export RF_BACKUP_KEEP="${RF_BACKUP_KEEP:-14}" RF_BACKUP_MAX_MB="${RF_BACKUP_MAX_MB:-512}"
export RF_BACKUP_MAX_AGE_HOURS="${RF_BACKUP_MAX_AGE_HOURS:-48}"             # for status
export RF_BACKUP_RECORD="${RF_BACKUP_RECORD:-1}" RF_BACKUP_VERSION          # 0: no node.backup entry
if [[ -z ${RF_KEY_PASSPHRASE_FILE:-} && -z ${RF_KEY_PASSPHRASE:-} && -f $RF_STATE_DIR/secrets/rf_key_passphrase ]]; then
  export RF_KEY_PASSPHRASE_FILE="$RF_STATE_DIR/secrets/rf_key_passphrase"
fi
PYTHON="${PYTHON:-python3}" LOG_FILE="$RF_BACKUP_HOME/rf-backup.log" UNREACHED="$RF_BACKUP_HOME/unreached" DRILLED="$RF_BACKUP_HOME/drilled"
# catch-up: for a backup once a day at a fixed time, a day and five minutes after the last one, or two hours after one
# that broke off or did not reach a target (in seconds)
readonly ONCE_A_DAY_RE='^[0-9]{1,2} [0-9]{1,2}( \*){3} ' OVERDUE_AFTER=86700 RETRY_AFTER=7200
MAKING_UP="" STARTED="" LOCKED="" AWAY=() LAST_STARTED="" LAST_AGE=0 LAST_END="" HELD=0 TRIED=0 ANCHORS=0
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

# The engine: Python with the node's own modules (anchor lock, key loaders, KDF policy)
# and its independent verifier. An archive read from a target is untrusted until proven.
PY=$(cat <<'PY'
import base64, contextlib, datetime, getpass, hashlib, io, json, os, re, secrets, shlex, shutil, sqlite3, stat, subprocess, sys, tarfile, tempfile, time
from pathlib import Path
ENV = os.environ
sys.path.insert(0, ENV['RF_REPO_DIR'])
from core import rf_filelock, rf_keys as kk, rf_keyseal as ks  # noqa: E402
from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
MAGIC, SCHEMA, UTC, MAX = b'rf.backup.v1 ', 'rf.backup.v1', datetime.timezone.utc, int(ENV['RF_BACKUP_MAX_MB']) << 20
NAME = re.compile(r'rf-backup-(\d{8}T\d{6}Z)-a(\d{8})\.rfb')
MEMBER = re.compile(r'(data|home)(/(?!\.\.?(/|$))[^/\x00-\x1f\x7f]+)+')  # no absolute path, no .., no control characters
SKIP = re.compile(ENV.get('RF_BACKUP_SKIP') or r'^home/(secrets|backup(?!/also$)|pinnacle)/|\.(lock|part)$|-(wal|shm|journal)$')
# What the node's own tools keep in ~/.rightsframes. Another tool's folders there (archives, virtual environments, a
# live database, which copied file by file would not open again) stay out: they are not the node's, and must never
# keep the ledger from being saved. Of rf-backup's own folder only the list of what else to take goes along.
STATE = f'attest backup daily legal node-pins.jsonl oversight rf rf-kit-rekeyed rf-kit-sending sync {ENV["RF_BACKUP_ALSO"]}'.split() + ENV['RF_BACKUP_ALSO'].splitlines()
KEYLIKE = re.compile(r'key|sign|secret|wallet|seed|^id_|\.(pem|p12|pfx|gpg|asc)$', re.I)  # another tool's, and likely nowhere else
SECRET = os.path.realpath(ENV.get('RF_KEY_PASSPHRASE_FILE') or os.devnull)  # never in a backup, wherever it is kept
KEYS = {**kk.KEY_FILES, 'checkpoint': ('checkpoint_key.pem', 'checkpoint_key.pub.pem')}
class Bad(Exception): """An archive, a copy or a ledger that fails its proof."""
class Unreachable(Exception): """A target that cannot be written or read right now."""
def say(kind, label, text): print(kind, *(re.sub(r'[^ -~]+', ' ', str(s)) for s in (label, text)), sep='\t', flush=True)
def sha(data): return hashlib.sha256(data).hexdigest()
def sqlite_copy(path):  # a consistent copy of a live SQLite database, made by SQLite's own backup API
    with tempfile.TemporaryDirectory() as tmp:
        with contextlib.closing(sqlite3.connect(Path(path).absolute().as_uri() + '?mode=ro', uri=True, timeout=60)) as live, \
                contextlib.closing(sqlite3.connect(f'{tmp}/copy.db')) as copy: live.backup(copy)
        return Path(tmp, 'copy.db').read_bytes()
def largest(sizes): return ', '.join(f'{name} ({sizes[name] >> 20} MB)' for name in sorted(sizes, key=sizes.get, reverse=True)[:3])
def snapshot():  # ({archive name: bytes}, {too big: size}, [another tool's]): the data directory and the node's records, as of one moment
    roots, sizes, big = {'data': os.path.realpath(ENV['RF_DATA_DIR']), 'home': os.path.realpath(ENV['RF_STATE_DIR'])}, {}, {}
    with rf_filelock.exclusive_file_lock(Path(roots['data'], 'anchors.lock')):  # no anchor is written meanwhile
        for top, root in roots.items():
            for folder, dirs, names in os.walk(root):
                if top == 'home' and folder == root: dirs[:], names = [d for d in dirs if d in STATE], [n for n in names if n in STATE]
                dirs[:] = sorted(d for d in dirs if os.path.join(folder, d) not in roots.values())  # each root once
                for path in sorted(os.path.join(folder, name) for name in names):
                    arc = f'{top}/{os.path.relpath(path, root)}'
                    if SKIP.search(arc) or os.path.realpath(path) == SECRET or not stat.S_ISREG(os.lstat(path).st_mode): continue
                    if not MEMBER.fullmatch(arc): raise Bad(f'{path!r} has a name a backup cannot hold: rename it')
                    sizes[arc] = os.lstat(path).st_size
        for arc in sorted((name for name in sizes if name.startswith('home/')), key=sizes.get, reverse=True):
            if sum(sizes.values()) <= MAX: break
            big[arc] = sizes.pop(arc)  # the largest record gives way: the ledger and the keys always go
        if sum(sizes.values()) > MAX: raise Bad(f'the data directory is over RF_BACKUP_MAX_MB ({MAX >> 20} MB): {largest(sizes)}')
        files = {arc: Path(roots[arc[:4]], arc[5:]).read_bytes() for arc in sizes}
        for arc, data in files.items():
            if data[:16] == b'SQLite format 3\x00': files[arc] = sqlite_copy(Path(roots[arc[:4]], arc[5:]))
    if 'data/ledger.db' not in files: raise Bad(f'no ledger.db in {roots["data"]}')
    return files, big, sorted(name for name in os.listdir(roots['home']) if name not in STATE and not SKIP.search(f'home/{name}')
                              and not SKIP.search(f'home/{name}/') and os.path.join(roots['home'], name) not in roots.values())
def newest(files):  # (seq, anchor hash) of the snapshot's last anchor; (0, '') before the first
    lines = [line for line in files.get('data/anchors.jsonl', b'').splitlines() if line.strip()]
    last = json.loads(lines[-1]) if lines else {}
    return int(last.get('seq', 0)), str(last.get('anchor_hash', ''))
def pack(files, created):  # gzip tar: MANIFEST.json (each file's size and SHA-256), then data/ and home/
    manifest = {'schema': SCHEMA, 'rf_backup_version': ENV['RF_BACKUP_VERSION'], 'created_at': f'{created:%Y-%m-%dT%H:%M:%SZ}',
                'files': {name: [len(data), sha(data)] for name, data in files.items()}}
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w:gz', format=tarfile.PAX_FORMAT) as tar:
        for name, data in [('MANIFEST.json', json.dumps(manifest, sort_keys=True).encode())] + sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(data), int(created.timestamp()), 0o600
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()
def seal(payload, passphrase):  # one header line (schema, KDF, salt, nonce: the AEAD's associated data), then AES-256-GCM
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    kdf = {**(ks.ARGON2_DEFAULT if ks.argon2_available() else ks.SCRYPT_DEFAULT), 'salt': ks._b64(salt)}
    header = ks._canonical({'schema': SCHEMA, 'kdf': kdf, 'aead': 'AES-256-GCM', 'nonce': ks._b64(nonce)})
    return MAGIC + base64.b64encode(header) + b'\n' + AESGCM(ks._derive(passphrase, kdf, salt)).encrypt(nonce, payload, header)
def unseal(blob, passphrase):  # the archive, once the passphrase opens it and nothing in it has changed
    line, _, body = blob[len(MAGIC):].partition(b'\n')
    try:
        if not blob.startswith(MAGIC) or len(line) > 4096: raise ValueError
        header = base64.b64decode(line, validate=True)
        meta = json.loads(header)
        if set(meta) != {'schema', 'kdf', 'aead', 'nonce'} or (meta['schema'], meta['aead']) != (SCHEMA, 'AES-256-GCM'): raise ValueError
        kdf, nonce = ks._validate_kdf(meta['kdf']), ks._unb64(meta['nonce'], 'nonce')
        if len(nonce) != 12: raise ValueError
    except (ValueError, TypeError) as exc: raise Bad('not an rf-backup archive, or a damaged one') from exc
    try: return AESGCM(ks._derive(passphrase, kdf, ks._unb64(kdf['salt'], 'salt'))).decrypt(nonce, body, header)
    except InvalidTag: raise Bad('the key passphrase does not open it, or it was changed') from None
def unpack(payload):  # (manifest, {name: bytes}), once the archive holds exactly the files its manifest lists
    files, total = {}, 0
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as tar:
        for info in tar:
            total += info.size
            if not info.isfile() or info.name in files or total > MAX or not (info.name == 'MANIFEST.json' or MEMBER.fullmatch(info.name)):
                raise Bad(f'unexpected member {info.name[:60]!r} in the archive')
            files[info.name] = tar.extractfile(info).read()
    manifest = json.loads(files.pop('MANIFEST.json', b'null'))
    if not isinstance(manifest, dict) or manifest.get('schema') != SCHEMA \
            or manifest.get('files') != {name: [len(data), sha(data)] for name, data in files.items()}:
        raise Bad('the archive does not hold exactly the files its manifest lists')
    return manifest, files
def place(files, root):  # writes the files under root: nothing outside it, nothing overwritten
    for name, data in files.items():
        (path := Path(root, name)).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as handle: handle.write(data)
def keys(data, passphrase):  # every private key opens with the passphrase and is the pair of its public key
    found = []
    for role, (private, public) in KEYS.items():
        if not (data / public).exists(): continue
        if not (data / private).exists(): found.append(f'{role} (in a device)'); continue
        try:
            key = ks.load_private_key((data / private).read_bytes(), role, passphrase, kk.load_private_der, kk.load_private_pem)
            pair = kk.raw_public(key.public_key()) == kk.raw_public(kk.load_public_pem(kk.ALGORITHMS.get(role, kk.ED25519), (data / public).read_bytes()))
        except (ValueError, TypeError) as exc: raise Bad(f'{private} does not open with the key passphrase: {exc}') from None
        if not pair: raise Bad(f'{private} is not the private key of {public}')
        found.append(role)
    return found
def prove(blob, passphrase, pins_path):  # opens, unpacks and checks the archive as a buyer would: (manifest, files, report)
    manifest, files = unpack(unseal(blob, passphrase))
    seq, pins = newest(files)[0], [json.loads(line) for line in Path(pins_path).read_text().splitlines() if line.strip()]
    with tempfile.TemporaryDirectory() as tmp:
        place(files, tmp)
        found = keys(Path(tmp, 'data'), passphrase)
        Path(tmp, 'pins').write_text(''.join(json.dumps(pin) + '\n' for pin in pins if pin['seq'] <= seq))  # pins it can hold
        env = {k: v for k, v in ENV.items() if not k.startswith('RF_KEY_PASSPHRASE')} | {'RF_DATA_DIR': f'{tmp}/data'}
        run = subprocess.run([sys.executable, '-I', 'tools/rf_pin_anchor.py', 'check', '--pins', f'{tmp}/pins'], cwd=ENV['RF_REPO_DIR'],
                             env=env, capture_output=True, text=True, timeout=1800)
    if run.returncode not in (0, 10):  # 10: verified, but no pin covers it yet
        raise Bad('the independent verifier rejects it: ' + ((run.stderr or run.stdout).strip().splitlines() or ['?'])[-1].removeprefix('FAILED: '))
    report = dict(line.split(': ', 1) for line in run.stdout.splitlines() if ': ' in line and not line.startswith('WARNING'))
    return manifest, files, {'entries': int(report['ledger_entries']), 'head': report['ledger_head'], 'anchors': seq, 'keys': found,
                             'pins': int(report['pins']), 'behind': max([pin['seq'] for pin in pins], default=0) - seq}
def proven(name, files, blob, report):  # one line: what the archive holds, and what proved it
    return (f'{name}: {len(files)} files, {len(blob) / 1e6:.1f} MB sealed; it opens, restores and passes the independent verifier: '
            f'{report["entries"]} entries, anchors to #{report["anchors"]}, {report["pins"]} public pin(s) matched, '
            f'keys open: {", ".join(report["keys"]) or "none here"}')
def remote(target): return ':' in target.split('/')[0]  # an rclone remote such as gdrive:Backups, not a folder
def rclone(*args, data=None, missing=False):
    try: return subprocess.run(['rclone', '--ask-password=false', '--contimeout=30s', '--retries=2', *args], input=data, capture_output=True, timeout=3600, check=True).stdout
    except FileNotFoundError: raise Unreachable('rclone is not installed: pkg install rclone') from None
    except subprocess.TimeoutExpired: raise Unreachable('rclone took over an hour') from None
    except subprocess.CalledProcessError as exc:
        if missing and exc.returncode == 3: return b''  # the folder is not there yet
        raise Unreachable((exc.stderr.decode(errors='replace').strip().splitlines() or [f'rclone exit {exc.returncode}'])[-1][-200:]) from None
def folder(target): return Path(target).expanduser()
def there(target):  # a folder target, if its card or drive is in
    if not folder(target).parent.is_dir(): raise Unreachable(f'{folder(target).parent} is not there: is the card or drive in?')
    return folder(target)
def at(target, name): return target + name if target.endswith(':') else f'{target.rstrip("/")}/{name}'  # gdrive:x, or pc: (its home)
def put(target, name, blob):
    if remote(target): return rclone('rcat', at(target, name), data=blob)
    there(target).mkdir(mode=0o700, exist_ok=True)
    with open(part := folder(target) / f'.{name}.part', 'wb') as handle: handle.write(blob); handle.flush(); os.fsync(handle.fileno())
    os.replace(part, folder(target) / name)
def get(target, name): return rclone('cat', at(target, name)) if remote(target) else (folder(target) / name).read_bytes()
def drop(target, name): rclone('deletefile', at(target, name)) if remote(target) else (folder(target) / name).unlink()
def listing(target):  # the backups on a target, oldest first
    names = rclone('lsf', '--files-only', target, missing=True).decode().split() if remote(target) \
        else os.listdir(target) if (target := there(target)).is_dir() else []
    return sorted(name for name in names if NAME.fullmatch(name))
def prune(target):  # keeps the newest RF_BACKUP_KEEP, the last one of each of as many days, and the first of each of 12 months
    found, firsts, count = listing(target), {}, int(ENV['RF_BACKUP_KEEP'])
    for name in found: firsts.setdefault(name[10:16], name)
    lasts = {name[10:18]: name for name in found}
    keep = {*found[-count:], *list(lasts.values())[-count:], *list(firsts.values())[-12:]}
    for name in found:
        if name not in keep: drop(target, name)
    return len(found) - len(keep)
def backup(pins_path, *targets):
    if (passphrase := ks.passphrase_from_env()) is None: raise Bad('no key passphrase (RF_KEY_PASSPHRASE_FILE): the archive is sealed with it')
    created, (files, big, others) = datetime.datetime.now(UTC), snapshot()
    name = f'rf-backup-{created:%Y%m%dT%H%M%SZ}-a{newest(files)[0]:08d}.rfb'
    blob = seal(pack(files, created), passphrase)
    _, _, report = prove(blob, passphrase, pins_path)
    if report['behind'] > 0:
        raise Bad(f'the ledger ends at anchor #{report["anchors"]}, {report["behind"]} behind the public pins: this phone lost anchors, or the pins are not its own')
    say('ok', 'archive', proven(name, files, blob, report))
    with contextlib.suppress(OSError): Path(ENV['RF_BACKUP_HOME'], 'left-out').write_bytes(b''.join(os.fsencode(other) + b'\n' for other in others))
    if others: say('note', 'left out', f"another tool's, in {ENV['RF_STATE_DIR']}: {', '.join(others[:12])}" + (
        f" and {len(others) - 12} more, all listed in {ENV['RF_BACKUP_HOME']}/left-out" if others[12:] else ''))
    if found := [other for other in others if KEYLIKE.search(other)]:
        say('warn', 'keys', f"left out, and by the name {len(found)} of them may be keys or signatures: {', '.join(found)}. If they are only on this phone, "
            f"add them: printf '%s\\n' {shlex.join(found)} >>{shlex.quote(ENV['RF_BACKUP_HOME'] + '/also')}")
    if big: say('warn', 'left out', f'{len(big)} record(s), to stay within RF_BACKUP_MAX_MB ({MAX >> 20} MB): {largest(big)}')
    if not report['pins']: say('warn', 'pins', 'no public pin covers this ledger yet: it verifies, but only against itself')
    status, outcome = 4 if big else 0, {}
    for target in targets:
        try:
            put(target, name, blob)
            if get(target, name) != blob:
                with contextlib.suppress(Unreachable, OSError): drop(target, name)
                raise Bad('the copy read back differs from what was sent, and was deleted')
            pruned, outcome[target] = prune(target), 'proven'
            say('ok', target, 'copy read back byte for byte' + (f'; {pruned} older backup(s) pruned' if pruned else ''))
        except (Unreachable, OSError) as exc:
            status, outcome[target] = max(status, 2), 'unreachable'
            say('warn', target, f'not backed up: {exc}; the next run retries')
        except Bad as exc:
            status, outcome[target] = 4, 'failed'
            say('bad', target, exc)
    with contextlib.suppress(OSError), open(Path(ENV['RF_BACKUP_HOME'], 'unreached'), 'a') as away:  # for catch-up
        away.writelines(f'{target}\n' for target in targets if outcome[target] == 'unreachable')
    if 'proven' in outcome.values() and ENV['RF_BACKUP_RECORD'] != '0':
        from core import rf_core  # the live ledger, in RF_DATA_DIR
        entry = rf_core.append_entry('node.backup', {
            'schema': SCHEMA, 'rf_backup_version': ENV['RF_BACKUP_VERSION'], 'archive': name, 'archive_sha256': sha(blob),
            'archive_bytes': len(blob), 'files': len(files), 'left_out': len(big), 'entries': report['entries'], 'ledger_head': report['head'],
            'anchors': report['anchors'], 'pins_matched': report['pins'], 'keys_open': report['keys'], 'targets': outcome})
        say('ok', 'ledger', f'entry {entry["id"]} records the proven backup')
    return status
def here():  # the number of this phone's newest whole anchor, 0 before the first
    with contextlib.suppress(OSError): return Path(ENV['RF_DATA_DIR'], 'anchors.jsonl').read_bytes().count(b'}\n')
    return 0
def status(*targets):
    code, anchors = 0, here()
    for target in targets:
        try: found = listing(target)
        except (Unreachable, OSError) as exc: code = max(code, 2); say('warn', target, f'not reachable: {exc}'); continue
        made = datetime.datetime.strptime(NAME.fullmatch(found[-1]).group(1), '%Y%m%dT%H%M%SZ').replace(tzinfo=UTC) if found else None
        hours = (datetime.datetime.now(UTC) - made).total_seconds() / 3600 if made else float('inf')
        late = hours > float(ENV['RF_BACKUP_MAX_AGE_HOURS'])
        code, held = max(code, 4 if late else 0), int(NAME.fullmatch(found[-1]).group(2)) if found else 0
        say('bad' if late else 'ok', target, f'{len(found)} backup(s); newest {found[-1]}, {hours:.0f} h old, anchors to #{held}'
            + (f' of #{anchors}' if anchors > held else '') if found else 'no backup here yet')
    return code
def mine(count):  # the hash of this phone's entry number count; None without a ledger here
    if not (path := Path(ENV['RF_DATA_DIR'], 'ledger.db')).is_file(): return None
    with contextlib.closing(sqlite3.connect(path.absolute().as_uri() + '?mode=ro', uri=True, timeout=60)) as live:
        return (live.execute('SELECT entry_hash FROM ledger_entries WHERE id = ?', (count,)).fetchone() or ['none'])[0]
def drill(pins_path, *targets):  # what a new phone would do with each target, in a folder that is thrown away
    if (passphrase := ks.passphrase_from_env()) is None: raise Bad('no key passphrase (RF_KEY_PASSPHRASE_FILE): the archives are sealed with it')
    status, outcome = 0, {}
    for target in targets:
        begun = time.monotonic()
        try:
            if not (found := listing(target)): raise Bad('no backup here yet')
            manifest, files, report = prove(blob := get(target, found[-1]), passphrase, pins_path)
            if mine(report['entries']) not in (None, report['head']): raise Bad(f'{found[-1]} holds another history than the ledger on this phone')
            took = time.monotonic() - begun
            outcome[target] = {'result': 'restored', 'archive': found[-1], 'archive_sha256': sha(blob), 'made_at': manifest['created_at'],
                               'entries': report['entries'], 'anchors': report['anchors'], 'keys_open': report['keys'], 'seconds': round(took)}
            say('ok', target, proven(found[-1], files, blob, report) + f'; fetched and restored in {took:.0f} s')
        except (Unreachable, OSError) as exc:
            status, outcome[target] = max(status, 2), {'result': 'unreachable'}
            say('warn', target, f'not reachable: {exc}')
        except Bad as exc:
            status, outcome[target] = 4, {'result': 'failed'}
            say('bad', target, exc)
    if ENV['RF_BACKUP_RECORD'] != '0' and Path(ENV['RF_DATA_DIR'], 'ledger.db').is_file():
        from core import rf_core
        entry = rf_core.append_entry('node.backup.drill', {'schema': 'rf.backup-drill.v1', 'rf_backup_version': ENV['RF_BACKUP_VERSION'], 'targets': outcome})
        say('ok', 'ledger', f'entry {entry["id"]} records the drill')
    return status
def restore(source, pins_path, dest=''):
    where, last = re.fullmatch(r'(.*?)/?([^/:]*)', source).groups() if remote(source) else os.path.split(source)  # a file, or a target
    if NAME.fullmatch(last) if remote(source) else folder(source).is_file(): name, blob = last, get(where, last)
    elif not (found := listing(source)): raise Bad(f'no backup on {source}')
    else: name, blob = found[-1], get(source, found[-1])
    typed = (passphrase := ks.passphrase_from_env()) is None
    if typed: passphrase = ks._check_passphrase(getpass.getpass('key passphrase: ').encode())
    manifest, files, report = prove(blob, passphrase, pins_path)
    say('ok', 'archive', proven(name, files, blob, report) + f'; made {manifest["created_at"]}')
    root = folder(dest or f'~/rightsframes-restore-{datetime.datetime.now(UTC):%Y%m%dT%H%M%SZ}')
    if root.exists(): raise Bad(f'{root} is already there: name a new folder')
    place(files, root)
    data, home, moved, left, ready = Path(ENV['RF_DATA_DIR']), Path(ENV['RF_STATE_DIR']), 0, 0, not typed
    if data.is_dir() and not any(data.iterdir()): data.rmdir()  # an empty folder holds nothing to keep
    if not data.exists():
        data.parent.mkdir(parents=True, exist_ok=True); shutil.move(root / 'data', data)
        say('ok', 'data', f'restored to {data}')
        if typed and not (kept := home / 'secrets' / 'rf_key_passphrase').exists():  # the node signs with it from now on
            place({'secrets/rf_key_passphrase': passphrase + b'\n'}, home)
            say('ok', 'passphrase', f'it opened the backup: kept for this node in {kept} (mode 600)'); ready = True
    else: say('warn', 'data', f'{data} is already there and was left as it is; the backup is in {root / "data"}')
    for path in sorted(p for p in (root / 'home').rglob('*') if p.is_file()):
        if (target := home / path.relative_to(root / 'home')).exists(): left += 1; continue
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.move(path, target); moved += 1
    for path in sorted([root, *root.rglob('*')], reverse=True):  # of what was put back, only empty folders are left
        with contextlib.suppress(OSError): path.rmdir()
    say('ok', 'state', f'{moved} file(s) restored to {home}' + (f'; {left} already there, left in {root / "home"}' if left else ''))
    say('note', 'next', (f'bash {ENV["RF_REPO_DIR"]}/termux/rf.sh install' if ready else
                         f'put the key passphrase file back ({home}/secrets/rf_key_passphrase, mode 600)') + ', then rf doctor')
    if report['behind'] > 0:  # rf-daily refuses to anchor a ledger behind its pins: no fork of the record
        return say('bad', 'record', f'this backup ends {report["behind"]} anchor(s) behind the public pins: restore a newer one if there is one '
                                    '(docs/CONTINUITY.md says what to do if there is none)') or 4
    return 0
def main(command, *args):
    try: return {'backup': backup, 'status': status, 'drill': drill, 'restore': restore}[command](*args)
    except Unreachable as exc: return say('warn', 'target', f'not reachable: {exc}') or 2
    except EOFError: return say('bad', 'restore', 'no key passphrase given') or 1
    except (Bad, OSError, ValueError, KeyError, TypeError, sqlite3.Error, tarfile.TarError, subprocess.SubprocessError) as exc:
        return say('bad', command, exc) or 4
sys.exit(main(*sys.argv[1:]))
PY
)
py() { "$PYTHON" -I -c "$PY" "$@"; }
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
  exit "$1"
}
needs() {
  "$PYTHON" -c 'import cryptography' >/dev/null 2>&1 || die "needs $PYTHON with cryptography: pkg install python python-cryptography"
  command -v git >/dev/null 2>&1 || die "needs git: pkg install git"
}
lock() { exec 9>"$RF_BACKUP_HOME/lock"; if command -v flock >/dev/null 2>&1; then flock -n 9 || return 1; fi; LOCKED=1; }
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
  run|status|restore|drill|catch-up|--install) shift $(($# > 0)) ;;
  --version) printf 'rf-backup %s\n' "$RF_BACKUP_VERSION"; exit 0 ;;
  -h|--help) sed -n '/^#  Lose the phone/,/^#  behind or off the public pins/p' "$SELF" | sed -E 's/^# {0,2}//'; exit 0 ;;
  *) die "unknown argument: $1 (see --help)" ;;
esac
[[ $MODE == --install || $MODE == restore && $# -le 2 || $MODE == drill && $# -le 1 || $# -eq 0 ]] || die "unexpected argument: ${!#} (see --help)"
[[ $RF_BACKUP_KEEP =~ ^[1-9][0-9]{0,3}$ && $RF_BACKUP_MAX_MB =~ ^[1-9][0-9]{0,5}$ && $RF_BACKUP_MAX_AGE_HOURS =~ ^[1-9][0-9]{0,5}$ ]] \
  || die "a malformed RF_BACKUP_ setting (see --help)"
TARGETS=()
if [[ -n ${RF_BACKUP_TARGETS:-} ]]; then read -r -a TARGETS <<<"$RF_BACKUP_TARGETS"
elif [[ -s $RF_BACKUP_HOME/targets ]]; then mapfile -t TARGETS < <(grep -v '^[[:space:]]*$' "$RF_BACKUP_HOME/targets"); fi
if [[ $MODE == catch-up ]]; then  # asked 48 times a day: quick, and silent under cron, while there is nothing to do
  ((${#TARGETS[@]})) && mkdir -p -- "$RF_BACKUP_HOME" && lock || exit 0
  overdue || { [[ ! -t 1 ]] || ok "backup" "nothing to make up for now"; exit 0; }
  MODE=run
elif [[ $MODE == drill && ${1:-} == --monthly ]]; then  # rf-all asks: once a month is enough, as long as the targets stay
  if [[ -n $(find "$DRILLED" -mtime -30 2>/dev/null) && $(tail -n +2 -- "$DRILLED") == "$(printf '%s\n' "${TARGETS[@]}")" ]]; then
    ok "drill" "the last one was at $(head -n 1 -- "$DRILLED")"; exit 0
  fi
  shift
elif [[ $MODE == drill && $# -eq 1 && ${TARGETS[*]} != "$1" ]]; then TARGETS=("$1") DRILLED=/dev/null; fi  # one of several: not the month's
[[ $MODE == run ]] || needs
mkdir -p -- "$RF_BACKUP_HOME"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rf-backup.XXXXXX")"; trap 'rm -rf -- "${WORK:?}"' EXIT
[[ $MODE != run && $MODE != status && $MODE != drill ]] || ((${#TARGETS[@]})) || die "no target yet: bash termux/rf-backup.sh --install TARGET (see --help)"
case $MODE in
  run) do_run ;;
  status) printf '── RightsFrames backups %s ──\n' "$RF_BACKUP_VERSION"; rc=0; py status "${TARGETS[@]}" | render || rc=$?; exit "$rc" ;;
  drill) do_drill ;;
  restore) do_restore "$@" ;;
  --install) do_install "$@" ;;
esac
