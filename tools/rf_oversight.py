#!/usr/bin/env python3
"""Records runs of tests, scans and AI agents in the ledger, and checks that record.

The command is termux/rf-oversight.sh; it reads the options, sets RF_DATA_DIR and
RF_OVERSIGHT_DIR, and calls this tool:

    rf_oversight.py run BASH UMASK SEAL LABEL COMMAND [ARGS...]
    rf_oversight.py verify | list N | show ID | close ID...

A run is two ledger entries. `oversight.start` is written before the command begins and
holds the public half of an Ed25519 key that exists only in the recorder's memory.
`oversight.run` is written when the command has ended, with the exit code and the SHA-256
of the whole output, signed with that key. So a run that is made to disappear leaves a
start without an end, and nothing else can write that end or change it later. While a run
is going, its recorder proves that it is alive by signing what verify sends it: one that
was frozen, or replaced by something that only looks alive, cannot. On a node that
publishes its anchors both entries are sealed at once (rf-daily.sh anchor), the start
before the command begins, so the public record covers it by then.

While the command runs, its output goes to a working file, which is what is left if the
recorder is killed, and to a copy without a name, which the command cannot reach. The log
that is kept is always the one the recorder wrote, whatever was done to the working file.
"""
from __future__ import annotations

import contextlib
import ctypes
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core import rf_core, rf_durable  # noqa: E402  (finds the ledger through RF_DATA_DIR)

START, RUN, CLOSED = 'oversight.start', 'oversight.run', 'oversight.closed'
HOME = Path(os.environ.get('RF_OVERSIGHT_DIR') or Path.home() / '.rightsframes' / 'oversight')
LOGS = HOME / 'logs'
DAILY = ROOT / 'termux' / 'rf-daily.sh'
DAILY_HOME = Path(os.environ.get('RF_DAILY_HOME') or Path.home() / '.rightsframes' / 'daily')
WORKING_FILE = re.compile(r'\.run\.[A-Za-z0-9_]{1,32}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
COMMAND = os.environ.get('RF_OVERSIGHT_COMMAND') or 'rf oversight'  # what this phone calls it
PR_SET_DUMPABLE = 4
SEAL_LIMIT = 180  # seconds the command waits for its start to be sealed
ANSWER_LIMIT = 5  # seconds a recorder has to show that it is alive
CLOSED_SHOWN = dt.timedelta(days=30)


def say(text: str) -> None:
    """A line on stderr. The terminal may be gone by now, which must not stop the recording."""
    with contextlib.suppress(OSError):
        os.write(2, f'rf-oversight: {text}\n'.encode(errors='replace'))


def plain(text: object, limit: int = 200) -> str:
    """Safe to print and to store: a label could otherwise carry codes that rewrite the screen."""
    return ''.join(c if c.isprintable() else '?' for c in str(text))[:limit]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    with open(path, 'rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def append(kind: str, payload: dict) -> int:
    """Append to the ledger; a sync or an anchor may keep it busy for a moment."""
    for attempt in range(6):
        try:
            return rf_core.append_entry(kind, payload)['id']
        except sqlite3.OperationalError as exc:
            if 'locked' not in str(exc) or attempt == 5:
                raise
            time.sleep(1)
    raise AssertionError('unreachable')


# --------------------------------------------------------------- a run's own key ---
def result_bytes(payload: dict) -> bytes:
    """What a recorder signs of a run's end."""
    rest = {k: v for k, v in payload.items() if k != 'signature'}
    return b'rf.oversight.run.v1\n' + json.dumps(rest, sort_keys=True, separators=(',', ':')).encode()


def alive_bytes(challenge: bytes) -> bytes:
    """What it signs for whoever asks. Unlike any end, so that no question gets an end signed."""
    return b'rf.oversight.alive.v1\n' + challenge


def signed(start: dict, message: bytes, signature: Any) -> bool:
    """Whether the recorder that wrote this start signed the message."""
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(start['run_key'])).verify(bytes.fromhex(signature), message)
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False
    return True


def address(run_key: object) -> str:
    """Where a run's recorder answers: a socket without a file, which goes when its process does."""
    return f'\0rf-oversight-{run_key}'


def answer(key: Ed25519PrivateKey, listener: socket.socket) -> None:
    while True:
        with contextlib.suppress(OSError), listener.accept()[0] as caller:
            caller.settimeout(ANSWER_LIMIT / 2)
            caller.send(key.sign(alive_bytes(caller.recv(64))))


def going(run: dict) -> bool:
    """Whether this run's recorder is alive."""
    challenge = secrets.token_bytes(32)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as line:
            line.settimeout(ANSWER_LIMIT)
            line.connect(address(run['start'].get('run_key')))
            line.send(challenge)
            return signed(run['start'], alive_bytes(challenge), line.recv(64).hex())
    except (OSError, ValueError):
        return False


# ------------------------------------------------------------------ the record ---
def names_a_log(data: dict) -> bool:
    return bool(DIGEST.match(str(data.get('log_sha256')))) and isinstance(data.get('log_bytes'), int)


def recorded() -> dict[int, dict]:
    """Every run by its number: that of its start, or of its only entry if it has no other."""
    conn = sqlite3.connect(f'file:{rf_core.DB_PATH}?mode=ro', uri=True)
    try:
        rows = conn.execute('SELECT id, ts, entry_type, payload FROM ledger_entries '
                            'WHERE entry_type IN (?, ?, ?) ORDER BY id', (START, RUN, CLOSED)).fetchall()
    finally:
        conn.close()
    runs: dict[int, dict] = {}
    starts = False
    for entry, ts, kind, payload in rows:
        data = json.loads(payload)
        data = data if isinstance(data, dict) else {}
        whole = kind == RUN and names_a_log(data) and isinstance(data.get('exit_code'), int)
        starts = starts or kind == START
        begun = data.get('start_entry')
        run = runs.get(begun) if kind != START and isinstance(begun, int) else None
        if run is None:
            # Runs recorded before starts were have one entry, made at their end. Any other
            # end or closing without a start is not something a recorder here wrote.
            old = whole and begun is None and not starts
            runs[entry] = {'id': entry, 'ts': ts, 'label': plain(data.get('label')), 'start': data,
                           'end': data if old else None, 'end_entry': entry, 'end_ts': ts,
                           'closed': None, 'false': [], 'made_up': kind != START and not old}
        elif kind == CLOSED:
            run['closed_ts'], run['false'] = ts, []
            if not (run['closed'] and names_a_log(run['closed'])):  # what was kept first stays checked
                run['closed'] = data
        elif whole and run['end'] is None and signed(run['start'], result_bytes(data), data.get('signature')):
            run.update(end=data, end_entry=entry, end_ts=ts)
        else:
            run['false'].append(entry)
    for run in runs.values():
        if (log := kept_log(run)) and (left := working_file(run)):  # a recorder that ended before it could do this
            put_away(left, log)
    return runs


def put_away(path: Path, log: dict) -> None:
    """Give a working file, now that the ledger names what is in it, the name under which it is kept.
    Whoever looks at the run next does this if it cannot be done now."""
    with contextlib.suppress(OSError):
        if path.stat().st_size == log['log_bytes'] and file_sha256(path) == log['log_sha256']:
            os.replace(path, kept := LOGS / f'{log["log_sha256"]}.log')
            kept.chmod(0o400)
            rf_durable.sync_folder(LOGS)


def log_state(log: dict) -> tuple[str, Path]:
    path = LOGS / f'{log["log_sha256"]}.log'
    if not path.is_file():
        return 'DELETED', path
    same = path.stat().st_size == log['log_bytes'] and file_sha256(path) == log['log_sha256']
    return 'intact' if same else 'CHANGED', path


def kept_log(run: dict) -> dict | None:
    """The entry that names this run's log: its end, or its closing if part of a log was left."""
    if run['end']:
        return run['end']
    return run['closed'] if run['closed'] and names_a_log(run['closed']) else None


def working_file(run: dict) -> Path | None:
    """What a killed recorder left of the log: only ever a plain file of its own in the log folder."""
    name = str(run['start'].get('working_log'))
    path = LOGS / name
    return path if WORKING_FILE.match(name) and path.is_file() and not path.is_symlink() else None


def outcome(run: dict) -> str:
    if run['end']:
        return f'exit {run["end"]["exit_code"]}'
    if run['closed']:
        return 'closed'
    if run['made_up']:
        return 'FALSE'
    if 'going' not in run:  # asked once: one that is frozen takes its time not to answer
        run['going'] = going(run)
    return 'running' if run['going'] else 'NO END'


def findings(run: dict) -> list[str]:
    """What is wrong with a run and has not been closed."""
    name = f'run #{run["id"]} {run["label"]}'
    found = []
    if outcome(run) == 'FALSE':
        found.append(f'FALSE     entry #{run["id"]} claims to record a run, but no recorder here wrote it')
    if outcome(run) == 'NO END':
        found.append(f'NO END    {name}, started {run["ts"][:19]}Z: its recorder stopped before the run ended')
    if run['end'] and run['end'].get('log_touched') and not run['closed']:
        found.append(f'TOUCHED   {name}: something changed or deleted its log while it ran; the true one was kept')
    found += [f'FALSE     entry #{entry} claims the end of {name}, but its recorder did not write it'
              for entry in run['false']]
    return found


def verify() -> int:
    ok, reason = rf_core.verify_chain()
    print(('ledger    ' if ok else 'LEDGER    BROKEN: ') + reason)
    runs = recorded().values()
    bad = logs = 0
    to_close, tally = [], {'running': 0, 'NO END': 0, 'closed': 0, 'FALSE': 0}
    recently = (dt.datetime.now(dt.timezone.utc) - CLOSED_SHOWN).isoformat()
    for run in runs:
        name, how, log = f'run #{run["id"]} {run["label"]}', outcome(run), kept_log(run)
        if log:
            logs += 1
            what, path = log_state(log)
            if what != 'intact':
                bad += 1
                failing = f' (a FAILING run, exit {log["exit_code"]})' if log.get('exit_code') else ''
                print(f'{what:9} {name}{failing}, recorded {run["end_ts"]}: {path}')
        if how == 'running':
            print(f'running   {name}, since {run["ts"][:19]}Z')
        if run['closed'] and run['closed_ts'] > recently:
            what = ('no recorder here wrote it' if run['made_up'] else 'it had no end' if not run['end']
                    else 'its log had been touched' if run['end'].get('log_touched') else 'its end was written twice')
            print(f'closed    {name}, {run["ts"][:19]}Z: {what}; closed {run["closed_ts"][:19]}Z')
        if found := findings(run):
            print('\n'.join(found))
            to_close.append(run['id'])
        if how in tally:
            tally[how] += 1
    extra = ''.join(f', {count} {word}' for count, word in
                    ((tally['running'], 'running'), (tally['NO END'], 'without an end'), (tally['closed'], 'closed'))
                    if count)
    print(f'runs      {len(runs) - tally["FALSE"]} recorded, {logs - bad} logs intact, {bad} missing or changed{extra}')
    if to_close:
        numbers = ' '.join(map(str, to_close))
        print(f'look      {COMMAND} show {to_close[0]}   (what it printed)\n'
              f'then      {COMMAND} close {numbers}   (once you know what happened)')
    return 0 if ok and not (bad or to_close) else 1


def list_runs(count: str) -> int:
    for run in list(recorded().values())[-int(count):]:
        log = kept_log(run)
        what = log_state(log)[0] if log else ''
        note = ' (its log was touched while it ran)' if (run['end'] or {}).get('log_touched') else ''
        print(f'#{run["id"]:<6} {run["ts"][:19]}  {outcome(run):8} {what:8} {run["label"]}{note}')
    return 0


def find(number: str) -> dict | None:
    """A run by its number, or by the entry made at its end."""
    runs = recorded()
    run = runs.get(int(number)) or next((r for r in runs.values() if r['end_entry'] == int(number)), None)
    if run is None:
        say(f'no recorded run #{number}')
    return run


def show(number: str) -> int:
    run = find(number)
    if run is None:
        return 1
    log = kept_log(run)
    if log:
        what, path = log_state(log)
        if what != 'intact':
            say(f'run #{run["id"]} log is {what}: {path}')
            return 1
    else:
        working = working_file(run)
        if working is None:
            say(f'run #{run["id"]} left no log')
            return 1
        path = working
        say(f'run #{run["id"]} is still going; so far:' if outcome(run) == 'running' else
            f'run #{run["id"]} has no end; this is what is left, and it may have been changed:')
    with open(path, 'rb') as handle, contextlib.suppress(BrokenPipeError):
        left = os.fstat(handle.fileno()).st_size  # not to the end: a run that shows itself adds to it
        while left and (data := handle.read(min(left, 1 << 20))):
            sys.stdout.buffer.write(data)
            left -= len(data)
        sys.stdout.buffer.flush()
    return 0


def close(*numbers: str) -> int:
    """Settle what verify found about a run, once a person has looked. It stays on the record."""
    failed = 0
    for number in numbers:
        run = find(number)
        if run is None or not findings(run):
            if run is not None:
                say(f'run #{run["id"]} {"is still going" if outcome(run) == "running" else "has nothing to close"}')
            failed = 1
            continue
        payload = {'label': run['label'], 'start_entry': run['id']}
        path = None if run['end'] else working_file(run)
        if path:
            rf_durable.sync_file(path)  # the ledger names no log that a power loss could still take
            payload.update(log_sha256=file_sha256(path), log_bytes=path.stat().st_size)
        append(CLOSED, payload)
        if path:
            put_away(path, payload)
        print(f'run #{run["id"]} {run["label"]} closed' + ('; what it printed is kept' if path else ''))
    return failed


# ---------------------------------------------------------------- the recorder ---
class Log:
    """A run's output: hashed as it arrives, in the working file and in a copy without a name."""

    def __init__(self, handle, path: Path):
        self.path, self.working = path, handle
        self.copy = tempfile.TemporaryFile(dir=path.parent, buffering=0)
        self.hash, self.size = hashlib.sha256(), 0
        self.failed: dict[Any, OSError] = {}

    def write(self, data: bytes) -> None:
        self.hash.update(data)
        self.size += len(data)
        for handle in (self.copy, self.working):
            left = memoryview(data)
            try:
                while left and handle not in self.failed:
                    left = left[handle.write(left):]
            except OSError as exc:  # a full disk: go on showing the output, but this log is not whole
                self.failed[handle] = exc

    def _untouched(self) -> bool:
        try:
            return (os.path.samestat(os.lstat(self.path), os.fstat(self.working.fileno()))
                    and file_sha256(self.path) == self.hash.hexdigest())
        except OSError:
            return False

    def keep(self) -> bool:
        """Bring the whole log to the disk: in the working file, or, if that was touched, from the copy
        to where verify looks for it. Say whether it was touched."""
        kept = self.path.with_name(f'{self.hash.hexdigest()}.log')
        touched = self.working not in self.failed and not self._untouched()
        if self.working not in self.failed and not touched:
            os.fsync(self.working.fileno())
        elif self.copy not in self.failed:
            self.copy.seek(0)
            kept.parent.mkdir(parents=True, exist_ok=True)
            part = kept.with_suffix('.part')
            try:
                with open(part, 'wb') as handle:
                    shutil.copyfileobj(self.copy, handle)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(part, kept)
            finally:
                part.unlink(missing_ok=True)
            kept.chmod(0o400)
            rf_durable.sync_folder(kept.parent)
        else:
            raise self.failed[self.copy]
        return touched

    def put_away(self, entry: dict) -> None:
        """Once the ledger has the run: its log has its name from now on, and what was touched goes."""
        put_away(self.path, entry)
        with contextlib.suppress(OSError):
            self.path.unlink()


def echo(data: bytes) -> bool:
    """Show the output as usual. False once nobody reads it: | head left, or the terminal closed."""
    left = memoryview(data)
    while left:
        try:
            left = left[os.write(1, left):]
        except BlockingIOError:
            select.select([], [1], [], 1)
        except OSError:
            return False
    return True


def hide_from_command() -> None:
    """Keep this process's memory (the run's key) and open files (the copy) from other processes."""
    with contextlib.suppress(Exception):  # Linux and Android only
        ctypes.CDLL(None).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)


def _seal(bash: str) -> str:
    env = {**os.environ, 'RF_DAILY_RETRY_DELAYS': ''}  # what is not pushed goes out with the next anchor
    status = DAILY_HOME / 'last-anchor.json'
    try:
        before = status.stat().st_mtime_ns if status.exists() else None
        with tempfile.TemporaryFile() as output:  # not a pipe: the seal may outlive this process
            code = subprocess.run([bash, str(DAILY), 'anchor'], stdin=subprocess.DEVNULL, stdout=output,
                                  stderr=subprocess.STDOUT, env=env, start_new_session=True, check=False).returncode
            output.seek(0)
            said = output.read().decode(errors='replace').split('\n')
        last = {}
        if status.exists() and status.stat().st_mtime_ns != before:
            last = json.loads(status.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        return f'NOT sealed: {exc}'
    why = last.get('message') or next((line for line in reversed(said) if line.strip()), f'exit {code}')
    if last.get('published_commit'):
        return f'sealed as anchor #{last["anchor_seq"]}, public' + (f' (needs attention: {why})' if code else '')
    if last.get('anchor_seq'):
        return f'sealed as anchor #{last["anchor_seq"]} on this phone, NOT public yet: {why}'
    return f'NOT sealed: {why}'


def seal(bash: str, asked: threading.Event, limit: float = float('inf')) -> str:
    """Anchor and publish what the ledger holds now; what came of it, in words."""
    result: list[str] = []
    worker = threading.Thread(target=lambda: result.append(_seal(bash)), daemon=True)
    deadline = time.monotonic() + limit
    worker.start()
    while worker.is_alive() and not asked.is_set() and time.monotonic() < deadline:
        worker.join(0.2)
    return result[0] if result else 'still sealing, which goes on by itself'


def run_command(bash: str, umask: str, number: int, command: tuple[str, ...], log: Log,
                asked: threading.Event) -> int:
    """Run the command as if it had been typed, and record all it prints; its exit code."""
    source, sink = os.pipe()
    ended, code = threading.Event(), [126]

    def work() -> None:
        try:
            code[0] = subprocess.run([bash, '-c', '"$@"', 'rf-oversight', *command], stdout=sink, stderr=sink,
                                     env={**os.environ, 'RF_OVERSIGHT_RUN': str(number)}, umask=int(umask, 8),
                                     check=False).returncode
        except (OSError, ValueError) as exc:
            say(f'cannot start the command: {exc}')
        finally:
            os.close(sink)
            asked.clear()  # a Ctrl-C until now was for the command
            ended.set()

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    showing, told = True, False
    while not (ended.is_set() and asked.is_set()):
        if select.select([source], [], [], 1)[0]:
            data = os.read(source, 65536)
            if not data:
                break
            log.write(data)
            showing = showing and echo(data)
        elif ended.is_set() and not told:
            told = True
            say('the command has ended, but something it started still holds its output; '
                'recording that too (Ctrl-C stops)')
    else:  # Ctrl-C after the command ended: what is in the pipe already still counts
        data, until = b'?', time.monotonic() + 1
        while data and time.monotonic() < until and select.select([source], [], [], 0)[0]:
            data = os.read(source, 65536)
            log.write(data)
            showing = showing and echo(data)
        if data:
            log.write(b'\n# something the command started was still running; not recorded any further\n')
    worker.join()
    os.close(source)
    return code[0] if code[0] >= 0 else 128 - code[0]


def run(bash: str, umask: str, seal_it: str, label: str, *command: str) -> int:
    program, name = plain(os.path.basename(command[0])), ''
    hide_from_command()
    key = Ed25519PrivateKey.generate()
    run_key = key.public_key().public_bytes_raw().hex()
    try:
        with contextlib.suppress(OSError):  # without it, verify says NO END until this run has ended
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            listener.bind(address(run_key))
            listener.listen()
            threading.Thread(target=answer, args=(key, listener), daemon=True).start()
        outer = recorded().get(int(os.environ.get('RF_OVERSIGHT_RUN') or 0))
        # The end of a run that this one is part of covers this one too.
        sealing = seal_it == 'yes' and not (outer and going(outer)) and (DAILY_HOME / 'last-run.json').is_file()
        rf_durable.make_folder(LOGS)
        quoted = subprocess.run([bash, '-c', 'printf "%q " "$@"', '_', *command], capture_output=True, check=True).stdout
        about = {'label': plain(label) or program, 'program': program, 'command_sha256': sha256(quoted)}
        descriptor, name = tempfile.mkstemp(prefix='.run.', dir=LOGS)
        log = Log(os.fdopen(descriptor, 'wb', buffering=0), Path(name))
        rf_durable.sync_folder(LOGS)
        number = append(START, {**about, 'run_key': run_key, 'working_log': os.path.basename(name)})
    except Exception as exc:  # whatever is wrong with the ledger or the folder, nothing runs unrecorded
        say(f'cannot record this run, so nothing was run: {exc}')
        if name:
            os.unlink(name)
        return 1

    asked, caught = threading.Event(), []

    def on_signal(received, _frame) -> None:
        caught.append(received)
        asked.set()

    # The command decides what a Ctrl-C does to it; the recorder stays until it has the end.
    for one in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(one) != signal.SIG_IGN:  # nohup, or a job in the background
            signal.signal(one, on_signal)

    sealed = 'not sealed yet: the next anchor covers it'
    if sealing:
        say(f'run #{number}: sealing its start first, so that it cannot disappear '
            f'(up to a minute; --no-seal skips it)')
        sealed = seal(bash, asked, limit=SEAL_LIMIT)
        say(f'run #{number}: start {sealed}')
    started = utc()
    log.write(b'# rf-oversight run\n' + ''.join(f'# {line}\n' for line in (
        f'label: {about["label"]}', f'number: {number}, start {sealed}', f'started: {started}',
        f'cwd: {plain(os.environ.get("PWD", "?"), 4096)}')).encode() + b'# command: ' + quoted + b'\n\n')
    if asked.is_set():
        code = 128 + caught[-1]
        log.write(b'# never started: stopped before the command began\n')
        sealing = False
    else:
        code = run_command(bash, umask, number, command, log, asked)
    ended = utc()
    log.write(f'\n# exit code: {code}\n# ended: {ended}\n'.encode())
    try:
        touched = log.keep()
    except OSError as exc:
        say(f'run #{number} finished (exit {code}) but its log could NOT be written in full ({exc}): not recorded; '
            f'the part written is in {name}, and {COMMAND} close {number} closes the run')
        return code or 1
    entry = {**about, 'exit_code': code, 'started_at': started, 'ended_at': ended, 'log_sha256': log.hash.hexdigest(),
             'log_bytes': log.size, 'start_entry': number}
    if touched:
        entry['log_touched'] = True
        say(f'run #{number}: something changed or deleted its log while it ran. The true one was kept, '
            f'and the ledger says so')
    entry['signature'] = key.sign(result_bytes(entry)).hex()
    try:
        append(RUN, entry)
    except Exception as exc:  # the working file is left for rf oversight show and close
        say(f'run #{number} finished (exit {code}) but could NOT be recorded in the ledger: {exc}')
        return code or 1
    log.put_away(entry)
    say(f'run #{number} recorded, exit {code}, log {log.hash.hexdigest()}')
    if sealing:
        asked.clear()
        say(f'run #{number}: sealing its result (Ctrl-C leaves that to finish by itself)')
        say(f'run #{number}: result {seal(bash, asked)}')
    return code


def main(argv: list[str]) -> int:
    actions: dict[str, Callable[..., int]] = {'run': run, 'verify': verify, 'list': list_runs, 'show': show, 'close': close}
    if not argv or argv[0] not in actions:
        print(__doc__, file=sys.stderr)
        return 1
    return actions[argv[0]](*argv[1:])


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
