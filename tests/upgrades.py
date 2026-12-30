#!/usr/bin/env python3
"""The data of every older release, taken over by this version: python tests/upgrades.py [v0.7.0 ...]

For each release since 0.1.3 it takes that release's own program out of this repository's history,
installs the packages of the release's own lock file for it, and has it do what its users had it do:
let a program in, take its entries through the API, sign, pin, export, prove, seal and replace its
keys, and make backups. This version then gets a copy of that data directory as it is, and

- finds every entry and every anchor as the old release left it, and still has them at the end;
- lets the same program in with the same token, and gives a repeated request its old answer;
- goes on by itself, signing in the API as on a phone: entries, anchors, proofs from the old
  anchors to the new ones, new keys;
- goes on as the server edition: the database gets its own folder, an operator signs, saves and
  publishes, and the record that the old release had published goes on in the same place;
- checks with today's verifier what the old release handed out, against the pins of that time;
- restores the backups that the old release made.

0.1.0 to 0.1.2 are left out: the prototypes of the first day signed anchors in a form that no later
release has read. It needs git with the tags of this repository, bash and PyPI.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FIRST = (0, 1, 3)
PASSPHRASE = 'a passphrase for throwaway test keys'
SCOPES = ['entries:write', 'ledger:read', 'anchor:create', 'evidence:export', 'admin:principals']
PAYLOADS = [{'n': 1, 'text': 'na\u00efve \u2713 \U0001f600 \u5f35', 'nested': {'z': [True, None], 'a': {}}},
            {'n': 2, 'floats': [0.1, -0.0, 1e300, 1 / 3], 'big': 2 ** 80}, {'n': 3, 'lines': 'a\r\nb\u2028c'}]
# Runs in the release's own folder and with its own packages: its API behind its own web server, and
# the requests that come in on standard input, one after the other.
SERVE = """
import base64, json, os, sys, threading, time, urllib.error, urllib.request
sys.path[:0] = ['.', 'core']
import uvicorn
from core.app import app
server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=0, log_level='error'))
serving = threading.Thread(target=server.run, daemon=True)
serving.start()
while not server.started: time.sleep(0.02)
port, answers = server.servers[0].sockets[0].getsockname()[1], []
for method, path, body, headers in json.load(sys.stdin):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(f'http://127.0.0.1:{port}{path}', data, {'Content-Type': 'application/json', **headers}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=120) as answer: got = answer.status, answer.read()
    except urllib.error.HTTPError as refused: got = refused.code, refused.read()
    answers.append([got[0], base64.b64encode(got[1]).decode()])
server.should_exit = True
serving.join(30)
print('ANSWERS ' + json.dumps(answers), flush=True)
"""
LET_IN = "import sys; sys.path[:0] = ['core']; import rf_auth; print('TOKEN ' + rf_auth.create_principal('writer', sys.argv[1:]))"


class Program:
    """One version of RightsFrames: its folder, its Python with its packages, and a data directory."""

    def __init__(self, name: str, folder: Path, python: str, data: Path, home: Path, sealed: bool = True) -> None:
        self.name, self.folder, self.python, self.data, self.home = name, folder, python, data, home
        home.mkdir(parents=True, exist_ok=True)
        self.env = {name: value for name, value in os.environ.items() if not name.startswith(('RF_', 'PYTHON'))}
        self.env |= {'RF_DATA_DIR': str(data), 'HOME': str(home), 'RF_STATE_DIR': str(home / 'state'), 'PYTHONUTF8': '1',
                     'PYTHONDONTWRITEBYTECODE': '1', 'RF_API_KEY': 'k' * 64}
        self.env |= {'RF_KEY_PASSPHRASE': PASSPHRASE} if sealed else {}

    def run(self, *args: object, codes: tuple[int, ...] = (0,), text: str = '', **env: str) -> str:
        done = subprocess.run([str(arg) for arg in args], cwd=self.folder, env=self.env | env, input=text, encoding='utf-8',
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900, check=False)
        if done.returncode not in codes:
            raise SystemExit(f'{self.name}: {" ".join(map(str, args))[:300]}: exit {done.returncode}\n{done.stdout[-6000:]}')
        return done.stdout

    def tool(self, *args: object, **more: Any) -> str:
        return self.run(self.python, *args, **more)

    def ask(self, token: str, *requests: tuple[Any, ...], **env: str) -> list[Any]:
        """Start the API, send these requests, and end it. Answers of 2xx only, except where a request names its own code."""
        wire = [(method, path, body, {'Authorization': f'Bearer {token}', **(headers or {})})
                for method, path, body, headers, _ in (request + (None,) * (5 - len(request)) for request in requests)]
        said = self.tool('-c', SERVE, text=json.dumps(wire), **env)
        answers = json.loads(re.search(r'^ANSWERS (.*)$', said, re.MULTILINE)[1])
        out = []
        for request, (code, body) in zip(requests, answers):
            wanted = request[4] if len(request) > 4 else None
            if code != wanted if wanted else not 200 <= code < 300:
                raise SystemExit(f'{self.name}: {request[0]} {request[1]}: {code} {base64.b64decode(body)[:500]!r}')
            raw = base64.b64decode(body)
            out.append(raw if raw[:2] == b'PK' else json.loads(raw))
        return out

    def has(self, path: str) -> bool:
        return (self.folder / path).exists()


def git(*args: str, where: Path = ROOT) -> bytes:
    who = {f'GIT_{who}_{what}': 'x@example.org' for who in ('AUTHOR', 'COMMITTER') for what in ('NAME', 'EMAIL')}
    return subprocess.run(['git', *args], cwd=where, env=os.environ | who | {'GIT_CONFIG_GLOBAL': os.devnull},
                          stdout=subprocess.PIPE, check=True).stdout


def version(tag: str) -> tuple[int, ...]:
    return tuple(int(part) for part in tag[1:].split('.'))


def releases() -> list[str]:
    tags = [tag for tag in git('tag', '--list', 'v*').decode().split() if re.fullmatch(r'v\d+\.\d+\.\d+', tag)]
    return sorted((tag for tag in tags if version(tag) >= FIRST), key=version)


def packages_of(folder: Path, at: Path) -> str:
    """A Python with exactly the packages of this release's lock file."""
    subprocess.run([sys.executable, '-m', 'venv', str(at)], check=True)
    python = str(at / 'bin' / 'python')
    subprocess.run([python, '-m', 'pip', 'install', '--quiet', '--disable-pip-version-check', '--no-deps', '--require-hashes',
                    '-r', str(folder / 'core' / 'requirements.txt')], check=True)
    return python


def lines(data: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in data.split(b'\n') if line]


def rows(data: Path) -> list[tuple[Any, ...]]:
    with contextlib.closing(sqlite3.connect(f'file:{data}/ledger.db?mode=ro', uri=True)) as conn:
        return conn.execute('SELECT id, ts, entry_type, payload, prev_hash, entry_hash FROM ledger_entries ORDER BY id').fetchall()


class Made:
    """What the old release leaves behind."""

    def __init__(self, tag: str, work: Path) -> None:
        self.tag, self.work, self.out = tag, work, work / 'handed-out'
        folder = work / 'program'
        folder.mkdir(parents=True)
        self.out.mkdir()
        archive = work / 'program.tar'
        archive.write_bytes(git('archive', tag))
        with tarfile.open(archive) as tar:
            tar.extractall(folder, filter='data')
        data = work / 'old'
        data.mkdir(mode=0o700)
        old = self.old = Program(tag, folder, packages_of(folder, work / 'packages'), data, work / 'home',
                                 sealed=(folder / 'core' / 'rf_keyseal.py').exists())
        self.pins, self.kit = work / 'node-pins.jsonl', None
        self.token = re.search(r'^TOKEN (\S+)$', old.tool('-c', LET_IN, *SCOPES), re.MULTILINE)[1]
        event = [('POST', '/v1/entries', {'entry_type': 'upgrade.event', 'payload': payload}) for payload in PAYLOADS]
        self.repeated = (*event[0], {'Idempotency-Key': 'the-same-request'})
        self.answer = old.ask(self.token, self.repeated, ('POST', '/v1/anchors', {}))[0]
        self.pin()
        old.ask(self.token, event[1], ('POST', '/v1/anchors', {}))
        self.pin()
        if old.has('tools/rf_rotate_keys.py'):
            self.kit = work / 'kit-2'
            old.tool('tools/rf_rotate_keys.py', 'prepare', '--kit', work / 'kit-1')
            old.tool('tools/rf_pin_anchor.py', 'pin', '--create-anchor', '--pins', self.pins)
            old.tool('tools/rf_rotate_keys.py', 'rotate', '--kit', work / 'kit-1', '--new-kit', self.kit)
            self.pin()
        if old.has('tools/rf_checkpoint.py'):
            old.tool('tools/rf_checkpoint.py', 'init')
        old.ask(self.token, event[2], ('POST', '/v1/anchors', {}))
        self.pin()
        if old.has('tools/rf_cose_roots.py'):
            old.tool('tools/rf_cose_roots.py', 'sign')
        self.hand_out()
        self.backups = work / 'backups'
        if old.has('termux/rf-backup.sh'):
            self.back_up()
        self.rows, self.anchors = rows(data), (data / 'anchors.jsonl').read_bytes()

    def pin(self) -> None:
        self.old.tool('tools/rf_pin_anchor.py', 'pin', '--pins', self.pins)

    def hand_out(self) -> None:
        """What a customer of that release got: a bundle and, since 0.4.0, a receipt and a proof."""
        requests, names = [('GET', '/v1/evidence/export')], ['bundle.zip']
        if self.old.has('core/rf_receipt.py'):
            requests += [('GET', '/v1/entries/2/receipt'), ('GET', '/v1/anchors/1/consistency')]
            names += ['receipt.json', 'consistency.json']
        for name, answer in zip(names, self.old.ask(self.token, *requests)):
            (self.out / name).write_bytes(answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    def back_up(self) -> None:
        state = self.old.home / 'state'
        state.mkdir(parents=True)
        shutil.copy(self.pins, state / 'node-pins.jsonl')
        self.backups.mkdir()
        self.old.run('bash', 'termux/rf-backup.sh', codes=(0, 2, 4), PYTHON=self.old.python, PREFIX=str(self.work / 'no'),
                     RF_BACKUP_TARGETS=str(self.backups), RF_PINS_FILE=str(state / 'node-pins.jsonl'))
        assert list(self.backups.glob('rf-backup-*.rfb')), 'the old release made no backup'


def same_so_far(made: Made, data: Path) -> None:
    """Every entry and anchor of the old release is still there, byte for byte, and comes first."""
    now = rows(data)
    assert now[:len(made.rows)] == made.rows and len(now) > len(made.rows), 'the entries are not those of the old release'
    assert (data / 'anchors.jsonl').read_bytes().startswith(made.anchors), 'the anchors are not those of the old release'


def verify(today: Program, pins: list[dict[str, Any]], path: Path, *kind: str) -> str:
    """The independent verifier of today accepts the file against these pins."""
    pinned = [f'--pin-anchor={pin["seq"]}:{pin["anchor_hash"]}' for pin in pins]
    return today.tool('-I', 'verifier/rf_verify.py', *kind, *pinned, path)


def goes_on_as_it_was(made: Made, today: Program, work: Path) -> None:
    """The way of a phone: the API signs, and the tools work on the same directory."""
    old, private = lines(made.pins.read_bytes()), {'content': {'name': 'A. Person'}}
    first, *entries, check, replay, new = today.ask(
        made.token, ('GET', '/v1/ledger/verify'), *[('GET', f'/v1/entries/{row[0]}') for row in made.rows], ('GET', '/v1/ledger/verify'),
        made.repeated, ('POST', '/v1/entries', {'entry_type': 'upgrade.after', 'payload': {'n': 4}, 'private': private}))
    assert first['ok'] and check['ok'], (first, check)
    assert [entry['entry_hash'] for entry in entries] == [row[5] for row in made.rows]
    assert replay == made.answer, 'a repeated request got another answer than before the upgrade'
    today.ask(made.token, ('POST', '/v1/anchors', {}))
    if not today.data.joinpath('signing_key_mldsa65.pem').exists() and not today.data.joinpath('signing_key_mldsa87.pem').exists():
        raise SystemExit(f'{made.tag}: no post-quantum key after the upgrade')
    kit = work / 'kit-new'
    if made.kit is None:
        today.tool('tools/rf_rotate_keys.py', 'prepare', '--kit', kit)
        today.tool('tools/rf_pin_anchor.py', 'pin', '--create-anchor', '--pins', work / 'pins.jsonl')
    else:
        kit = made.kit
    rotate = 'rotate' if today.data.joinpath('signing_key_mldsa87.pem').exists() else 'upgrade'
    today.tool('tools/rf_rotate_keys.py', rotate, '--kit', kit, '--new-kit', work / 'kit-after')
    # Anchors have carried a Merkle root, from which such a proof starts, since 0.4.0.
    start = next((pin for pin, anchor in zip(old, lines(made.anchors)) if 'merkle_root' in anchor), {'seq': len(old) + 1})
    *_, receipt, early, proof, bundle = today.ask(
        made.token, ('POST', '/v1/entries', {'entry_type': 'upgrade.after', 'payload': {'n': 5}}), ('POST', '/v1/anchors', {}),
        ('GET', f'/v1/entries/{new["id"]}/receipt'), ('GET', f'/v1/entries/{made.rows[1][0]}/receipt'),
        ('GET', f'/v1/anchors/{start["seq"]}/consistency'), ('GET', '/v1/evidence/export'))
    same_so_far(made, today.data)
    anchors = lines((today.data / 'anchors.jsonl').read_bytes())
    start, newest = anchors[start['seq'] - 1], anchors[-1]
    assert newest['schema'] == 'rf.anchor.v6'
    for name, content, kind, pins in (('receipt.json', receipt, ['--receipt'], [newest]), ('early.json', early, ['--receipt'], [newest]),
                                      ('consistency.json', proof, ['--consistency'], [start, newest]), ('bundle.zip', bundle, [], [*old, newest])):
        path = work / name
        path.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
        verify(today, pins, path, *kind)


def goes_on_as_a_server(made: Made, today: Program, work: Path) -> None:
    """The way of deploy/: prepare, then an operator beside an API that signs nothing."""
    bare, clone, secret = work / 'record.git', work / 'clone', work / 'passphrase'
    secret.write_text(PASSPHRASE)
    secret.chmod(0o600)
    git('init', '--quiet', '--bare', '--initial-branch=main', str(bare), where=work)
    git('clone', '--quiet', str(bare), str(clone), where=work)
    shutil.copy(made.pins, clone / 'node-pins.jsonl')
    git('add', '.', where=clone)
    git('commit', '--quiet', '-m', 'the record so far', where=clone)
    git('push', '--quiet', 'origin', 'HEAD:rf-node-pins', where=clone)
    env = {'RF_KEY_PASSPHRASE_FILE': str(secret), 'RF_PUBLISH_TO': str(bare), 'RF_BACKUP_TO': str(work / 'saved'), 'RF_TSA_URLS': ''}
    today.env.pop('RF_KEY_PASSPHRASE')
    operate = ('-m', 'core.operate')
    if b'BEGIN PRIVATE KEY' in (today.data / 'signing_key.pem').read_bytes():
        # 0.3.0 and older had no sealed keys. The operator signs with no others, and says what to do.
        assert 'seal it with tools/rf_seal_keys.py' in today.tool(*operate, 'once', codes=(4,), **env)
        today.tool('tools/rf_seal_keys.py', **env)
    today.tool(*operate, 'prepare', **env)
    today.tool(*operate, 'anchor', **env)
    today.ask(made.token, ('POST', '/v1/entries', {'entry_type': 'upgrade.after', 'payload': {'n': 4}}), RF_SIGNING='off')
    today.tool(*operate, 'anchor', **env)
    same_so_far(made, today.data)
    git('fetch', '--quiet', 'origin', where=clone)
    said = today.tool('tools/rf_buyer_check.py', '--repo', clone, '--remote', 'origin', '--branch', 'rf-node-pins', '--skip-github', '--skip-demo')
    assert 'VERIFIED' in said, said
    before, now = made.pins.read_bytes(), git('show', 'origin/rf-node-pins:node-pins.jsonl', where=clone)
    assert now.startswith(before) and len(lines(now)) > len(lines(before)), now


def restores(made: Made, today: Program) -> int:
    """The backups of the old release open here, and hold its whole record. Returns how many there were."""
    backups = sorted(made.backups.glob('rf-backup-*.rfb'))
    for backup in backups:
        place = made.work / f'restored-{backup.stem}'
        said = today.tool('tools/rf_backup.py', 'restore', backup, made.pins, place / 'proof',
                          RF_DATA_DIR=str(place / 'node'), RF_STATE_DIR=str(place / 'state'))
        back = rows(place / 'node')
        assert len(back) >= len(made.rows) - 1 and back == made.rows[:len(back)], said  # the last one names the backup itself
        assert (place / 'node' / 'anchors.jsonl').read_bytes() == made.anchors, said
    return len(backups)


def upgrade(tag: str, work: Path) -> str:
    made = Made(tag, work / 'made')
    pins = lines(made.pins.read_bytes())
    kept = hashlib.sha256(made.anchors).hexdigest()
    for way in (goes_on_as_it_was, goes_on_as_a_server):
        there = work / way.__name__
        there.mkdir()
        shutil.copytree(made.old.data, there / 'node')
        way(made, Program(f'this version, with the data of {tag}', ROOT, sys.executable, there / 'node', there / 'home'), there)
    today = Program(f'this version, with what {tag} handed out', ROOT, sys.executable, work / 'none', work / 'home')
    for name, kind, against in (('bundle.zip', [], pins), ('receipt.json', ['--receipt'], pins[-1:]),
                                ('consistency.json', ['--consistency'], [pins[0], pins[-1]])):
        if (made.out / name).exists():
            verify(today, against, made.out / name, *kind)
    restored = restores(made, today)
    assert hashlib.sha256((made.old.data / 'anchors.jsonl').read_bytes()).hexdigest() == kept
    forms = sorted({anchor['schema'][3:] for anchor in lines(made.anchors)})
    return (f'{tag}: {len(made.rows)} entries, {len(pins)} pins, {", ".join(forms)}: taken over'
            + (f', and {restored} backup restored' if restored else ''))


def main(argv: list[str]) -> int:
    tags = argv or releases()
    if not tags:
        raise SystemExit('no release tags here: git fetch --tags')
    with tempfile.TemporaryDirectory(prefix='rf-upgrades-') as tmp, ThreadPoolExecutor(os.cpu_count() or 2) as pool:
        for said in pool.map(lambda tag: upgrade(tag, Path(tmp, tag)), tags):
            print(said, flush=True)
    print(f'UPGRADES={len(tags)} RELEASES: PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
