"""Many clients at once, and a server that is killed: one order explains every answer.

Porcupine, a checker for linearizability that others wrote, looks for that order (tests/outside/order).
It has to be one in which each request had its effect at one moment between the call and the answer.
So nothing that was confirmed is ever missing afterwards, nothing is there twice, no answer comes
from a state that the ledger never had or had left behind, and nothing in it ever changes.

RF_TEST_ORDER_SECONDS (default 4) is how long the clients work at least, RF_TEST_ORDER_SEED what they do.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import random
import sys
import threading
import time
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_auth, rf_core  # noqa: E402
from outside_programs import answers, free_port, needs, program, run  # noqa: E402

pytestmark = needs('order')

SECONDS = float(os.environ.get('RF_TEST_ORDER_SECONDS') or 4)
SEED = int(os.environ.get('RF_TEST_ORDER_SEED') or 1)
CLIENTS = 12
FOREVER = 2 ** 62


class Node:
    def __init__(self, folder: Path):
        self.folder, self.port = folder, free_port()
        self.env = {**os.environ, 'RF_DATA_DIR': str(folder / 'data'), 'RF_PORT': str(self.port),
                    'RF_KEY_PASSPHRASE': 'a passphrase for a test', 'RF_SIGNATURE_SUITE': 'v5'}
        self.tokens = [rf_auth.create_principal(f'client-{number}', ['entries:write', 'ledger:read', 'anchor:create'])
                       for number in range(CLIENTS)]
        self.start()

    def start(self) -> None:
        self.server = program('core.serve', self.env, self.folder / 'log')
        self.server.start()
        deadline = time.monotonic() + 30
        while not answers(self.port)():
            assert self.server.is_alive() and time.monotonic() < deadline, (self.folder / 'log').read_text()
            time.sleep(0.02)

    def kill(self) -> None:
        self.server.kill()  # SIGKILL: it gets no chance to finish anything
        self.server.join()


class Client:
    """One client that does one thing after another, and writes down when and what it was told."""

    def __init__(self, node: Node, number: int, seed: int):
        self.node, self.number, self.rng = node, number, random.Random(f'{seed}-{number}')
        self.told: list[dict] = []
        self.sent: list[tuple[str, dict, str, dict]] = []  # path, body, key, and what the answer said
        self.known = 0  # the newest entry it has heard of
        self.connection: http.client.HTTPConnection | None = None

    def ask(self, method: str, path: str, body: dict | None = None, key: str | None = None) -> tuple[int, dict]:
        if self.connection is None:
            self.connection = http.client.HTTPConnection('127.0.0.1', self.node.port, timeout=30)
        headers = {'Authorization': f'Bearer {self.node.tokens[self.number]}', 'Content-Type': 'application/json',
                   **({'Idempotency-Key': key} if key else {})}
        try:
            self.connection.request(method, path, None if body is None else json.dumps(body), headers)
            answer = self.connection.getresponse()
            return answer.status, json.loads(answer.read())
        except (OSError, http.client.HTTPException, ValueError) as exc:
            self.connection.close()
            self.connection = None
            raise ConnectionError(str(exc)) from exc

    def note(self, kind: str, call: int, first: int, count: int, hashes: list[str], more: bool | None = None,
             back: int | None = None) -> None:
        self.told.append({'client': self.number, 'call': call, 'return': back or time.monotonic_ns(), 'kind': kind, 'first': first,
                          'count': count, 'hashes': hashes, 'more': more})
        self.known = max(self.known, first + len(hashes) - 1, count if kind == 'head' else 0)

    def write(self, path: str, body: dict, key: str, kind: str = 'add') -> None:
        """Send this until there is an answer. The key sees to it that it is carried out once."""
        call, deadline = time.monotonic_ns(), time.monotonic() + 60
        while True:
            try:
                status, told = self.ask('POST', path, body, key)
                break
            except ConnectionError:
                assert time.monotonic() < deadline, 'the server did not come back'
                time.sleep(0.02)
        assert status in (200, 201) if kind == 'add' else status == 200, (status, told)
        if path.endswith('batch'):
            first, hashes = told['first_id'] - 1, ['', *(entry['entry_hash'] for entry in told['entries'])]
        else:
            first, hashes = told['id'] - 1, [told['prev_hash'], told['entry_hash']]
        self.note(kind, call, first, len(hashes), hashes)  # with the entry before it, that says who did
        if kind == 'add':
            self.sent.append((path, body, key, told))
        else:
            assert told == next(before for *_, known, before in self.sent if known == key), 'another answer than before'

    def do(self, step: int) -> None:
        what, call = self.rng.random(), time.monotonic_ns()
        if what < 0.4:
            self.write('/v1/entries', self.entry(step), f'client-{self.number}-{step:06d}')
        elif what < 0.5:
            entries = [self.entry(step, part) for part in range(self.rng.randint(1, 5))]
            self.write('/v1/entries/batch', {'entries': entries}, f'client-{self.number}-{step:06d}')
        elif what < 0.55 and self.sent:
            path, body, key, _ = self.rng.choice(self.sent)
            self.write(path, body, key, 'again')
        elif what < 0.75:
            status, told = self.ask('GET', '/v1/ledger/head')
            assert status == 200, told
            self.note('head', call, 0, told['ledger_count'], [told['ledger_head']])
        elif what < 0.9:
            number = max(1, self.known + self.rng.randint(-3, 4))
            status, told = self.ask('GET', f'/v1/entries/{number}')
            assert status in (200, 404), told
            self.note('read', call, number, 1, [told['entry_hash']] if status == 200 else [])
        else:
            after, limit = max(0, self.known - self.rng.randint(0, 5)), self.rng.randint(1, 6)
            status, told = self.ask('GET', f'/v1/ledger/entries?after_id={after}&limit={limit}')
            assert status == 200, told
            self.note('read', call, after + 1, limit, [entry['entry_hash'] for entry in told['entries']],
                      told['next_after_id'] is not None)

    def entry(self, step: int, part: int = 0) -> dict:
        return {'entry_type': 'evt', 'payload': {'client': self.number, 'step': step, 'part': part}}

    def work(self, over: threading.Event) -> None:
        step = 0
        while not over.is_set():
            step += 1
            try:
                self.do(step)
            except ConnectionError:
                time.sleep(0.02)  # nobody told it anything: a request that only reads is forgotten


class Signer(Client):
    """Asks for anchors. An anchor signs a state that the ledger has at that moment, or had since the call."""

    def do(self, step: int) -> None:
        call = time.monotonic_ns()
        status, told = self.ask('POST', '/v1/anchors')
        assert status == 201, told
        self.note('head', call, 0, told['ledger_count'], [told['ledger_head']])


class Operator(Client):
    """Writes into the same ledger from another process, as the operator and the tools do."""

    def do(self, step: int) -> None:
        call = time.monotonic_ns()
        entry = rf_core.append_entry('evt', {'operator': step})
        self.note('add', call, entry['id'], 1, [entry['entry_hash']])
        time.sleep(self.rng.random() / 50)


def enough(answers: list[dict]) -> bool:
    """Some answers of every kind, and more single writes over the network than there are clients to be in each other's way."""
    kinds = Counter(answer['kind'] for answer in answers)
    singles = sum(answer['kind'] == 'add' and answer['count'] == 2 for answer in answers)
    return min(kinds[kind] for kind in ('add', 'again', 'head', 'read')) >= 10 and singles >= 4 * CLIENTS


def history(folder: Path, kills: int) -> dict:
    """What all of them were told while they worked at the same time, and the ledger at the end."""
    node, over = Node(folder), threading.Event()
    try:
        status, told = Client(node, 2, 0).ask('GET', '/v1/ledger/head')
        assert status == 200, told
        start = told['ledger_count']
        clients = [(Signer if number == 0 else Operator if number == 1 else Client)(node, number, SEED) for number in range(CLIENTS)]
        begun, failed = time.monotonic(), []

        def work(client: Client) -> None:
            try:
                client.work(over)
            except BaseException as exc:
                failed.append(f'{type(client).__name__} {client.number}: {type(exc).__name__}: {exc}')

        threads = [threading.Thread(target=work, args=(client,)) for client in clients]
        for thread in threads:
            thread.start()
        rng = random.Random(SEED)
        for moment in sorted(rng.uniform(0.1, 0.9) * SECONDS for _ in range(kills)):
            time.sleep(max(0.0, begun + moment - time.monotonic()))
            node.kill()
            node.start()
        # However slow this machine is: until there is something to look at.
        while not failed and (time.monotonic() < begun + SECONDS or not enough([answer for client in clients for answer in client.told])):
            assert time.monotonic() < begun + SECONDS + 90, 'the clients get nothing done'
            time.sleep(0.1)
        over.set()
        for thread in threads:
            thread.join()
        assert not failed, failed
        reader, chain = Client(node, 2, 0), []
        while True:
            status, told = reader.ask('GET', f'/v1/ledger/entries?after_id={len(chain)}&limit=1000')
            assert status == 200, told
            chain += told['entries']
            if told['next_after_id'] is None:
                break
    finally:
        over.set()
        node.kill()
    told = [answer for client in clients for answer in client.told]
    # The entry that says who asked for an anchor: its number is in no answer, nor when it was written.
    told += [{'client': 0, 'call': 0, 'return': FOREVER, 'kind': 'add', 'first': entry['id'], 'count': 1, 'hashes': ['']}
             for entry in chain[start:] if entry['entry_type'] == 'audit.api' and '"anchor.create"' in entry['payload']]
    return {'start': start, 'chain': [entry['entry_hash'] for entry in chain], 'operations': told, 'entries': chain}


def explained(told: dict) -> tuple[bool, str]:
    done = run('order', code=None, input=json.dumps({key: told[key] for key in ('start', 'chain', 'operations')}))
    assert done.returncode in (0, 1), done.stderr
    return done.returncode == 0, done.stdout


@pytest.fixture(scope='module', params=[0, 3], ids=['calm', 'killed three times'])
def told(request, tmp_path_factory):
    folder = tmp_path_factory.mktemp('order')
    with pytest.MonkeyPatch.context() as patch:
        for name, path in (('DATA_DIR', ''), ('DB_PATH', 'ledger.db'), ('PRIVATE_KEY_PATH', 'signing_key.pem'),
                           ('PUBLIC_KEY_PATH', 'signing_key.pub.pem'), ('KEY_ID_PATH', 'signing_key.id'),
                           ('ANCHOR_PATH', 'anchors.jsonl'), ('LOCK_PATH', 'anchors.lock')):
            patch.setattr(rf_core, name, folder / 'data' / path)
        yield history(folder, request.param)


def test_one_order_explains_every_answer(told):
    assert enough(told['operations'])
    ok, said = explained(told)
    assert ok, said


def test_who_did_it_is_never_separated_from_what_was_done(told):
    """The entry before each write, in the same transaction, names the principal and what it sent."""
    chain = [{**entry, 'payload': json.loads(entry['payload'])} for entry in told['entries'][told['start']:]]
    writes = 0
    for before, entry in zip(chain, chain[1:]):
        if entry['entry_type'] == 'evt' and 'client' in entry['payload'] and entry['payload']['part'] == 0:
            who = before['payload']
            assert before['entry_type'] == 'audit.api' and who['principal'] == f'client-{entry["payload"]["client"]}', before
            if who['action'] == 'entries.append':
                digest = hashlib.sha256(rf_core._canonical_json(entry['payload']).encode()).hexdigest()
                assert who['payload_sha256'] == digest
            writes += 1
    assert writes >= 4 * CLIENTS


def _moved(told: dict, first: int, by: int) -> list[dict]:
    """The answers as they would be if the entries from number `first` on had other numbers."""
    return [{**answer, 'first': answer['first'] + (by if answer['first'] >= first else 0),
             'count': answer['count'] + (by if answer['kind'] == 'head' and answer['count'] >= first else 0)}
            for answer in told['operations']]


@pytest.mark.parametrize('wrong', ['a stale answer', 'a lost entry', 'an entry written twice', 'an answer for another request',
                                   'a changed entry'])
def test_porcupine_finds_what_would_be_wrong(told, wrong):
    """The same answers, with one thing in them that must not happen."""
    answers, chain = told['operations'], told['chain']
    adds = sorted((answer for answer in answers if answer['kind'] == 'add' and answer['count'] == 2), key=lambda answer: answer['return'])
    # From the middle of the time. More were answered after it than there are clients, and each has
    # one request at a time: so some of them began after it was over.
    add = adds[len(adds) // 2]
    if wrong == 'a stale answer':  # a request after a write was over is told the state before it
        late = max((answer for answer in answers if answer['kind'] == 'head'), key=lambda answer: answer['call'])
        add = max((answer for answer in adds if answer['return'] < late['call']), key=lambda answer: answer['return'])
        broken = {**told, 'operations': [{**answer, 'count': add['first'] - 1, 'hashes': [chain[add['first'] - 2]]}
                                         if answer is late else answer for answer in answers]}
    elif wrong == 'a lost entry':  # the rest of the ledger is in order, only a client knows better
        broken = {**told, 'chain': chain[:add['first'] - 1] + chain[add['first'] + 1:],
                  'operations': [answer if old is add else answer
                                 for answer, old in zip(_moved(told, add['first'] + 2, -2), answers, strict=True)]}
    elif wrong == 'an entry written twice':
        again = add['first'] + 1
        broken = {**told, 'chain': chain[:again] + ['another audit entry', 'the same entry again'] + chain[again:],
                  'operations': _moved(told, again + 1, 2)}
    elif wrong == 'an answer for another request':
        other = next(answer for answer in adds if answer['call'] > add['return'])
        swapped = {id(add): other, id(other): add}
        broken = {**told, 'operations': [{**answer, **{key: swapped[id(answer)][key] for key in ('first', 'hashes')}}
                                         if id(answer) in swapped else answer for answer in answers]}
    else:
        seen = next(answer for answer in answers if answer['kind'] == 'read' and answer['hashes'])
        broken = {**told, 'operations': [{**answer, 'hashes': ['0' * 64, *answer['hashes'][1:]]} if answer is seen else answer
                                         for answer in answers]}
    ok, said = explained(broken)
    assert not ok and 'no place for request' in said, said
