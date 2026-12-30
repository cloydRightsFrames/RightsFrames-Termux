"""core/rf_checker.py: one full check of the record for everyone who asks."""
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from core import rf_checker, rf_core

ROOT = Path(__file__).resolve().parents[1]


def _point(monkeypatch, base):
    base.mkdir(parents=True, exist_ok=True)
    for name, leaf in (('DB_PATH', 'ledger.db'), ('PRIVATE_KEY_PATH', 'signing_key.pem'),
                       ('PUBLIC_KEY_PATH', 'signing_key.pub.pem'), ('KEY_ID_PATH', 'signing_key.id'),
                       ('ANCHOR_PATH', 'anchors.jsonl'), ('LOCK_PATH', 'anchors.lock')):
        monkeypatch.setattr(rf_core, name, base / leaf)
    monkeypatch.setattr(rf_core, 'DATA_DIR', base)
    return base


@pytest.fixture()
def node(tmp_path, monkeypatch):
    base = _point(monkeypatch, tmp_path / 'data')
    rf_core.append_entry('evt', {'n': 1})
    rf_core.create_anchor()
    return base


def _report(number, ok=True):
    part = {'ok': ok, 'reason': f'check {number}'}
    return {'status': 'ok' if ok else 'degraded', 'ledger': part, 'anchors': part}


class _Controlled:
    """A checker whose clock and whose checks the test moves by hand."""

    def __init__(self):
        self.now, self.runs = 1000.0, 0
        self.takes = 0.0
        self.go_on = threading.Event()
        self.go_on.set()
        self.checker = rf_checker.Checker(self._check, lambda: self.now)

    def _check(self):
        self.runs += 1
        number = self.runs
        assert self.go_on.wait(30)
        self.now += self.takes
        return _report(number)

    def name(self, result):
        return result and result.report['ledger']['reason']


@pytest.fixture()
def controlled(tmp_path, monkeypatch):
    _point(monkeypatch, tmp_path / 'data')
    return _Controlled()


def test_callers_at_the_same_time_share_one_check(controlled):
    controlled.go_on.clear()
    found = []
    threads = [threading.Thread(target=lambda: found.append(controlled.checker.since(1000.0, 30))) for _ in range(10)]
    for thread in threads:
        thread.start()
    controlled.go_on.set()
    for thread in threads:
        thread.join(30)
    assert controlled.runs == 1 and len(found) == 10 and len({id(result) for result in found}) == 1


def test_a_check_that_began_before_the_question_does_not_answer_it(controlled):
    """What changed since a running check began could be missing from its result."""
    controlled.go_on.clear()
    assert controlled.checker.since(controlled.now, 0) is None and controlled.runs == 1
    controlled.now += 1
    asked = []
    thread = threading.Thread(target=lambda: asked.append(controlled.checker.since(1001.0, 30)))
    thread.start()
    controlled.go_on.set()
    thread.join(30)
    assert controlled.name(asked[0]) == 'check 2'
    # Whoever is content with one that began earlier gets that result at once.
    assert controlled.checker.since(1001.0, 0) is asked[0] and controlled.runs == 2


def test_who_does_not_want_to_wait_gets_none_and_the_check_goes_on(controlled):
    controlled.go_on.clear()
    assert controlled.checker.since(1000.0, 0.01) is None
    assert controlled.checker.latest() is None
    controlled.go_on.set()
    assert controlled.name(controlled.checker.since(1000.0, 30)) == 'check 1' and controlled.runs == 1


def test_current_reuses_a_result_and_checks_again_when_it_is_old(controlled):
    current = controlled.checker.current
    assert controlled.name(current(5.0, 30)) == 'check 1'
    controlled.now += 4.9
    assert controlled.name(current(5.0, 30)) == 'check 1'
    controlled.now += 0.2
    assert controlled.name(current(5.0, 30)) == 'check 2'
    assert controlled.runs == 2


def test_checks_never_take_more_than_a_tenth_of_the_time(controlled):
    """Whoever may ask for /health, which needs no token, cannot keep the processor busy."""
    controlled.takes = 4.0
    controlled.checker.current(5.0, 30)
    controlled.now += 35.9  # nine times four are thirty-six
    assert controlled.name(controlled.checker.current(5.0, 30)) == 'check 1' and controlled.runs == 1
    controlled.now += 0.2
    assert controlled.name(controlled.checker.current(5.0, 30)) == 'check 2'


def test_a_long_check_is_not_waited_for_when_there_is_an_older_result(controlled):
    controlled.takes = 4.0
    controlled.checker.current(5.0, 30)
    controlled.now += 100
    controlled.go_on.clear()
    # The last one took 4 seconds, and the caller would wait 2: it gets that result, not a pause.
    assert controlled.name(controlled.checker.current(5.0, 2.0)) == 'check 1'
    assert controlled.runs == 2
    controlled.go_on.set()
    controlled.checker.since(1100.0, 30)
    assert controlled.name(controlled.checker.latest()) == 'check 2'


def test_reuse_zero_gives_every_call_a_check_of_its_own(controlled):
    for number in (1, 2, 3):
        controlled.now += 0.001
        assert controlled.name(controlled.checker.current(0, 30)) == f'check {number}'


def test_a_result_belongs_to_its_data_directory(controlled, tmp_path, monkeypatch):
    controlled.checker.current(60.0, 30)
    _point(monkeypatch, tmp_path / 'other')
    assert controlled.checker.latest() is None
    assert controlled.name(controlled.checker.current(60.0, 30)) == 'check 2'


def test_a_check_that_breaks_is_a_bad_result_and_not_an_old_good_one(tmp_path, monkeypatch, caplog):
    _point(monkeypatch, tmp_path / 'data')
    outcomes = [_report(1), OSError('the disk is gone')]

    def check():
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    checker = rf_checker.Checker(check)
    assert checker.current(0, 30).report['status'] == 'ok'
    broken = checker.current(0, 30).report
    assert broken['status'] == 'degraded' and not broken['ledger']['ok'] and not broken['anchors']['ok']
    assert 'the disk is gone' in caplog.text


def test_a_small_record_is_checked_in_this_process(node, monkeypatch):
    monkeypatch.setattr(rf_checker, '_check_apart', lambda: pytest.fail('not for a small one'))
    assert rf_checker.check_node() == rf_core.health()


def test_a_large_record_is_checked_in_a_process_of_its_own(node, monkeypatch):
    monkeypatch.setattr(rf_checker, 'LARGE_BYTES', 1)
    expected = rf_core.health()
    monkeypatch.setattr(rf_core, 'health', lambda: pytest.fail('checked in the process of the API'))
    assert rf_checker.check_node() == expected and expected['status'] == 'ok'
    with rf_core.ANCHOR_PATH.open('ab') as handle:
        handle.write(b'{"torn')
    found = rf_checker.check_node()
    assert found['status'] == 'degraded' and found['ledger']['ok'] and not found['anchors']['ok']


@pytest.mark.parametrize('answer', ['', 'no JSON', '[]', '{"other": 1}'])
def test_if_that_process_gives_no_result_the_check_is_made_here(node, monkeypatch, answer):
    monkeypatch.setattr(rf_checker, 'LARGE_BYTES', 1)
    monkeypatch.setattr(rf_checker.subprocess, 'run',
                        lambda command, **_: subprocess.CompletedProcess(command, 0, stdout=answer.encode()))
    assert rf_checker.check_node() == rf_core.health()


def test_if_that_process_cannot_run_the_check_is_made_here(node, monkeypatch, caplog):
    monkeypatch.setattr(rf_checker, 'LARGE_BYTES', 1)
    monkeypatch.setattr(rf_checker.sys, 'executable', str(node / 'no-python'))
    assert rf_checker.check_node() == rf_core.health()
    assert 'checking in this one' in caplog.text


@pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason='needs named pipes')
def test_that_process_ends_with_the_server_that_asked(node):
    """Its standard input ends when the server does, even in the middle of a check: here one
    that would never end, because the anchor log is a pipe into which nobody writes."""
    rf_core.ANCHOR_PATH.unlink()
    os.mkfifo(rf_core.ANCHOR_PATH)
    done = subprocess.run([sys.executable, str(ROOT / 'core' / 'rf_checker.py')], stdin=subprocess.DEVNULL,
                          env={**os.environ, 'RF_DATA_DIR': str(node)}, capture_output=True, timeout=60)
    assert (done.returncode, done.stdout) == (3, b'')


def test_the_check_as_a_program(node):
    reading, writing = os.pipe()
    try:
        done = subprocess.run([sys.executable, str(ROOT / 'core' / 'rf_checker.py')], stdin=reading,
                              env={**os.environ, 'RF_DATA_DIR': str(node)}, capture_output=True, timeout=60)
    finally:
        os.close(reading)
        os.close(writing)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == rf_core.health()
