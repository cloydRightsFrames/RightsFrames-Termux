"""Kit custody: check-kit, the phone's termux/rf-kit.sh and the PC's tools/rf-kit.ps1.

A next-key kit lives off the phone, on the PC and in Google Drive, or without a PC in Google
Drive and in a second place of the owner's choice (docs/CONTINUITY.md).
check-kit runs in process against a real node. The phone's script runs with bash against a
real node, and the PC's tool with Windows PowerShell 5.1 and PowerShell 7 (whichever exist)
through a stand-in adb whose /sdcard is a folder here. The public record is written by the
tools rf-daily publishes with (rf_pin_anchor.py, rf_pin_proofs.py), or by hand for the
alarms. Google Drive is what the browser downloads from it: a zip, or a folder.
"""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_core  # noqa: E402

PS1 = ROOT / 'tools' / 'rf-kit.ps1'
SH = ROOT / 'termux' / 'rf-kit.sh'
SHELLS = [name for name in ('powershell', 'pwsh') if shutil.which(name)]
BASH = shutil.which('bash')
NOW = dt.datetime.now(dt.timezone.utc)
# Built at run time, so secret scanners see no private-key marker in this file.
SEALED = 'RF SEALED ' + 'PRIVATE KEY'
PLAIN = 'PRIVATE ' + 'KEY'

pq = pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA')
needs_ps = pytest.mark.skipif(not SHELLS, reason='needs PowerShell')
phone_runs = pytest.mark.skipif(sys.platform not in ('linux', 'android') or BASH is None,
                                reason='the phone script runs on Linux (Termux)')


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


rotate_tool = _load('rf_rotate_keys_kit_test', 'tools/rf_rotate_keys.py')


def _iso(when: dt.datetime) -> str:
    return when.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _sums(folder: Path) -> dict[str, str]:
    return {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(folder.iterdir()) if f.is_file()}


def _receipt(folder: Path) -> str:
    return ''.join(f'{digest}  {name}\n' for name, digest in sorted(_sums(folder).items()))


def _parse_receipt(text: str) -> dict[str, str]:
    assert text.endswith('\n') and '\r' not in text
    return {line.split('  ', 1)[1]: line.split('  ', 1)[0] for line in text.splitlines()}


def _wait_for(check, timeout: float = 120.0, what: str = '') -> None:
    end = time.monotonic() + timeout
    while not check():
        if time.monotonic() > end:
            raise AssertionError(f'timed out waiting for {what}')
        time.sleep(0.1)


def _manifest(kit: Path) -> dict:
    return json.loads((kit / 'rf-next-key.json').read_text(encoding='utf-8'))


class Background:
    """A command running while the test acts: subprocess.run in a thread, output in a file."""

    def __init__(self, cmd: list[str], env: dict, out: Path, timeout: float = 600, input: str | None = None):
        self.out, self.returncode = out, None
        out.write_bytes(b'')

        def work():
            with open(out, 'ab') as sink:
                try:
                    self.returncode = subprocess.run(cmd, env=env, stdout=sink, stderr=subprocess.STDOUT,
                                                     stdin=None if input is not None else subprocess.DEVNULL,
                                                     input=None if input is None else input.encode(),
                                                     timeout=timeout).returncode
                except subprocess.TimeoutExpired:
                    self.returncode = -9
        self.thread = threading.Thread(target=work, daemon=True)
        self.thread.start()

    def text(self) -> str:
        return self.out.read_bytes().decode('utf-8', 'replace')

    def poll(self) -> int | None:
        return None if self.thread.is_alive() else self.returncode

    def communicate(self, timeout: float = 120) -> tuple[str, None]:
        self.thread.join(timeout)
        assert not self.thread.is_alive(), 'still running:\n' + self.text()
        return self.text(), None


# ------------------------------------------------------------- check-kit ---
def _point(mp, base: Path) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    for name, value in (('DATA_DIR', base), ('DB_PATH', base / 'ledger.db'),
                        ('PRIVATE_KEY_PATH', base / 'signing_key.pem'),
                        ('PUBLIC_KEY_PATH', base / 'signing_key.pub.pem'),
                        ('KEY_ID_PATH', base / 'signing_key.id'),
                        ('ANCHOR_PATH', base / 'anchors.jsonl'),
                        ('LOCK_PATH', base / 'anchors.lock')):
        mp.setattr(rf_core, name, value)
    return base


class Clock:
    def __init__(self, monkeypatch):
        self.now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=1)
        monkeypatch.setattr(rf_core, '_utc_now', lambda: rf_core._rotation.format_time(self.now))
        monkeypatch.setattr(rf_core._rotation, 'utc_now', lambda: self.now)

    def tick(self, **delta) -> None:
        self.now += dt.timedelta(**delta)


@pytest.fixture
def node(tmp_path, monkeypatch):
    monkeypatch.setenv('RF_PQ_SIGNING', 'auto')
    for name in ('RF_KEY_PASSPHRASE', 'RF_KEY_PASSPHRASE_FILE'):
        monkeypatch.delenv(name, raising=False)
    base = _point(monkeypatch, tmp_path / 'data')
    for n in range(2):
        rf_core.append_entry('evt', {'n': n})
    rf_core.create_anchor()
    return {'base': base, 'tmp': tmp_path}


def _grow() -> dict:
    rf_core.append_entry('evt', {'n': 'more'})
    return rf_core.create_anchor()


@pq
def test_check_kit_says_what_the_record_holds_each_kit_for(node, monkeypatch, capsys):
    clock = Clock(monkeypatch)
    kit1, kit2, kit3 = (node['tmp'] / f'kit{n}' for n in (1, 2, 3))
    rf_core.prepare_next_keys(kit1)
    assert rf_core.check_kit(kit1)['role'] == 'none'  # no anchor commits to it yet
    clock.tick(hours=1)
    _grow()
    held = rf_core.check_kit(kit1)
    assert held['role'] == 'next' and held['committed_at_anchor'] == 2 and held['effective_at'] is None
    assert held['next_key_digest'] == _manifest(kit1)['next_key_digest']
    rotated = rf_core.rotate_keys(kit1, kit2)
    assert rf_core.check_kit(kit1)['role'] == 'in force'  # a used kit
    held = rf_core.check_kit(kit2)
    assert held['role'] == 'next' and held['committed_at_anchor'] == rotated['seq']
    shutil.rmtree(kit2)  # lost
    clock.tick(hours=1)
    made = rf_core.replace_lost_kit(kit3)
    held = rf_core.check_kit(kit3)
    assert (held['role'], held['committed_at_anchor'], held['effective_at'], held['next_key_digest']) == \
        ('replacement', made['seq'], made['effective_at'], made['next_key_digest'])
    # The command line says the same in words, and checks the ledger too.
    assert rotate_tool.main(['--data-dir', str(node['base']), 'check-kit', '--kit', str(kit3)]) == 0
    out = capsys.readouterr()
    assert json.loads(out.out)['role'] == 'replacement'
    assert (f'opens and matches its manifest; it holds the replacement kit made at anchor {made["seq"]}, '
            f'usable from {made["effective_at"]}.') in out.err
    assert rotate_tool.main(['--data-dir', str(node['base']), 'check-kit', '--kit', str(kit1)]) == 0
    assert 'the keys the node signs with now (a used kit)' in capsys.readouterr().err


@pq
def test_check_kit_refuses_a_kit_that_does_not_open_or_does_not_match(node, monkeypatch, capsys):
    kit = node['tmp'] / 'kit1'
    monkeypatch.setenv('RF_KEY_PASSPHRASE', 'the right passphrase, for tests')
    rf_core.prepare_next_keys(kit)
    _grow()
    assert rf_core.check_kit(kit)['role'] == 'next'
    monkeypatch.setenv('RF_KEY_PASSPHRASE', 'a wrong passphrase, for tests')
    with pytest.raises(ValueError, match='wrong key passphrase'):
        rf_core.check_kit(kit)
    data = ['--data-dir', str(node['base']), 'check-kit', '--kit', str(kit)]
    assert rotate_tool.main(data) == 1
    assert 'wrong key passphrase' in capsys.readouterr().err
    monkeypatch.setenv('RF_KEY_PASSPHRASE', 'the right passphrase, for tests')
    manifest = _manifest(kit)
    (kit / 'rf-next-key.json').write_text(json.dumps({**manifest, 'key_id': 'ed25519:' + '0' * 64}))
    with pytest.raises(ValueError, match='do not match'):
        rf_core.check_kit(kit)
    (kit / 'rf-next-key.json').write_text(json.dumps(manifest))
    (kit / 'signing_key.pem').unlink()
    with pytest.raises(ValueError, match='not a complete rotation kit'):
        rf_core.check_kit(kit)
    assert rotate_tool.main(['--data-dir', str(node['base']), 'check-kit', '--kit', str(node['tmp'] / 'nope')]) == 1


# ----------------------------------------------------------- the phone ---
PUBLISH = '''import os, subprocess, sys
from pathlib import Path
root, data, record, have = {root!r}, {data!r}, {record!r}, Path({have!r})
env = dict(os.environ, RF_DATA_DIR=data)
pins = os.path.join(record, 'node-pins.jsonl')
subprocess.run([sys.executable, 'tools/rf_pin_anchor.py', 'pin', '--create-anchor', '--pins', pins],
               cwd=root, env=env, check=True, stdout=subprocess.DEVNULL)
proofs = Path(record) / 'proofs'
have.write_text(''.join(p.name + '\\n' for p in proofs.glob('*.json')) if proofs.is_dir() else '')
subprocess.run([sys.executable, 'tools/rf_pin_proofs.py', '--data-dir', data, '--pins', pins,
                '--out-dir', str(proofs), '--have-file', str(have)],
               cwd=root, env=env, check=True, stdout=subprocess.DEVNULL)
print('rf-daily (stand-in): anchored, pinned and proven')
'''


class Phone:
    """The owner's phone: a suite v5 node with sealed keys, committed to a suite v6 kit in ~/rf-kit-1."""

    PASSPHRASE = 'phone test passphrase, not a real one'

    def __init__(self, tmp: Path, sdcard: Path, record: Path):
        self.tmp, self.record = tmp, record
        self.home = tmp / 'phone'
        self.download = sdcard / 'Download'
        self.data = self.home / 'rightsframes-data'
        secrets = self.home / '.rightsframes' / 'secrets'
        for folder in (secrets, self.download, record):
            folder.mkdir(parents=True, exist_ok=True)
        self.passphrase = secrets / 'rf_key_passphrase'
        self.passphrase.write_text(self.PASSPHRASE + '\n')
        self.passphrase.chmod(0o600)
        publish = tmp / 'publish.py'
        publish.write_text(PUBLISH.format(root=str(ROOT), data=str(self.data), record=str(record),
                                          have=str(tmp / 'published.txt')))
        base = {k: v for k, v in os.environ.items() if not k.startswith('RF_')}
        # The phone refuses to rotate from 03:00 to 03:44 (rf-daily runs at 03:17), and CI runs at
        # any hour: a time zone where it is not the small hours now, nor within the hour.
        base['TZ'] = 'XXX-6' if dt.datetime.now(dt.timezone.utc).hour in (2, 3) else 'UTC0'
        self.env = {**base, 'HOME': str(self.home), 'RF_DATA_DIR': str(self.data), 'PYTHON': sys.executable,
                    'RF_KIT_SHARED_DIR': str(self.download), 'RF_KIT_WAIT_SECONDS': '90',
                    'RF_KIT_PUBLISH': f'{sys.executable} {publish}'}
        self.node_env = {**self.env, 'RF_KEY_PASSPHRASE_FILE': str(self.passphrase)}
        self.publish_script = publish
        self.python('from core import rf_core\nfor n in range(2):\n    rf_core.append_entry("evt", {"n": n})\n'
                    'rf_core.create_anchor()', RF_SIGNATURE_SUITE='v5')
        self.rotate_keys('prepare', '--kit', str(self.home / 'rf-kit-1'), '--suite', 'v6')
        self.publish()
        self.publish()  # the anchors commit to rf-kit-1; the record has two pins and a proof

    def python(self, code: str, **env) -> None:
        subprocess.run([sys.executable, '-c', code], cwd=ROOT, env={**self.node_env, **env}, check=True,
                       capture_output=True)

    def rotate_keys(self, *args: str) -> dict:
        proc = subprocess.run([sys.executable, 'tools/rf_rotate_keys.py', '--data-dir', str(self.data), *args],
                              cwd=ROOT, env=self.node_env, capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr
        return json.loads(proc.stdout)

    def publish(self) -> None:
        subprocess.run([sys.executable, str(self.publish_script)], cwd=ROOT, env=self.node_env, check=True,
                       capture_output=True)

    def sh(self, *args: str, input: str | None = None, **env) -> subprocess.CompletedProcess:
        return subprocess.run([BASH, str(SH), *args], env={**self.env, **env}, input=input,
                              capture_output=True, text=True, timeout=600)

    def start(self, *args: str, input: str | None = None, **env) -> Background:
        self.started = getattr(self, 'started', 0) + 1
        return Background([BASH, str(SH), *args], {**self.env, **env}, self.tmp / f'phone-{self.started}.out',
                          input=input)


@pytest.fixture
def phone(tmp_path):
    return Phone(tmp_path, tmp_path / 'sdcard', tmp_path / 'record')


@pq
@phone_runs
def test_the_phone_lets_go_of_a_kit_only_on_the_pcs_receipt(phone):
    kit = phone.home / 'rf-kit-1'
    sums = _sums(kit)
    sending = phone.start('send', 'rf-kit-1')
    marker = phone.download / 'rf-kit-1.to-pc'
    _wait_for(marker.exists, what='the phone to put rf-kit-1 in Download')
    assert _sums(phone.download / 'rf-kit-1') == sums
    assert marker.read_text().strip() == _manifest(kit)['next_key_digest']
    receipt = phone.download / 'rf-kit-1.sha256'
    receipt.write_text(_receipt(kit).replace('  rf-next-key.json', '  rf-next-key.jsonX'))  # not it
    time.sleep(3.5)
    assert kit.exists() and sending.poll() is None
    receipt.write_text(_receipt(kit))
    out = sending.communicate(timeout=120)[0]
    assert sending.returncode == 0, out
    assert 'holds the next keys (the kit the record commits to)' in out and 'rf-kit save' in out
    assert 'rf-kit-1 is off the phone' in out
    assert not kit.exists() and sorted(os.listdir(phone.download)) == []


@pq
@phone_runs
def test_the_phone_keeps_its_kit_when_the_pc_does_not_confirm(phone):
    kit = phone.home / 'rf-kit-1'
    result = phone.sh('send', 'rf-kit-1', RF_KIT_WAIT_SECONDS='3')
    assert result.returncode == 3, result.stdout
    assert 'stays on the phone' in result.stdout and kit.exists()
    assert (phone.download / 'rf-kit-1.to-pc').exists()
    # A receipt that never matches stops it, deleting nothing.
    receipt = phone.download / 'rf-kit-1.sha256'
    marker = phone.download / 'rf-kit-1.to-pc'
    marker.unlink()
    sending = phone.start('send', 'rf-kit-1')
    _wait_for(marker.exists, what='the phone to put rf-kit-1 in Download again')
    receipt.write_text(_receipt(kit).replace(_sums(kit)['signing_key.pem'], '0' * 64))
    out = sending.communicate(timeout=120)[0]
    assert sending.returncode == 1 and 'does not match ~/rf-kit-1: nothing was deleted' in out, out
    assert kit.exists() and (phone.download / 'rf-kit-1').exists()
    # The PC confirmed while the phone was not waiting: the next send finishes at once.
    receipt.write_text(_receipt(kit))
    result = phone.sh('send', 'rf-kit-1')
    assert result.returncode == 0, result.stdout
    assert 'rf-kit-1 is off the phone' in result.stdout
    assert not kit.exists() and sorted(os.listdir(phone.download)) == []


@pq
@phone_runs
def test_the_phone_sends_only_a_usable_committed_kit(phone):
    result = phone.sh('send', 'rf-kit-9')
    assert result.returncode == 1 and 'there is no ~/rf-kit-9 on this phone' in result.stdout
    assert phone.sh('send', 'kit').returncode == 1
    edited = phone.home / 'rf-kit-5'
    shutil.copytree(phone.home / 'rf-kit-1', edited)
    (edited / 'rf-next-key.json').write_text(json.dumps({**_manifest(edited), 'key_id': 'ed25519:' + '0' * 64}))
    result = phone.sh('send', 'rf-kit-5')
    assert result.returncode == 1 and 'is not a usable kit' in result.stdout and 'do not match' in result.stdout
    phone.passphrase.write_text('not the passphrase\n')
    result = phone.sh('send', 'rf-kit-1')
    assert result.returncode == 1 and 'wrong key passphrase' in result.stdout
    assert sorted(os.listdir(phone.download)) == []  # nothing was sent


@pq
@phone_runs
def test_the_phone_takes_only_a_kit_the_pc_finished_sending(phone):
    kit = phone.home / 'rf-kit-1'
    pc_copy = phone.tmp / 'pc-copy'
    shutil.move(str(kit), str(pc_copy))  # the kit lives on the PC
    staged = phone.download / 'rf-kit-1'
    shutil.copytree(pc_copy, staged)  # the PC is still copying: no marker yet
    result = phone.sh('take', RF_KIT_WAIT_SECONDS='3')
    assert result.returncode == 3 and not kit.exists()
    (phone.download / 'rf-kit-1.to-phone').write_text(_manifest(pc_copy)['next_key_digest'] + '\n')
    (phone.download / 'rf-kit-1.to-pc').write_text('x\n')  # one the phone is sending: never taken
    result = phone.sh('take', RF_KIT_WAIT_SECONDS='3')
    assert result.returncode == 3 and not kit.exists()
    (phone.download / 'rf-kit-1.to-pc').unlink()
    result = phone.sh('take')
    assert result.returncode == 0, result.stdout
    assert 'took rf-kit-1 into ~/rf-kit-1: it holds the next keys' in result.stdout
    assert _sums(kit) == _sums(pc_copy) and kit.stat().st_mode & 0o077 == 0
    assert sorted(os.listdir(phone.download)) == []


@pq
@phone_runs
def test_the_phone_rotates_with_the_kit_from_the_pc_then_sends_the_new_one(phone):
    used = _manifest(phone.home / 'rf-kit-1')
    pc_copy = phone.tmp / 'pc' / 'rf-kit-1'
    shutil.move(str(phone.home / 'rf-kit-1'), str(pc_copy))
    fake_bin = phone.tmp / 'bin'
    fake_bin.mkdir()
    (fake_bin / 'date').write_text(f'#!{BASH}\ncase "$1" in +%H%M) echo 0320 ;; *) exec {shutil.which("date")} "$@" ;; esac\n')
    (fake_bin / 'date').chmod(0o755)
    result = phone.sh('rotate', '--yes', PATH=f'{fake_bin}:{os.environ["PATH"]}')
    assert result.returncode == 1 and 'rf-daily runs at 03:17' in result.stdout
    result = phone.sh('rotate', input='no\n', RF_KIT_WAIT_SECONDS='3')
    assert result.returncode == 3 and 'rf-kit send' in result.stdout  # the kit is on the PC

    pins = len((phone.record / 'node-pins.jsonl').read_text().splitlines())
    rotating = phone.start('rotate', '--yes')
    shutil.copytree(pc_copy, phone.download / 'rf-kit-1')  # rf-kit send on the PC
    (phone.download / 'rf-kit-1.to-phone').write_text(used['next_key_digest'] + '\n')
    _wait_for((phone.download / 'rf-kit-2.to-pc').exists, timeout=300, what='the rotation and rf-kit-2')
    new = phone.home / 'rf-kit-2'
    made = _manifest(new)
    (phone.download / 'rf-kit-2.sha256').write_text(_receipt(new))  # rf-kit save on the PC
    out = rotating.communicate(timeout=180)[0]
    assert rotating.returncode == 0, out
    assert 'took rf-kit-1' in out and 'Rotated: the node signs with suite v6 keys now' in out
    assert 'rf-daily (stand-in): anchored, pinned and proven' in out
    assert 'Deleted the used kit ~/rf-kit-1' in out and 'rf-kit-2 is off the phone' in out
    status = phone.rotate_keys('status')
    assert status['suite'] == 'v6' and status['key_id'] == used['key_id']
    assert status['next_key_digest'] == made['next_key_digest'] and made['schema'] == 'rf.next-key.v2'
    assert len((phone.record / 'node-pins.jsonl').read_text().splitlines()) == pins + 1
    assert not list(phone.home.glob('rf-kit-*')) and sorted(os.listdir(phone.download)) == []
    assert not (phone.home / '.rightsframes' / 'rf-kit-sending').exists()


def _cut_short_before_the_install(phone) -> None:
    """The phone loses power right after an upgrade wrote its anchor: the old keys are still in place."""
    before = phone.tmp / 'before'
    shutil.copytree(phone.data, before)
    phone.rotate_keys('upgrade', '--kit', str(phone.home / 'rf-kit-1'), '--new-kit', str(phone.home / 'rf-kit-2'))
    for path in phone.data.glob('signing_key*'):
        path.unlink()
    for path in before.glob('signing_key*'):
        shutil.copy2(path, phone.data / path.name)


@pq
@phone_runs
def test_the_phone_finishes_an_upgrade_cut_short_before_its_keys_were_installed(phone):
    used = _manifest(phone.home / 'rf-kit-1')
    _cut_short_before_the_install(phone)
    made = _manifest(phone.home / 'rf-kit-2')
    status = phone.sh('status')  # the new public keys are missing, so the anchor log does not verify
    assert status.returncode == 0 and 'cut short before its keys were installed' in status.stdout, status.stdout
    rotating = phone.start('rotate')  # it asks nothing: the rotation is in the anchor log already
    _wait_for((phone.download / 'rf-kit-2.to-pc').exists, timeout=300, what='the rotation and rf-kit-2')
    (phone.download / 'rf-kit-2.sha256').write_text(_receipt(phone.home / 'rf-kit-2'))
    out = rotating.communicate(timeout=180)[0]
    assert rotating.returncode == 0, out
    assert 'Finishing the interrupted rotation to rf-kit-1' in out
    assert 'Rotated: the node signs with suite v6 keys now' in out and 'rf-kit-2 is off the phone' in out
    status = phone.rotate_keys('status')
    assert status['suite'] == 'v6' and status['key_id'] == used['key_id'] and len(status['rotations']) == 1
    assert status['next_key_digest'] == made['next_key_digest'] and not status['install_pending']
    assert not list(phone.home.glob('rf-kit-*'))


@pq
@phone_runs
def test_an_interrupted_upgrade_does_not_let_a_changed_ledger_through(phone):
    _cut_short_before_the_install(phone)
    with contextlib.closing(sqlite3.connect(phone.data / 'ledger.db')) as conn, conn:
        conn.execute('UPDATE ledger_entries SET payload = ? WHERE id = 1', ('{"n":99}',))
    for command in ('status', 'rotate'):
        result = phone.sh(command)
        assert result.returncode == 1 and "the node's ledger does not verify" in result.stdout, result.stdout
    assert (phone.home / 'rf-kit-1').exists() and (phone.home / 'rf-kit-2').exists()
    assert sorted(os.listdir(phone.download)) == []


@pq
@phone_runs
def test_a_rotation_that_is_done_but_not_marked_so_is_never_made_twice(phone):
    """Power lost after the new keys were installed, before the phone noted that the new kit goes to the PC."""
    kept = phone.home / '.rightsframes'
    (kept / 'node-pins.jsonl').write_bytes((phone.record / 'node-pins.jsonl').read_bytes())
    phone.rotate_keys('upgrade', '--kit', str(phone.home / 'rf-kit-1'), '--new-kit', str(phone.home / 'rf-kit-2'))
    (kept / 'rf-kit-rekeyed').write_text('rf-kit-1\n')
    made = _manifest(phone.home / 'rf-kit-2')
    again = phone.start('rekey')
    _wait_for((phone.download / 'rf-kit-2.to-pc').exists, timeout=300, what='rf-kit-2')
    (phone.download / 'rf-kit-2.sha256').write_text(_receipt(phone.home / 'rf-kit-2'))
    out = again.communicate(timeout=180)[0]
    assert again.returncode == 0 and 'is done already' in out, out
    assert 'rf-daily (stand-in): anchored, pinned and proven' in out and 'Deleted the used kit ~/rf-kit-1' in out
    status = phone.rotate_keys('status')
    assert len(status['rotations']) == 1 and status['next_key_digest'] == made['next_key_digest']
    assert not list(phone.home.glob('rf-kit-*'))


@pq
@phone_runs
def test_a_second_change_within_a_day_needs_more_than_a_yes(phone):
    phone.rotate_keys('upgrade', '--kit', str(phone.home / 'rf-kit-1'), '--new-kit', str(phone.home / 'rf-kit-2'))
    shutil.rmtree(phone.home / 'rf-kit-1')
    shutil.move(str(phone.home / 'rf-kit-2'), str(phone.tmp / 'pc-copy'))  # it went to the PC
    for command in ('rotate', 'rekey'):
        result = phone.sh(command, input='yes\n', RF_KIT_WAIT_SECONDS='3')
        assert result.returncode == 1 and 'The keys were changed already' in result.stdout, result.stdout
        assert 'nothing was changed' in result.stdout and 'rf-kit send' not in result.stdout
        result = phone.sh(command, input='again\n', RF_KIT_WAIT_SECONDS='3')
        assert result.returncode == 3 and 'rf-kit send' in result.stdout, result.stdout
    assert len(phone.rotate_keys('status')['rotations']) == 1


@pq
@phone_runs
def test_the_phone_publishes_and_tidies_up_a_rotation_it_did_not_finish(phone):
    """Power lost after the rotation, before it was published and the used kit deleted."""
    kept = phone.home / '.rightsframes'
    (kept / 'node-pins.jsonl').write_bytes((phone.record / 'node-pins.jsonl').read_bytes())
    phone.rotate_keys('upgrade', '--kit', str(phone.home / 'rf-kit-1'), '--new-kit', str(phone.home / 'rf-kit-2'))
    (kept / 'rf-kit-sending').write_text('rf-kit-2\n')
    (kept / 'rf-kit-rekeyed').write_text('rf-kit-1\n')
    sending = phone.start('rotate')
    _wait_for((phone.download / 'rf-kit-2.to-pc').exists, timeout=300, what='rf-kit-2')
    (phone.download / 'rf-kit-2.sha256').write_text(_receipt(phone.home / 'rf-kit-2'))
    out = sending.communicate(timeout=180)[0]
    assert sending.returncode == 0, out
    assert 'rf-daily (stand-in): anchored, pinned and proven' in out
    assert 'Deleted the used kit ~/rf-kit-1' in out and 'run  rf-kit retire' in out
    assert not list(phone.home.glob('rf-kit-*')) and not (kept / 'rf-kit-rekeyed').exists()
    assert not (kept / 'rf-kit-sending').exists()


@pq
@phone_runs
def test_the_phone_checks_a_written_copy_of_the_passphrase(phone):
    result = phone.sh('passphrase', input='not it\n')
    assert result.returncode == 1 and 'NO MATCH' in result.stdout and Phone.PASSPHRASE not in result.stdout
    result = phone.sh('passphrase', input=Phone.PASSPHRASE + '\n')
    assert result.returncode == 0 and 'OK: your copy matches' in result.stdout
    assert Phone.PASSPHRASE not in result.stdout
    result = phone.sh('passphrase', input='\n\n\n')  # no copy yet: shown once, then wiped
    assert result.returncode == 0 and Phone.PASSPHRASE in result.stdout and '\033[3J' in result.stdout


@pq
@phone_runs
def test_the_phone_changes_the_passphrase_right_before_a_rotation(phone):
    kit = phone.home / 'rf-kit-1'
    used = _manifest(kit)
    old = phone.passphrase.read_text()
    new_file = phone.passphrase.with_name('rf_key_passphrase.new')
    result = phone.sh('rekey', input='no\n')
    assert result.returncode == 1 and 'nothing was changed' in result.stdout and not new_file.exists()
    # Three copies that do not match: nothing changes, and the next run shows the same new passphrase.
    result = phone.sh('rekey', input='yes\n' + '\n\nnot it\n' * 3)
    assert result.returncode == 1 and 'your copy did not match' in result.stdout, result.stdout
    new = new_file.read_text().strip()
    assert new_file.stat().st_mode & 0o077 == 0 and len(new) == 35
    assert all(len(part) == 5 and part.isalnum() and part == part.lower() for part in new.split('-'))
    assert result.stdout.count(new) == 3 and Phone.PASSPHRASE not in result.stdout
    assert phone.passphrase.read_text() == old
    phone.rotate_keys('check-kit', '--kit', str(kit))  # still sealed with the old passphrase
    assert 'a change of the key passphrase did not finish' in phone.sh('status').stdout
    # Interrupted after the node's keys were re-sealed, before the kit was.
    seal = subprocess.run([sys.executable, 'tools/rf_seal_keys.py', '--data-dir', str(phone.data),
                           '--old-passphrase-file', str(phone.passphrase)], cwd=ROOT, capture_output=True, text=True,
                          env={**phone.env, 'RF_KEY_PASSPHRASE_FILE': str(new_file)})
    assert seal.returncode == 0, seal.stderr

    rekeying = phone.start('rekey', input=f'yes\n\n\n{new}\n')
    _wait_for((phone.download / 'rf-kit-2.to-pc').exists, timeout=300, what='the rotation and rf-kit-2')
    made = phone.home / 'rf-kit-2'
    kept = phone.tmp / 'rf-kit-2'
    shutil.copytree(made, kept)
    (phone.download / 'rf-kit-2.sha256').write_text(_receipt(made))  # rf-kit save on the PC
    out = rekeying.communicate(timeout=180)[0]
    assert rekeying.returncode == 0, out
    assert 'A new passphrase was made already' in out and 'OK: your copy matches.' in out
    assert 'The key passphrase is changed' in out and 'Rotated: the node signs with suite v6 keys now' in out
    assert 'run  rf-kit retire' in out and 'rf-kit-2 is off the phone' in out
    assert Phone.PASSPHRASE not in out
    assert phone.passphrase.read_text().strip() == new and not new_file.exists()
    assert not (phone.home / '.rightsframes' / 'rf-kit-rekeyed').exists()
    assert not list(phone.home.glob('rf-kit-*')) and sorted(os.listdir(phone.download)) == []
    status = phone.rotate_keys('status')  # the node opens its keys with the new passphrase
    assert status['suite'] == 'v6' and status['key_id'] == used['key_id']
    assert status['next_key_digest'] == _manifest(kept)['next_key_digest']
    phone.rotate_keys('check-kit', '--kit', str(kept))  # the new kit opens with the new passphrase only
    leaked = phone.tmp / 'leaked'
    leaked.write_text(old)
    leaked.chmod(0o600)
    for folder in (kept, phone.data):
        check = subprocess.run([sys.executable, 'tools/rf_seal_keys.py', '--data-dir', str(folder),
                                '--old-passphrase-file', str(leaked)], cwd=ROOT, capture_output=True, text=True,
                               env={**phone.env, 'RF_KEY_PASSPHRASE_FILE': str(leaked)})
        assert check.returncode == 1 and 'wrong key passphrase' in check.stderr, (folder, check.stderr)


@pq
@phone_runs
def test_the_phone_changes_the_passphrase_only_with_a_kit_to_rotate_with(phone):
    result = phone.sh('rekey', input='yes\n', RF_KEY_PASSPHRASE_FILE=str(phone.tmp / 'none'))
    assert result.returncode == 1 and 'no passphrase to change' in result.stdout
    shutil.move(str(phone.home / 'rf-kit-1'), str(phone.tmp / 'pc-copy'))  # the kit lives on the PC
    result = phone.sh('rekey', input='yes\n', RF_KIT_WAIT_SECONDS='3')
    assert result.returncode == 3 and 'rf-kit send' in result.stdout
    assert not phone.passphrase.with_name('rf_key_passphrase.new').exists()


# --------------------------------------------------------- without a PC ---
def _apps(phone) -> tuple[Path, dict[str, str]]:
    """This phone's own apps. What Termux's share window is given goes to Google Drive."""
    drive, apps = phone.tmp / 'drive', phone.tmp / 'apps'
    drive.mkdir()
    apps.mkdir()
    (apps / 'termux-open').write_text(f'#!{BASH}\n[ "$1" = --send ] && cp -- "$2" {drive}/part && mv {drive}/part {drive}/"${{2##*/}}"\n')
    (apps / 'termux-open').chmod(0o755)
    return drive, {'PATH': f'{apps}:{os.environ["PATH"]}'}


def _zip(path: Path, files: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as made:
        for name, data in files.items():
            made.writestr(name, data)
    return path


@pq
@phone_runs
def test_without_a_pc_the_kit_leaves_once_google_drive_has_given_it_back(phone):
    kit, (drive, apps) = phone.home / 'rf-kit-1', _apps(phone)
    sums, sent = _sums(kit), drive / 'rf-kit-1.zip'
    sending = phone.start('send', 'rf-kit-1', input='n\n', **apps)
    _wait_for(sent.exists, what='the phone to open the share window')
    assert sorted(os.listdir(phone.download)) == [], 'nothing waits for a PC any more'
    with zipfile.ZipFile(sent) as made:
        assert {name: hashlib.sha256(made.read(name)).hexdigest() for name in made.namelist()} == sums
    back = phone.download / 'rf-kit-1 (1).zip'
    back.write_bytes(sent.read_bytes()[:-1])  # half a download, or a damaged one
    time.sleep(3.5)
    assert kit.exists() and sending.poll() is None
    back.write_bytes(sent.read_bytes())
    out = sending.communicate(timeout=120)[0]  # nobody says that a second place has it
    assert sending.returncode == 1 and 'the file that came back is the same' in out and 'stays on the phone' in out, out
    assert _sums(kit) == sums and back.exists()
    # Again: the file is back already, so no window opens.
    sent.unlink()
    result = phone.sh('send', 'rf-kit-1', input='n\ndone\n', **apps)
    assert result.returncode == 0 and 'rf-kit-1 is off the phone: Google Drive gave back the same file' in result.stdout
    assert not sent.exists() and not kit.exists() and sorted(os.listdir(phone.download)) == []
    assert not list((phone.home / '.rightsframes').glob('*.zip'))


@pq
@phone_runs
def test_without_a_pc_a_kit_comes_back_from_google_drive(phone):
    kit = phone.home / 'rf-kit-1'
    sums, files = _sums(kit), {path.name: path.read_bytes() for path in sorted(kit.iterdir())}
    shutil.rmtree(kit)

    def taken(*args: str) -> str:
        result = phone.sh('take', *args, RF_KIT_WAIT_SECONDS='3')
        assert result.returncode == 0 and 'took rf-kit-1 into ~/rf-kit-1: it holds the next keys' in result.stdout, result.stdout
        assert _sums(kit) == sums and kit.stat().st_mode & 0o077 == 0
        assert all(path.stat().st_mode & 0o077 == 0 for path in kit.iterdir())
        shutil.rmtree(kit)
        return result.stdout

    # The one file that the phone sent, and the zip that Google Drive makes of a folder (here with more in it).
    _zip(phone.download / 'rf-kit-1 (1).zip', files)
    taken()
    _zip(phone.download / 'rf-kit-1-20270101T220000Z-001.zip',
         {f'rf-kit-1/{name}': data for name, data in files.items()} | {'../../evil.sh': b'x', 'rf-kit-1/desktop.ini': b'x'})
    taken()
    assert not list(phone.tmp.rglob('evil.sh')) and sorted(os.listdir(phone.download)) == []
    # Several files at once have no name of the kit: loose, or in a zip. So it is asked for.
    _zip(phone.download / 'drive-download-20270101T220000Z-001.zip', files)
    taken('rf-kit-1')
    for name, data in files.items():
        (phone.download / name).write_bytes(data)
    (phone.download / 'holiday.pem').write_bytes(b'mine')
    result = phone.sh('take', RF_KIT_WAIT_SECONDS='3')
    assert result.returncode == 3 and 'take rf-kit-N' in result.stdout and not kit.exists()
    taken('rf-kit-1')
    assert os.listdir(phone.download) == ['holiday.pem'], 'only the files of the kit are deleted'

    # What is not the whole kit, or not only one, is not taken, and stays where it is.
    one, other = list(files)[:3], list(files)[3:]
    for bad in ({name: files[name] for name in one}, {name: b'x' + data for name, data in files.items()},
                files | {f'rf-kit-1/{other[0]}': b'another one'}, {}):
        bad_zip = _zip(phone.download / 'rf-kit-1.zip', bad)
        result = phone.sh('take', RF_KIT_WAIT_SECONDS='3')
        assert result.returncode == 3 and bad_zip.exists() and not kit.exists(), result.stdout
    bad_zip.write_bytes(b'no zip at all')
    assert phone.sh('take', RF_KIT_WAIT_SECONDS='3').returncode == 3
    assert not list(phone.home.glob('.rf-kit-take*'))


@pq
@phone_runs
def test_without_a_pc_the_phone_rotates_from_google_drive_to_google_drive(phone):
    kit, (drive, apps) = phone.home / 'rf-kit-1', _apps(phone)
    used = _manifest(kit)
    _zip(phone.download / 'rf-kit-1.zip', {path.name: path.read_bytes() for path in kit.iterdir()})
    shutil.rmtree(kit)
    rotating = phone.start('rotate', '--yes', input='no PC\ndone\n', **apps)
    sent = drive / 'rf-kit-2.zip'
    _wait_for(sent.exists, timeout=300, what='the rotation and rf-kit-2')
    shutil.copy(sent, phone.download)
    out = rotating.communicate(timeout=180)[0]
    assert rotating.returncode == 0 and 'Rotated: the node signs with suite v6 keys now' in out, out
    assert 'rf-kit-2 is off the phone: Google Drive gave back the same file' in out
    status = phone.rotate_keys('status')
    assert status['key_id'] == used['key_id']
    with zipfile.ZipFile(sent) as made:
        assert json.loads(made.read('rf-next-key.json'))['next_key_digest'] == status['next_key_digest']
    assert not list(phone.home.glob('rf-kit-*')) and sorted(os.listdir(phone.download)) == []
    assert not (phone.home / '.rightsframes' / 'rf-kit-sending').exists()


# -------------------------------------------------------------- the PC ---
MOCK_ADB = r'''
import hashlib, os, shutil, sys
from pathlib import Path

SD = Path(os.environ['RF_TEST_SDCARD'])
with open(SD.parent / 'adb.log', 'a', encoding='utf-8') as log:
    log.write(repr(sys.argv[1:]) + '\n')


def local(path):
    if not path.startswith('/sdcard/'):
        sys.exit('stand-in adb: not a phone path: ' + path)
    return SD / path[len('/sdcard/'):]


def phone(path):
    return '/sdcard/' + path.relative_to(SD).as_posix()


def copy(src, dst):
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=True)
    else:
        shutil.copyfile(src, dst)


def shell(command):
    if '"' in command:
        sys.exit('stand-in adb: a double quote in a phone command (Windows PowerShell 5.1 drops it)')
    words = command.split()
    if words[-1:] == ['2>/dev/null']:
        words = words[:-1]
    if words[:2] == ['rm', '-rf']:
        for word in words[2:]:
            p = local(word)
            if p.is_dir():
                shutil.rmtree(p)
            elif p.exists():
                p.unlink()
        return 0
    if words[:2] == ['ls', '-d'] and len(words) == 3:
        found = sorted(SD.glob(words[2][len('/sdcard/'):]))
        for p in found:
            print(phone(p))
        return 0 if found else 1
    if words[:1] == ['ls'] and len(words) == 2:
        p = local(words[1])
        if p.is_dir():
            for name in sorted(os.listdir(p)):
                print(name)
            return 0
        if p.exists():
            print(words[1])
            return 0
        return 1
    if words[:1] == ['cat'] and len(words) == 2:
        p = local(words[1])
        if p.is_file():
            sys.stdout.write(p.read_text())
            return 0
        return 1
    if words[:1] == ['sha256sum'] and len(words) == 2 and words[1].endswith('/*'):
        d = local(words[1][:-2])
        files = sorted(f for f in d.iterdir() if f.is_file() and not f.name.startswith('.')) if d.is_dir() else []
        for f in files:
            print(hashlib.sha256(f.read_bytes()).hexdigest() + '  ' + phone(f))
        return 0 if files else 1
    sys.exit('stand-in adb: unexpected phone command: ' + command)


args = sys.argv[1:]
if args == ['start-server']:
    sys.exit(0)
if args == ['devices']:
    print('List of devices attached')
    for line in os.environ.get('RF_TEST_DEVICES', 'RFTEST01\tdevice').split(';'):
        if line:
            print(line)
    print()
    sys.exit(0)
if args[:1] == ['shell'] and len(args) == 2:
    sys.exit(shell(args[1]))
if args[:1] == ['push'] and len(args) == 3:
    src, dst = Path(args[1]), args[2]
    if os.environ.get('RF_TEST_PUSH_FAIL') and os.environ['RF_TEST_PUSH_FAIL'] in dst:
        sys.exit('adb: error: failed to copy')
    copy(src, local(dst.rstrip('/')) / src.name if dst.endswith('/') else local(dst))
    sys.exit(0)
if args[:1] == ['pull'] and len(args) == 3:
    src, dst = local(args[1]), Path(args[2])
    if not src.exists():
        sys.exit('adb: error: failed to stat remote object: No such file or directory')
    copy(src, dst / src.name if dst.is_dir() else dst)
    sys.exit(0)
sys.exit('stand-in adb: unexpected call: ' + repr(args))
'''

KEY_FILES = {  # role: private key file, public key file, raw public key length, key id prefix, OID (DER)
    'ed25519': ('signing_key.pem', 'signing_key.pub.pem', 32, 'ed25519:', '06032b6570'),
    'mldsa65': ('signing_key_mldsa65.pem', 'signing_key_mldsa65.pub.pem', 1952, 'mldsa65:',
                '0609608648016503040312'),
    'mldsa87': ('signing_key_mldsa87.pem', 'signing_key_mldsa87.pub.pem', 2592, 'mldsa87:',
                '0609608648016503040313'),
    'slhdsa': ('signing_key_slhdsa.pem', 'signing_key_slhdsa.pub.pem', 64, 'slhdsa-sha2-256s:',
               '0609608648016503040318'),
}


def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(size)]) + size + body


def _pem(label: str, der: bytes) -> bytes:
    b64 = base64.b64encode(der).decode()
    body = '\n'.join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f'-----BEGIN {label}-----\n{body}\n-----END {label}-----\n'.encode()


def fake_kit(folder: Path, *, suite: str = 'v6', created_at: dt.datetime | None = None,
             sealed: bool = True, custody: dict | None = None) -> dict:
    """A kit with a real kit's files and manifest: random public keys, stand-in sealed private keys."""
    folder.mkdir(parents=True)
    roles = ('ed25519', 'mldsa87', 'slhdsa') if suite == 'v6' else ('ed25519', 'mldsa65')
    ids = []
    for role in roles:
        private, public, size, prefix, oid = KEY_FILES[role]
        raw = os.urandom(size)
        spki = _der(0x30, _der(0x30, bytes.fromhex(oid)) + _der(0x03, b'\0' + raw))
        (folder / public).write_bytes(_pem('PUBLIC KEY', spki))
        (folder / private).write_bytes(_pem(SEALED if sealed else PLAIN, os.urandom(96)))
        ids.append(prefix + hashlib.sha256(raw).hexdigest())
    commitment = dict(zip(('key_id', 'pq_key_id', 'slh_key_id'), ids))
    digest = hashlib.sha256(json.dumps(commitment, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    manifest = {**commitment, 'schema': 'rf.next-key.v2' if suite == 'v6' else 'rf.next-key.v1',
                'next_key_digest': digest, 'custody': {role: 'file' for role in roles} if custody is None else custody,
                'created_at': _iso(created_at or NOW - dt.timedelta(days=1))}
    (folder / 'rf-next-key.json').write_bytes(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode())
    return manifest


def fake_record(folder: Path, next_digest: str, *, seq: int = 9, created_at: dt.datetime | None = None,
                in_force: tuple = (), replacement: dict | None = None) -> None:
    """The newest two pins of a public record and the proof between them, as rf-daily publishes them."""
    (folder / 'proofs').mkdir(parents=True, exist_ok=True)
    hashes = {s: hashlib.sha256(f'anchor {s}'.encode()).hexdigest() for s in (seq - 1, seq)}
    (folder / 'node-pins.jsonl').write_bytes(b''.join(
        json.dumps({'seq': s, 'anchor_hash': h}).encode() + b'\n' for s, h in hashes.items()))
    ids = list(in_force) or ['ed25519:' + '1' * 64, 'mldsa65:' + '2' * 64]
    anchor = {'schema': 'rf.anchor.v5' if len(ids) == 2 else 'rf.anchor.v6', 'seq': seq,
              'anchor_hash': hashes[seq], 'created_at': _iso(created_at or NOW - dt.timedelta(hours=2)),
              'next_key_digest': next_digest, 'key_id': ids[0], 'pq_key_id': ids[1]}
    if len(ids) == 3:
        anchor['slh_key_id'] = ids[2]
    if replacement:
        anchor['kit_replacement'] = replacement
    proof = {'schema': 'rf.consistency.v1', 'second_anchor': anchor}
    (folder / 'proofs' / f'{seq - 1:08d}-{seq:08d}.json').write_bytes(json.dumps(proof).encode())


class PC:
    """The PC: rf-kit.ps1, a stand-in adb, a Downloads folder, and the public record in a folder."""

    def __init__(self, tmp: Path, shell: str, sdcard: Path | None = None, record: Path | None = None):
        self.tmp, self.shell = tmp, shutil.which(shell)
        self.sdcard = sdcard or tmp / 'sdcard'
        self.record = record or tmp / 'record'
        self.home = tmp / 'pc'
        self.keys = self.home / 'RightsFrames-keys'
        self.downloads = self.home / 'Downloads'
        self.drive = self.home / 'My Drive'  # Google Drive for desktop, when a test makes it
        self.phone = self.sdcard / 'Download'
        self.alerts = tmp / 'alerts.txt'
        for folder in (self.downloads, self.phone, self.record):
            folder.mkdir(parents=True, exist_ok=True)
        bin_dir = tmp / 'adb-bin'
        bin_dir.mkdir(exist_ok=True)
        mock = bin_dir / 'mock_adb.py'
        mock.write_text(MOCK_ADB)
        if os.name == 'nt':
            adb = bin_dir / 'adb.cmd'
            adb.write_text(f'@"{sys.executable}" "{mock}" %*\r\n@exit /b %ERRORLEVEL%\r\n')
        else:
            adb = bin_dir / 'adb'
            adb.write_text(f'#!{BASH}\nexec "{sys.executable}" "{mock}" "$@"\n')
            adb.chmod(0o755)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith('RF_')}
        self.env.update(USERPROFILE=str(self.home), RF_KIT_RECORD=str(self.record), RF_KIT_ADB=str(adb),
                        RF_TEST_SDCARD=str(self.sdcard), RF_KIT_DOWNLOADS=str(self.downloads),
                        RF_KIT_DRIVE='none', RF_KIT_NO_OPEN='1', RF_KIT_ALERT_FILE=str(self.alerts),
                        RF_KIT_WAIT_MINUTES='0.5', RF_KIT_SOURCE=str(PS1))

    def run(self, *args: str, react: dict | None = None, timeout: float = 300, **env) -> tuple[int, str]:
        """Run rf-kit; react maps a text the tool prints to what the person does then."""
        cmd = [self.shell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(PS1), *args]
        self.runs = getattr(self, 'runs', 0) + 1
        job = Background(cmd, {**self.env, **env}, self.tmp / f'pc-{self.runs}.out', timeout=timeout)
        pending = dict(react or {})
        while True:
            done = job.poll() is not None or not job.thread.is_alive()
            text = job.text()
            for trigger in [t for t in pending if t in text]:
                pending.pop(trigger)()
            if done:
                break
            time.sleep(0.1)
        job.thread.join()
        text = job.text()
        assert not pending, f'never printed {list(pending)}:\n' + text
        return job.returncode, text

    def stage(self, name: str, **kit) -> dict:
        """bash termux/rf-kit.sh send NAME: the kit in Download, then its marker."""
        manifest = fake_kit(self.phone / name, **kit)
        (self.phone / f'{name}.to-pc').write_text(manifest['next_key_digest'] + '\n')
        return manifest

    def clear_phone(self) -> None:
        shutil.rmtree(self.phone)
        self.phone.mkdir()

    def drive_zip(self, kit: Path, drop: tuple = (), change: tuple = (), from_phone: bool = False) -> Path:
        """What the browser saves when Google Drive downloads a folder: a zip of it. Or the file that a
        phone without a PC has put there."""
        part = self.downloads / (f'{kit.name}.zip.crdownload' if from_phone else f'{kit.name}-20261219T153000Z-001.zip.crdownload')
        with zipfile.ZipFile(part, 'w') as z:
            for f in sorted(kit.iterdir()):
                if f.name not in drop:
                    z.writestr(f.name if from_phone else f'{kit.name}/{f.name}', f.read_bytes() + (b'x' if f.name in change else b''))
        return part.rename(part.with_name(part.name[:-len('.crdownload')]))

    def drive_folder(self, kit: Path) -> Path:
        """Some browsers save it as a folder."""
        dst = self.downloads / kit.name
        shutil.copytree(kit, dst)
        old = time.time() - 60  # its files finished writing a minute ago; the folder is new
        for f in dst.iterdir():
            os.utime(f, (old, old))
        os.utime(dst, None)
        return dst

    def adb_calls(self) -> str:
        return (self.sdcard.parent / 'adb.log').read_text(encoding='utf-8')


def test_the_pc_tool_is_ascii_and_runs_on_windows_powershell_5():
    text = PS1.read_bytes()
    text.decode('ascii')  # Windows PowerShell 5.1 reads a BOM-less script as ANSI
    code = '\n'.join(line.split('#')[0] for line in text.decode().splitlines())
    for construct in ('??', '?.', '&&', '||', '-AsHashtable', '$IsWindows', '-Parallel', 'Join-Path -AdditionalChildPath'):
        assert construct not in code, f'{construct} needs PowerShell 7'
    # Script functions in 5.1, which it cannot load when started from PowerShell 7 (its module path
    # is inherited): this is how the CI runs it, and how a person starting it from pwsh would.
    for construct in ('Get-FileHash', 'New-TemporaryFile', 'Format-Hex', 'New-Guid', 'Import-PowerShellDataFile'):
        assert construct not in code, f'{construct} fails in Windows PowerShell 5.1 started from PowerShell 7'


@needs_ps
@pytest.mark.parametrize('shell', SHELLS)
def test_the_pc_keeps_a_kit_here_and_in_google_drive_before_the_phone_lets_go(tmp_path, shell):
    pc = PC(tmp_path, shell)
    kit = fake_kit(pc.phone / 'rf-kit-3')  # in Download, but the phone has not finished: no marker
    fake_record(pc.record, kit['next_key_digest'])
    code, out = pc.run('save', RF_KIT_WAIT_MINUTES='0.05')
    assert code == 3 and 'No kit arrived from the phone' in out
    assert not (pc.keys / 'rf-kit-3').exists()
    staged = _sums(pc.phone / 'rf-kit-3')
    (pc.phone / 'rf-kit-3.to-pc').write_text(kit['next_key_digest'] + '\n')
    code, out = pc.run('save', react={'click Download': lambda: pc.drive_zip(pc.keys / 'rf-kit-3')})
    assert code == 0, out
    assert 'PC copy OK (7 files, private keys sealed, matches the public record)' in out
    assert 'Google Drive copy OK: all 7 files of rf-kit-3 match the copy on this PC byte for byte.' in out
    assert _sums(pc.keys / 'rf-kit-3') == staged
    assert sorted(os.listdir(pc.downloads)) == []  # the download used for the check is gone
    assert not (pc.phone / 'rf-kit-3').exists()  # the copy in Download is not needed any more
    assert _parse_receipt((pc.phone / 'rf-kit-3.sha256').read_text()) == staged
    assert (pc.phone / 'rf-kit-3.to-pc').exists()  # the phone deletes it, with its own copy
    assert 'double quote' not in out
    # Run again: it was confirmed already, nothing to wait for.
    code, out = pc.run('save')
    assert code == 0 and 'This PC confirmed rf-kit-3 already' in out
    code, out = pc.run('check', '-Scheduled')
    assert code == 0, out
    assert 'rf-kit-3  OK' in out and 'Google Drive copy of rf-kit-3: checked' in out
    assert not pc.alerts.exists()
    assert 'saved rf-kit-3 on this PC' in (pc.keys / 'rf-kit.log').read_text()


@needs_ps
@pytest.mark.parametrize('shell', SHELLS)
def test_the_pc_refuses_a_kit_that_is_not_right(tmp_path, shell):
    pc = PC(tmp_path, shell)
    committed = fake_kit(tmp_path / 'elsewhere' / 'rf-kit-2')
    fake_record(pc.record, committed['next_key_digest'])
    pc.stage('rf-kit-4', sealed=False)
    code, out = pc.run('save')
    assert code == 1 and 'signing_key.pem is NOT SEALED' in out and 'Nothing was changed' in out
    assert not (pc.keys / 'rf-kit-4').exists() and (pc.phone / 'rf-kit-4').exists()
    assert not (pc.phone / 'rf-kit-4.sha256').exists()
    pc.clear_phone()
    pc.stage('rf-kit-5')  # older than the newest anchor, which commits to another kit
    code, out = pc.run('save')
    assert code == 1 and 'it is not the kit the public record commits to (anchor #9' in out
    pc.clear_phone()
    pc.stage('rf-kit-8', custody={'ed25519': 'file', 'mldsa87': 'file'})  # rf_core would refuse it
    code, out = pc.run('save')
    assert code == 1 and 'does not say for each key whether a file or a device holds it' in out
    pc.clear_phone()
    pc.stage('rf-kit-7')
    swapped = tmp_path / 'elsewhere' / 'rf-kit-2' / 'signing_key_mldsa87.pub.pem'
    shutil.copyfile(swapped, pc.phone / 'rf-kit-7' / 'signing_key_mldsa87.pub.pem')
    code, out = pc.run('save')
    assert code == 1 and 'its public keys do not match rf-next-key.json' in out
    pc.clear_phone()
    # A kit made after the newest anchor (a rotation not published yet) is kept, with a note.
    pc.stage('rf-kit-6', created_at=NOW - dt.timedelta(hours=1))
    code, out = pc.run('save', react={'click Download': lambda: pc.drive_zip(pc.keys / 'rf-kit-6')})
    assert code == 0, out
    assert 'the public record does not show rf-kit-6 yet' in out and (pc.phone / 'rf-kit-6.sha256').exists()
    pc.clear_phone()
    code, out = pc.run('save', RF_TEST_DEVICES='')
    assert code == 1 and 'Phone not found' in out
    code, out = pc.run('save', RF_TEST_DEVICES='RFTEST01\tunauthorized')
    assert code == 1 and 'tap Allow' in out


@needs_ps
@pytest.mark.parametrize('shell', SHELLS)
def test_a_bad_google_drive_copy_keeps_the_kit_on_the_phone_until_it_is_fixed(tmp_path, shell):
    pc = PC(tmp_path, shell)
    kit = pc.stage('rf-kit-3')
    fake_record(pc.record, kit['next_key_digest'])
    mine = pc.keys / 'rf-kit-3'
    code, out = pc.run('save', react={'click Download': lambda: pc.drive_zip(mine, drop=('signing_key_slhdsa.pem',))})
    assert code == 1, out
    assert 'STOP: the Google Drive copy of rf-kit-3 is not right (missing: signing_key_slhdsa.pem)' in out
    assert 'The phone keeps its copy of rf-kit-3 until the Google Drive copy is checked' in out
    assert mine.exists() and not (pc.phone / 'rf-kit-3.sha256').exists()
    assert sorted(os.listdir(pc.downloads)) == []  # a partial copy of the kit is deleted
    # rf-kit save again: the phone still waits, the PC holds the kit, only Google Drive is left.
    code, out = pc.run('save', react={'click Download': lambda: pc.drive_zip(mine, change=('rf-next-key.json',))})
    assert code == 1 and 'is on this PC already' in out and 'different: rf-next-key.json' in out
    assert len(os.listdir(pc.downloads)) == 1  # it holds a file that is not the kit's: kept
    shutil.rmtree(pc.downloads)
    pc.downloads.mkdir()
    code, out = pc.run('drive', 'rf-kit-3', react={'click Download': lambda: pc.drive_folder(mine)})
    assert code == 0, out
    assert 'Google Drive copy OK' in out and 'Told the phone: it deletes its copy of rf-kit-3 now.' in out
    assert _parse_receipt((pc.phone / 'rf-kit-3.sha256').read_text()) == _sums(mine)
    assert sorted(os.listdir(pc.downloads)) == []


@needs_ps
@pytest.mark.parametrize('shell', SHELLS)
def test_a_folder_download_is_read_only_once_it_is_complete(tmp_path, shell):
    pc = PC(tmp_path, shell)
    mine = pc.keys / 'rf-kit-3'
    fake_kit(mine)
    files = sorted(mine.iterdir())
    dst = pc.downloads / mine.name
    old = time.time() - 60

    def put(batch):  # an unzip or a copy: the files keep their own, older times
        for f in batch:
            shutil.copyfile(f, dst / f.name)
            os.utime(dst / f.name, (old, old))

    def download():
        dst.mkdir()
        put(files[:3])
        threading.Timer(3, put, args=(files[3:],)).start()

    code, out = pc.run('drive', 'rf-kit-3', react={'click Download': download})
    assert code == 0, out
    assert 'Google Drive copy OK: all 7 files of rf-kit-3 match' in out


@needs_ps
@pytest.mark.parametrize('shell', SHELLS)
def test_the_pc_sends_the_committed_kit_restoring_it_from_google_drive_if_needed(tmp_path, shell):
    pc = PC(tmp_path, shell)
    kit3 = fake_kit(pc.keys / 'rf-kit-3')
    fake_kit(pc.keys / 'rf-kit-2')  # an older kit
    later = NOW + dt.timedelta(days=8)
    fake_record(pc.record, kit3['next_key_digest'],
                replacement={'replaced_at': 8, 'replaces': 'e' * 64, 'effective_at': _iso(later)})
    code, out = pc.run('send')
    assert code == 0, out
    assert "rf-kit-3 is in the phone's Download folder" in out and 'bash termux/rf-kit.sh rotate' in out
    assert 'The phone can rotate with it from' in out
    assert _sums(pc.phone / 'rf-kit-3') == _sums(pc.keys / 'rf-kit-3')
    assert (pc.phone / 'rf-kit-3.to-phone').read_text().strip() == kit3['next_key_digest']
    code, out = pc.run('send', 'rf-kit-2')
    assert code == 1 and 'rf-kit-2 is not the kit the public record commits to' in out
    pc.clear_phone()
    (pc.phone / 'rf-kit-3.to-pc').write_text('x\n')  # the phone is sending it to the PC itself
    code, out = pc.run('send')
    assert code == 1 and 'The phone is sending rf-kit-3' in out and not (pc.phone / 'rf-kit-3').exists()
    pc.clear_phone()
    # The copy here is damaged: it is restored from a Google Drive download first.
    drive_copy = tmp_path / 'drive' / 'rf-kit-3'
    shutil.copytree(pc.keys / 'rf-kit-3', drive_copy)
    shutil.copyfile(pc.keys / 'rf-kit-2' / 'signing_key.pub.pem', pc.keys / 'rf-kit-3' / 'signing_key.pub.pem')
    code, out = pc.run('check')
    assert code == 1 and 'rf-kit-3, the kit the public record commits to, is damaged' in out
    code, out = pc.run('send', react={'click Download': lambda: pc.drive_zip(drive_copy)})
    assert code == 0, out
    assert 'Restored rf-kit-3 on this PC from Google Drive' in out
    assert _sums(pc.keys / 'rf-kit-3') == _sums(drive_copy) == _sums(pc.phone / 'rf-kit-3')
    assert len(list(pc.keys.glob('rf-kit-3-old-*'))) == 1  # the damaged copy is kept
    assert sorted(os.listdir(pc.downloads)) == []
    code, out = pc.run('check')
    assert code == 0, out
    # It is gone from this PC, and a phone without a PC has put it in Google Drive, as one file.
    shutil.rmtree(pc.keys / 'rf-kit-3')
    pc.clear_phone()
    code, out = pc.run('send', react={'click Download': lambda: pc.drive_zip(drive_copy, from_phone=True)})
    assert code == 0 and 'Restored rf-kit-3 on this PC from Google Drive' in out, out
    assert _sums(pc.keys / 'rf-kit-3') == _sums(drive_copy) == _sums(pc.phone / 'rf-kit-3')
    # The phone pulled out half way: nothing half-sent stays behind.
    pc.clear_phone()
    code, out = pc.run('send', RF_TEST_PUSH_FAIL='.to-phone')
    assert code == 1 and 'could not finish sending rf-kit-3' in out
    assert sorted(os.listdir(pc.phone)) == []


@needs_ps
@pytest.mark.parametrize('shell', SHELLS)
def test_the_weekly_check_raises_each_alarm(tmp_path, shell):
    pc = PC(tmp_path, shell)
    code, out = pc.run('check', '-Scheduled')
    assert code == 1 and 'there is no' in out
    kit = fake_kit(pc.keys / 'rf-kit-3')
    digest = kit['next_key_digest']
    pc.alerts.unlink()
    fake_record(pc.record, digest)
    code, out = pc.run('check', '-Scheduled')
    assert code == 0, out
    assert 'OK: the kit the public record commits to is on this PC' in out
    assert 'has not been checked by rf-kit yet' in out and not pc.alerts.exists()

    def alarm(text: str, *args: str, **env) -> str:
        code, out = pc.run('check', '-Scheduled', *args, **env)
        assert code == 1 and text in out, out
        assert text.split(':')[0] in pc.alerts.read_text()
        pc.alerts.unlink()
        return out

    key = pc.keys / 'rf-kit-3' / 'signing_key_mldsa87.pem'
    saved = key.read_bytes()
    key.unlink()
    alarm('rf-kit-3, the kit the public record commits to, is damaged: signing_key_mldsa87.pem is missing')
    key.write_bytes(_pem(PLAIN, os.urandom(32)))
    alarm('signing_key_mldsa87.pem is NOT SEALED')
    key.write_bytes(saved)
    fake_record(pc.record, 'f' * 64)
    alarm('the kit the public record commits to (ffffffffffff) is not on this PC')
    fake_record(pc.record, 'f' * 64, replacement={'replaced_at': 9, 'replaces': digest,
                                                  'effective_at': _iso(NOW + dt.timedelta(days=13))})
    out = alarm('anchor #9 replaces your kit rf-kit-3 with one that is not on this PC')
    assert "the node's keys are stolen: rotate with rf-kit-3 before then" in out
    assert 'rf-kit-3  REPLACED by the record' in out
    fake_record(pc.record, digest, created_at=NOW - dt.timedelta(days=5))
    alarm('the public record has not grown since')
    # The record unreadable now and then is fine; for weeks, it is a problem.
    fake_record(pc.record, digest)
    code, out = pc.run('check')
    assert code == 0 and 'kits      none' not in out, out  # one kit alone is counted, on 5.1 too
    code, out = pc.run('check', RF_KIT_RECORD=str(tmp_path / 'nowhere'))
    assert code == 0 and 'could not be read' in out and 'OK for now: intact kit(s) on this PC: rf-kit-3' in out
    state_path = pc.keys / 'rf-kit-state.json'
    state = json.loads(state_path.read_text())
    state['record_ok_at'] = _iso(NOW - dt.timedelta(days=30))
    state_path.write_text(json.dumps(state))
    alarm('the public record could not be read for 21 days or more', RF_KIT_RECORD=str(tmp_path / 'nowhere'))
    # A Google Drive copy checked long ago is worth checking again.
    code, out = pc.run('drive', 'rf-kit-3', react={'click Download': lambda: pc.drive_zip(pc.keys / 'rf-kit-3')})
    assert code == 0, out
    state = json.loads(state_path.read_text())
    assert [entry['kit'] for entry in state['drive']] == ['rf-kit-3']
    state['drive'][0]['checked_at'] = _iso(NOW - dt.timedelta(days=200))
    state_path.write_text(json.dumps(state))
    code, out = pc.run('check')
    assert code == 0 and 'check it again with  rf-kit drive rf-kit-3' in out


@needs_ps
@pytest.mark.parametrize('shell', SHELLS)
def test_the_pc_deletes_a_used_kit_here_and_in_google_drive(tmp_path, shell):
    pc = PC(tmp_path, shell)
    pc.drive.mkdir(parents=True)
    drive = {'RF_KIT_DRIVE': str(pc.drive)}
    used = fake_kit(pc.keys / 'rf-kit-2', created_at=NOW - dt.timedelta(days=30))
    shutil.copytree(pc.keys / 'rf-kit-2', pc.keys / 'rf-kit-2-old-20261212091430')
    shutil.copytree(pc.keys / 'rf-kit-2', pc.drive / 'rf-kit-2')
    fake_kit(pc.keys / 'rf-kit-1', created_at=NOW - dt.timedelta(days=60))  # not the keys in force: kept
    in_force = (used['key_id'], used['pq_key_id'], used['slh_key_id'])
    fake_record(pc.record, used['next_key_digest'])  # no rotation yet
    code, out = pc.run('retire', **drive)
    assert code == 0 and 'No used kit here' in out
    made = tmp_path / 'phone' / 'rf-kit-3'
    nxt = fake_kit(made)
    fake_record(pc.record, nxt['next_key_digest'], seq=12, in_force=in_force)  # rotated to rf-kit-2's keys
    code, out = pc.run('retire', **drive)  # the next kit is not here yet: nothing is deleted
    assert code == 1 and 'is not on this PC, so no kit is deleted' in out
    shutil.copytree(made, pc.phone / 'rf-kit-3')
    (pc.phone / 'rf-kit-3.to-pc').write_text(nxt['next_key_digest'] + '\n')
    code, out = pc.run('save', react={'click Download': lambda: pc.drive_zip(pc.keys / 'rf-kit-3')}, **drive)
    assert code == 0 and 'Deleted rf-kit-2' not in out, out  # a used kit is a backup of the keys in force
    code, out = pc.run('check', **drive)
    assert code == 0 and 'rf-kit-2  used: the keys the node signs with now' in out, out
    assert sorted(os.listdir(pc.drive)) == ['rf-kit-2', 'rf-kit-3']
    assert (pc.keys / 'rf-kit-2-old-20261212091430').exists()
    # After the passphrase changed (rf-kit.sh rekey): the old one opens those copies.
    code, out = pc.run('retire', **drive)
    assert code == 0, out
    for gone in ('rf-kit-2 from this PC', 'rf-kit-2-old-20261212091430 from this PC',
                 'rf-kit-2 from Google Drive for desktop'):
        assert f'Deleted {gone}: the node signs with its keys now (anchor #12)' in out
    assert 'Trash' in out and 'delete rf-kit-2 forever' in out
    assert sorted(p.name for p in pc.keys.iterdir() if p.is_dir()) == ['rf-kit-1', 'rf-kit-3']
    assert sorted(os.listdir(pc.drive)) == ['rf-kit-3']
    assert 'deleted the used kit rf-kit-2' in (pc.keys / 'rf-kit.log').read_text()
    code, out = pc.run('retire', **drive)
    assert code == 0 and 'No used kit here' in out
    code, out = pc.run('check', **drive)
    assert code == 0 and 'rf-kit-2' not in out, out


@needs_ps
@pytest.mark.skipif(os.name == 'nt', reason='install would change this Windows account (PATH, Task Scheduler)')
@pytest.mark.parametrize('shell', SHELLS)
def test_install_and_update(tmp_path, shell):
    pc = PC(tmp_path, shell)
    tools = pc.keys / 'tools'
    code, out = pc.run('install')
    assert code == 1 and 'kits      none' in out  # it ends with a check: no kit here yet
    assert (tools / 'rf-kit.ps1').read_bytes() == PS1.read_bytes()
    assert (tools / 'rf-kit.cmd').read_bytes() == (
        f'@powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{tools / "rf-kit.ps1"}" %*\r\n').encode()
    assert 'No Task Scheduler on this system' in out
    (tools / 'rf-kit.ps1').write_text('# an old rf-kit\n')
    code, out = pc.run('update')
    assert code == 0 and (tools / 'rf-kit.ps1').read_bytes() == PS1.read_bytes()
    broken = tmp_path / 'broken.ps1'
    broken.write_text('function {\n')
    code, out = pc.run('update', RF_KIT_SOURCE=str(broken))
    assert code == 1 and 'does not parse' in out and (tools / 'rf-kit.ps1').read_bytes() == PS1.read_bytes()
    code, out = pc.run('help')
    assert code == 0 and 'rf-kit save' in out
    assert pc.run('nonsense')[0] == 1


# ------------------------------------------------------- end to end ---
@pq
@phone_runs
@pytest.mark.skipif('pwsh' not in SHELLS, reason='needs PowerShell 7')
def test_a_kit_goes_from_the_phone_to_the_pc_and_google_drive_and_back_for_a_rotation(tmp_path):
    sdcard, record = tmp_path / 'sdcard', tmp_path / 'record'
    phone = Phone(tmp_path, sdcard, record)
    pc = PC(tmp_path, 'pwsh', sdcard, record)
    pc.drive.mkdir()
    pc.env['RF_KIT_DRIVE'] = str(pc.drive)  # Google Drive for desktop copies; the download checks
    first = _manifest(phone.home / 'rf-kit-1')

    sending = phone.start('send', 'rf-kit-1')
    _wait_for((phone.download / 'rf-kit-1.to-pc').exists, what='the phone to put rf-kit-1 in Download')
    code, out = pc.run('save', react={'click Download': lambda: pc.drive_zip(pc.drive / 'rf-kit-1')})
    assert code == 0, out
    assert 'matches the public record' in out and 'Copied rf-kit-1 into Google Drive for desktop' in out
    phone_out = sending.communicate(timeout=120)[0]
    assert sending.returncode == 0 and 'rf-kit-1 is off the phone' in phone_out, phone_out
    assert not (phone.home / 'rf-kit-1').exists() and sorted(os.listdir(phone.download)) == []
    assert _sums(pc.keys / 'rf-kit-1') == _sums(pc.drive / 'rf-kit-1')
    code, out = pc.run('check')
    assert code == 0 and 'rf-kit-1  OK' in out, out  # the PC's own key ids agree with the node's

    # Rotation day: the PC sends the kit back, the phone upgrades, publishes, sends the new kit.
    code, out = pc.run('send')
    assert code == 0, out
    rotating = phone.start('rotate', '--yes')
    _wait_for((phone.download / 'rf-kit-2.to-pc').exists, timeout=300, what='the rotation and rf-kit-2')
    code, out = pc.run('save', react={'click Download': lambda: pc.drive_zip(pc.drive / 'rf-kit-2')})
    assert code == 0 and 'matches the public record' in out, out
    phone_out = rotating.communicate(timeout=180)[0]
    assert rotating.returncode == 0, phone_out
    assert 'Rotated: the node signs with suite v6 keys now' in phone_out and 'rf-kit-2 is off the phone' in phone_out
    status = phone.rotate_keys('status')
    assert status['suite'] == 'v6' and status['key_id'] == first['key_id']
    assert status['next_key_digest'] == _manifest(pc.keys / 'rf-kit-2')['next_key_digest']
    assert not list(phone.home.glob('rf-kit-*')) and sorted(os.listdir(phone.download)) == []
    code, out = pc.run('check')
    assert code == 0, out
    assert 'rf-kit-1  used: the keys the node signs with now' in out and 'rf-kit-2  OK' in out
    assert "'shell'" in pc.adb_calls()
