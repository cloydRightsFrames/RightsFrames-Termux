"""Witnessing against the witness programs that the public witnesses run.

tests/test_witness.py drives this project's node with this project's own reference witness.
Here the witnesses are litewitness (filippo.io/torchwood) and omniwitness
(transparency-dev/witness), each a separate process with keys made by its own tool, which
learns about the log from a witness-network.org list, as the public ones do. The node knows
nothing about them but an address and a public key.
"""
from __future__ import annotations

import functools
import http.server
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from contextlib import ExitStack
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_core  # noqa: E402
from outside_programs import answers, free_port, needs, run, serving  # noqa: E402

pytestmark = [needs('liteagent', 'litewitness', 'witnessctl', 'generate_keys', 'omniwitness'),
              pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA')]

_spec = importlib.util.spec_from_file_location('rf_witness_outside_test', ROOT / 'verifier' / 'rf_witness.py')
verifier = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = verifier
_spec.loader.exec_module(verifier)

VKEY = r'[^\s+]+\+[0-9a-f]{8}\+[A-Za-z0-9+/=]+'


class Node:
    """A node in its own folder, driven by its command line only."""

    def __init__(self, base: Path):
        self.base = base
        base.mkdir(parents=True, exist_ok=True)
        self.env = {**{k: v for k, v in os.environ.items() if not k.startswith('RF_')},
                    'RF_DATA_DIR': str(base), 'RF_SIGNATURE_SUITE': 'v5'}

    def python(self, *args: object, code: int = 0) -> str:
        done = subprocess.run([sys.executable, *map(str, args)], cwd=ROOT, env=self.env, capture_output=True,
                              text=True, timeout=120, check=False)
        assert done.returncode == code, done.stdout + done.stderr
        return done.stdout + done.stderr

    def anchor(self, *texts: str) -> None:
        """One entry and one anchor for each text."""
        self.python('-c', 'import sys; sys.path.insert(0, ".")\nfrom core import rf_core\n'
                          f'for text in {texts!r}:\n    rf_core.append_entry("evt", {{"text": text}}); rf_core.create_anchor()')

    def checkpoint(self, *args: object, code: int = 0) -> str:
        return self.python('tools/rf_checkpoint.py', '--data-dir', self.base, *args, code=code)

    def log_vkey(self) -> str:
        return re.search(rf'^log verifier key: ({VKEY})$', self.checkpoint('show'), re.M)[1]

    def hashes(self) -> list[str]:
        return [json.loads(line)['anchor_hash'] for line in (self.base / 'anchors.jsonl').read_text().splitlines()]

    def witnessed(self) -> bytes:
        return (self.base / 'witnessed_checkpoint.txt').read_bytes()


def network_entry(node: Node) -> str:
    """The log as the witness network lists it, out of the node's own request to be listed."""
    request = node.checkpoint('request', '--contact', 'https://example.org/contact')
    vkey = re.search(rf'^Verifier key: ({VKEY})$', request, re.M)[1]
    rate = re.search(r'\(qpd (\d+)\)', request)[1]
    contact = re.search(r'^Contact: (\S+)$', request, re.M)[1]
    return f'logs/v0\n\nvkey {vkey}\nqpd {rate}\ncontact {contact}\n'


@pytest.fixture
def node(tmp_path):
    made = Node(tmp_path / 'node')
    made.anchor('one', 'two', 'three')
    made.checkpoint('init')
    return made


@pytest.fixture
def outside(node, tmp_path):
    """Both outside witnesses, running, with the log on their list: name -> (address, public keys)."""
    listed = tmp_path / 'list'
    listed.mkdir()
    (listed / 'logs').write_text(network_entry(node))
    # The path of a Unix socket must be short, and pytest's folders are not.
    with ExitStack() as stack:
        short = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='rf-')))
        yield {'witness.test/lite': litewitness(stack, tmp_path, short, listed),
               'witness.test/omni': omniwitness(stack, tmp_path, listed)}


def litewitness(stack: ExitStack, tmp: Path, short: Path, listed: Path) -> tuple[str, list[str]]:
    """An ML-DSA-44 key from its own tool and an Ed25519 key, both held by its key agent."""
    name, home = 'witness.test/lite', tmp / 'litewitness'
    home.mkdir()
    made = run('witnessctl', 'gen-witness-key', '-name', name, '-key-file', home / 'pq.pem')
    keys = [re.search(re.escape(name) + r'\+[0-9a-f]{8}\+[A-Za-z0-9+/=]+', made.stdout + made.stderr)[0]]
    ed25519 = Ed25519PrivateKey.generate()
    (home / 'ed.pem').write_bytes(ed25519.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (home / 'ed.pem').chmod(0o600)
    keys.append(verifier.vkey(name, 0x04, ed25519.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)))
    agent, log, port = short / 'agent', home / 'agent.log', free_port()
    held = lambda: dict.fromkeys(re.findall(r'SHA256:[A-Za-z0-9+/]+', log.read_text() if log.exists() else ''))  # noqa: E731
    stack.enter_context(serving('liteagent', '-listen', agent, '-key-file', home / 'pq.pem', '-key-file',
                                home / 'ed.pem', log=log, ready=lambda: agent.exists() and len(held()) == 2))
    stack.enter_context(serving(
        'litewitness', '-db', home / 'witness.db', '-name', name, '-ssh-agent', agent,
        *(part for key in held() for part in ('-key', key)), '-listen', f'127.0.0.1:{port}',
        log=home / 'witness.log', ready=answers(port)))
    run('witnessctl', 'pull-logs', '-db', home / 'witness.db', '-source', listed / 'logs')
    return f'http://127.0.0.1:{port}/', keys


def omniwitness(stack: ExitStack, tmp: Path, listed: Path) -> tuple[str, list[str]]:
    """An ML-DSA-44 key and an Ed25519 key from its own tool; it reads the list from a web server."""
    name, home, port = 'witness.test/omni', tmp / 'omniwitness', free_port()
    home.mkdir()
    keys, paths = [], []
    for kind in ('pq', 'ed'):
        run('generate_keys', '-origin', name, *(['-mldsa'] if kind == 'pq' else []),
            '-out_priv', home / f'{kind}.sec', '-out_pub', home / f'{kind}.pub')
        keys.append((home / f'{kind}.pub').read_text().strip())
        paths += ['--private_key_path', home / f'{kind}.sec']

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(Quiet, directory=str(listed)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    log, merged = home / 'witness.log', 'Successfully merged public witness config'
    stack.enter_context(serving(
        'omniwitness', '--logtostderr', *paths, '--db_file', home / 'witness.db', '--listen', f'127.0.0.1:{port}',
        '--metrics_listen', '', '--public_witness_config_url', f'http://127.0.0.1:{server.server_address[1]}/logs',
        log=log, ready=lambda: answers(port)() and merged in log.read_text()))
    return f'http://127.0.0.1:{port}/', keys


def add(node: Node, outside: dict) -> list[dict]:
    """Name both witnesses to the node, with both keys of each; the keys as the verifier takes them."""
    for url, keys in outside.values():
        for key in keys:
            node.checkpoint('add-witness', '--vkey', key, '--url', url)
    node.checkpoint('quorum', len(outside))
    return [verifier.parse_vkey(key, verifier.COSIGNER_ALGORITHMS) for _, keys in outside.values() for key in keys]


def test_two_outside_witnesses_cosign_and_the_verifier_accepts_them(node, outside, tmp_path):
    trusted = add(node, outside)
    for size, more in ((3, ()), (5, ('four', 'five')), (6, ('six',))):
        if more:
            node.anchor(*more)
        said = node.checkpoint('submit')
        assert f'size: {size}\ncosignatures: 2\nquorum: 2\nquorum_met: yes\n' in said, said
        for strict in (False, True):  # with every key, and with the post-quantum signatures alone
            report = verifier.verify_rightsframes_checkpoint(node.witnessed(), node.hashes(), witnesses=trusted,
                                                             quorum=2, post_quantum_only=strict)
            assert report['size'] == size and report['origin'] == 'rightsframes.online/anchor-log/' + node.hashes()[0]
            assert sorted(c['name'] for c in report['cosigners']) == sorted(outside)
    # The same through a buyer's hands: a bundle, the verifier's command line and the two witnesses' keys.
    node.python('tools/rf_export_evidence.py', '--data-dir', node.base, '--out', tmp_path / 'bundle.zip')
    named = [part for _, keys in outside.values() for key in keys for part in ('--witness', key)]
    said = node.python('verifier/rf_verify.py', tmp_path / 'bundle.zip', *named, '--require-witnessed-head', '--json')
    assert json.loads(said)['status'] == 'VERIFIED', said
    # Neither witness can stand in for the other, and none for one that did not sign.
    with pytest.raises(ValueError):
        verifier.verify_rightsframes_checkpoint(node.witnessed(), node.hashes(), witnesses=trusted, quorum=3)
    with pytest.raises(ValueError):
        verifier.verify_rightsframes_checkpoint(node.witnessed(), node.hashes(), witnesses=trusted[:2], quorum=2)


def test_outside_witnesses_refuse_a_rewritten_log(node, outside, tmp_path):
    """The split view that witnesses are for: the same node, with the same keys, shows another past."""
    trusted = add(node, outside)
    other = Node(tmp_path / 'other')
    shutil.copytree(node.base, other.base, dirs_exist_ok=True)
    node.anchor('four', 'five')
    node.checkpoint('submit')
    cosigned = node.witnessed()

    other.anchor('something else', 'five', 'six')
    assert other.hashes()[:3] == node.hashes()[:3] and other.hashes()[3] != node.hashes()[3]
    said = other.checkpoint('submit', code=3)
    for name in outside:
        assert f'witness: {name} refused: the witness refused: this checkpoint does not extend the history' in said
    assert not (other.base / 'witnessed_checkpoint.txt').exists()
    # What the witnesses did sign does not fit the rewritten log.
    with pytest.raises(ValueError):
        verifier.verify_rightsframes_checkpoint(cosigned, other.hashes(), witnesses=trusted, quorum=2)
    # The true log goes on.
    node.anchor('six')
    node.checkpoint('submit')
    assert verifier.verify_rightsframes_checkpoint(node.witnessed(), node.hashes(), witnesses=trusted,
                                                   quorum=2)['size'] == 6


def test_a_log_that_no_witness_knows_is_not_cosigned(node, outside, tmp_path):
    add(node, outside)
    stranger = Node(tmp_path / 'stranger')
    stranger.anchor('one')
    stranger.checkpoint('init')
    add(stranger, outside)
    # Not listed yet is no refusal: the node goes on waiting, and has nothing to show for it.
    assert 'cosignatures: 0\nquorum: 2\nquorum_met: no\nwaiting: yes\n' in stranger.checkpoint('submit', code=3)
    assert not (stranger.base / 'witnessed_checkpoint.txt').exists()
