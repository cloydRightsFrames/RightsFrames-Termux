"""The API against Schemathesis, a fuzzer for APIs that others wrote.

It reads docs/openapi.json and nothing else. From that it makes requests that fit the contract,
requests that break it in one place, and chains in which one answer feeds the next request. Every
answer has to be one that the contract names, in the form that it gives there; what fits has to be
taken and what does not refused; nothing may get in without a token, or fail with an error of the
server's own. RF_TEST_API_EXAMPLES=3000 RF_TEST_API_SEED=7 looks longer, and elsewhere.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import by_hand  # noqa: E402
from core import rf_auth  # noqa: E402
from outside_programs import answers, find, free_port, needs, needs_openssl, openssl, run, serving  # noqa: E402

pytestmark = needs('schemathesis')

EXAMPLES, SEED = os.environ.get('RF_TEST_API_EXAMPLES', '60'), os.environ.get('RF_TEST_API_SEED', '1')
NODE_KEY = 'the-one-key-of-this-node'
OLD = '^/(entries|anchor)$'


class Server:
    def __init__(self, folder: Path, port: int):
        self.url, self.folder, self.token = f'http://127.0.0.1:{port}', folder, folder / 'token'

    def get(self, path: str) -> bytes:
        request = urllib.request.Request(self.url + path, headers={'Authorization': f'Bearer {self.token.read_text().strip()}'})
        with urllib.request.urlopen(request, timeout=60) as answer:
            return answer.read()


@pytest.fixture(scope='module')
def server(tmp_path_factory):
    folder, port = tmp_path_factory.mktemp('api'), free_port()
    (folder / 'data').mkdir(mode=0o700)
    env = {**os.environ, 'PYTHONPATH': str(ROOT), 'RF_DATA_DIR': str(folder / 'data'), 'RF_KEY_PASSPHRASE': 'a passphrase for a test',
           'RF_PORT': str(port), 'RF_TRUSTED_PROXIES': '127.0.0.1', 'RF_API_KEY': NODE_KEY}
    subprocess.run([sys.executable, str(ROOT / 'tools' / 'rf_principal.py'), 'create', '--id', 'tester', '--scopes',
                    ','.join(sorted(rf_auth.SCOPES)), '--token-file', str(folder / 'token')],
                   env=env, check=True, capture_output=True, timeout=60)
    with serving(sys.executable, '-m', 'core.serve', log=folder / 'log', ready=answers(port), env=env):
        yield Server(folder, port)


def fuzz(server: Server, header: str, which: str, *more: str) -> str:
    """Let it loose on the operations that `which` chooses; what it said, if it found nothing."""
    done = subprocess.run(
        [find('schemathesis'), '--no-color', 'run', str(ROOT / 'docs' / 'openapi.json'), '--url', server.url, '--header', header,
         which, OLD, '--checks', 'all', '--max-examples', EXAMPLES, '--seed', SEED, '--workers', '4',
         '--continue-on-failure', '--generation-database', 'none', '--warnings', 'off', *more],
        cwd=server.folder, env={**os.environ, 'PYTHONPATH': str(ROOT / 'tests' / 'outside'), 'SCHEMATHESIS_HOOKS': 'schemathesis_hooks'},
        capture_output=True, text=True, timeout=1500, check=False)
    assert done.returncode == 0 and 'No issues found' in done.stdout, done.stdout[-12000:] + done.stderr[-2000:]
    return done.stdout


def test_the_server_does_what_the_contract_says(server):
    said = fuzz(server, f'Authorization: Bearer {server.token.read_text().strip()}', '--exclude-path-regex')
    contract = json.loads((ROOT / 'docs' / 'openapi.json').read_text(encoding='utf-8'))['paths']
    operations = sum(len(methods) for path, methods in contract.items() if not re.search(OLD, path))
    assert re.search(rf'Tested: {operations}$', said, re.M), said[-2000:]
    assert int(re.search(r'(\d+) generated', said)[1]) >= 1000, said[-2000:]
    assert ' 500 ' not in server.get('/v1/metrics').decode(), 'it met an error of the server'


def test_the_two_endpoints_from_before_v1_do_too(server):
    # That one check takes the key out of a request, where --header puts it in again. Whether a
    # request without the key is refused, ignored_auth looks at as well.
    said = fuzz(server, f'X-API-Key: {NODE_KEY}', '--include-path-regex', '--exclude-checks', 'missing_required_header')
    assert 'Tested: 2\n' in said, said[-2000:]


@needs_openssl()
def test_the_record_is_sound_after_all_that(server, monkeypatch):
    """The entries hold whatever the fuzzer thought of. The verifier and the check by hand agree on them."""
    monkeypatch.setenv('OPENSSL', openssl())
    assert json.loads(server.get('/v1/ledger/verify'))['ok'] is True
    bundle = server.folder / 'bundle.zip'
    bundle.write_bytes(server.get('/v1/evidence/export'))
    pin = by_hand.newest(bundle)
    run(sys.executable, '-I', str(ROOT / 'verifier' / 'rf_verify.py'), str(bundle), f'--pin-anchor={pin}')
    done = by_hand.check(bundle, pin)
    assert done.returncode == 0, done.stderr
