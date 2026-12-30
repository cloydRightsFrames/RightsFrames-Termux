"""tools/rf_principal.py: the first token of a node, and every later one."""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools' / 'rf_principal.py'


@pytest.fixture()
def run(tmp_path):
    data = tmp_path / 'data'
    data.mkdir(mode=0o700)
    env = {**os.environ, 'RF_DATA_DIR': str(data)}

    def call(*args, code=0):
        done = subprocess.run([sys.executable, str(TOOL), *args], env=env, cwd=tmp_path, capture_output=True,
                              text=True, timeout=60)
        assert done.returncode == code, done.stderr
        return done.stdout if code == 0 else done.stderr

    def who(token):
        """The principal that the node sees behind a token, asked in a process of its own."""
        done = subprocess.run([sys.executable, '-c',
                               'import sys; sys.path.insert(0, sys.argv[1]); import rf_auth\n'
                               'found = rf_auth.authenticate(sys.stdin.read())\n'
                               'print(found["id"] if found else "nobody")', str(ROOT / 'core')],
                              env=env, input=token, capture_output=True, text=True, check=True, timeout=60)
        return done.stdout.strip()

    call.who, call.data = who, data
    return call


def _token(output):
    lines = [line for line in output.splitlines() if line.startswith('TOKEN=')]
    assert len(lines) == 1
    return lines[0].removeprefix('TOKEN=')


def test_the_token_that_create_shows_opens_the_api(run):
    output = run('create', '--id', 'billing-agent', '--scopes', 'entries:write, ledger:read')
    assert 'PRINCIPAL=billing-agent\nSCOPES=entries:write,ledger:read\n' in output
    assert run.who(_token(output)) == 'billing-agent'
    # Neither the list nor the ledger holds it.
    assert _token(output) not in run('list')
    assert _token(output).encode() not in (run.data / 'ledger.db').read_bytes()


def test_a_token_file_is_new_and_readable_by_its_owner_alone(run, tmp_path):
    output = run('create', '--id', 'ops', '--scopes', 'admin:principals', '--token-file', 'ops.token')
    path = tmp_path / 'ops.token'
    assert output.endswith('TOKEN_FILE=ops.token\n') and 'TOKEN=' not in output
    if os.name == 'posix':
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert run.who(path.read_text().strip()) == 'ops'
    # A file that exists is not touched, and no principal is made whose token would be lost.
    before = path.read_bytes()
    assert 'ERROR' in run('create', '--id', 'other', '--scopes', 'ledger:read', '--token-file', 'ops.token', code=1)
    assert path.read_bytes() == before
    assert [p['id'] for p in json.loads(run('list'))] == ['ops']


def test_a_refused_principal_leaves_no_token_file(run, tmp_path):
    assert 'unknown scopes' in run('create', '--id', 'ops', '--scopes', 'everything', '--token-file', 't', code=1)
    assert not (tmp_path / 't').exists()


def test_rotate_replaces_the_token_at_once_or_after_a_while(run):
    first = _token(run('create', '--id', 'ops', '--scopes', 'admin:principals'))
    second = _token(run('rotate', '--id', 'ops'))
    assert (run.who(first), run.who(second)) == ('nobody', 'ops')
    third = _token(run('rotate', '--id', 'ops', '--overlap-seconds', '3600', '--expires-in-days', '30'))
    assert (run.who(second), run.who(third)) == ('ops', 'ops')
    listed = json.loads(run('list'))[0]
    assert listed['previous_token_until'] < listed['expires_at']
    assert 'not found' in run('rotate', '--id', 'nobody-here', code=1)


def test_if_absent_makes_no_second_token(run):
    run('create', '--id', 'ops', '--scopes', 'ledger:read')
    assert run('create', '--id', 'ops', '--scopes', 'ledger:read', '--if-absent') == 'EXISTS=ops\n'
    assert 'already exists' in run('create', '--id', 'ops', '--scopes', 'ledger:read', code=1)


def test_a_revoked_principal_is_out(run):
    token = _token(run('create', '--id', 'reader', '--scopes', 'ledger:read'))
    assert run('revoke', '--id', 'reader') == 'REVOKED=reader\n'
    assert run.who(token) == 'nobody'
    assert 'revoked' in run('rotate', '--id', 'reader', code=1)


def test_the_data_directory_has_to_be_named(run, tmp_path):
    done = subprocess.run([sys.executable, str(TOOL), 'list'], capture_output=True, text=True, timeout=60,
                          env={k: v for k, v in os.environ.items() if k != 'RF_DATA_DIR'})
    assert done.returncode == 2 and 'RF_DATA_DIR' in done.stderr
