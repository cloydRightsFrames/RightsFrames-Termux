"""termux/rf-attest.sh against a real ledger, a synthetic checkout and a fake Termux prefix.

The ledger is built, pinned and sealed with the project's own tools; the git checkout,
package database and sshd config are synthetic, and apt is stubbed on PATH. Fake
credentials are assembled at run time so no credential-shaped literal appears in this
file, and the tests check that no credential value reaches the output, report or log.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'termux' / 'rf-attest.sh'
GITHUB_URL = 'https://github.com/cloydRightsFrames/RightsFrames-Termux.git'
BASH, SH = shutil.which('bash'), shutil.which('sh')
# Python reports Termux as 'android' (3.13 and later) or 'linux' (earlier).
pytestmark = pytest.mark.skipif(
    sys.platform not in ('linux', 'android') or BASH is None or shutil.which('git') is None,
    reason='rf-attest targets Termux (Linux or Android, with bash and git)')

CREDENTIAL_VARS = ('ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_ADMIN_KEY',
                   'OPENAI_API_KEY', 'GITHUB_TOKEN', 'GH_TOKEN', 'AWS_SECRET_ACCESS_KEY',
                   'AWS_SESSION_TOKEN', 'RF_KEY_PASSPHRASE')
FAKE_ANTHROPIC = 'sk-' + 'ant-' + 'api03-' + 'Q7x' * 30
FAKE_GITHUB = 'gh' + 'p_' + 'R4n' * 13
FAKE_AWS = 'AK' + 'IA' + 'Z3K9' * 4
FAKE_PASSWORD = 'hunter2' + 'Zq' * 6
LEDGER_IDS = ('ledger.integrity', 'ledger.pinned', 'ledger.pin_age', 'keys.sealed',
              'keys.required', 'keys.permissions', 'keys.storage')

MAKE_LEDGER = """
import sys
sys.path.insert(0, '.')
from core import rf_core
rf_core.init_db()
for n in range(3):
    rf_core.append_entry('test.event', {'n': n})
rf_core.create_anchor()
"""

NEXT_ANCHOR = """
import sys
sys.path.insert(0, '.')
from core import rf_core
rf_core.append_entry('test.event', {'n': 'later'})
rf_core.create_anchor()
"""


class Node:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.home = tmp / 'home'
        self.prefix = tmp / 'prefix'
        self.stubs = tmp / 'stubs'
        self.data = tmp / 'data'
        self.repo = tmp / 'checkout'
        self.pins = tmp / 'pins.jsonl'
        for path in (self.home, self.prefix, self.stubs):
            path.mkdir()
        self.data.mkdir(mode=0o700)
        self.env = {k: v for k, v in os.environ.items()
                    if (not k.startswith(('GIT_', 'RF_')) or k == 'RF_SIGNATURE_SUITE')
                    and k not in CREDENTIAL_VARS}
        self.env.update(
            HOME=str(self.home), PREFIX=str(self.prefix), PATH=f'{self.stubs}:{os.environ["PATH"]}',
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
            GIT_AUTHOR_NAME='node', GIT_AUTHOR_EMAIL='node@example.invalid',
            GIT_COMMITTER_NAME='node', GIT_COMMITTER_EMAIL='node@example.invalid',
            RF_PQ_SIGNING='off', RF_DATA_DIR=str(self.data), RF_PINS_FILE=str(self.pins),
            RF_REPO_DIR=str(self.repo))
        # sshd -T reads host keys; a failing stand-in makes the config-file fallback the default.
        self.stub('sshd', 'exit 1\n')
        self.stub('apt-mark', 'exit 0\n')
        self.repo.mkdir()
        self.git('init', '-q', '-b', 'main')
        (self.repo / 'README.md').write_text('node\n')
        self.git('add', 'README.md')
        self.git('commit', '-q', '-m', 'init')
        self.git('remote', 'add', 'origin', GITHUB_URL)
        self.git('update-ref', 'refs/remotes/origin/main', 'HEAD')
        self.python('-c', MAKE_LEDGER)
        self.python('tools/rf_pin_anchor.py', 'pin', '--pins', str(self.pins))

    def git(self, *args: str) -> str:
        return subprocess.run(['git', *args], cwd=self.repo, env=self.env, check=True,
                              text=True, capture_output=True).stdout.strip()

    def python(self, *args: str) -> str:
        return subprocess.run([sys.executable, *args], cwd=ROOT, env=self.env, check=True,
                              text=True, capture_output=True).stdout

    def seal(self) -> None:
        passphrase = self.tmp / 'passphrase'
        passphrase.write_text('correct horse battery staple\n')
        passphrase.chmod(0o600)
        self.env['RF_KEY_PASSPHRASE_FILE'] = str(passphrase)
        self.python('tools/rf_seal_keys.py', '--data-dir', str(self.data))
        self.env['RF_REQUIRE_SEALED_KEYS'] = '1'

    def stub(self, name: str, body: str) -> None:
        path = self.stubs / name
        path.write_text(f'#!{SH}\n' + body)
        path.chmod(0o755)

    def run(self, *args: str, script: Path = SCRIPT, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run([BASH, str(script), *args], cwd=self.tmp, env={**self.env, **env},
                              text=True, capture_output=True, timeout=300)

    def attest(self, *args: str, **env: str) -> tuple[subprocess.CompletedProcess, dict, dict]:
        proc = self.run('--json', *args, **env)
        report = json.loads(proc.stdout)
        return proc, report, {c['id']: c for c in report['checks']}

    def reports(self) -> list[Path]:
        return sorted((self.home / '.rightsframes' / 'attest' / 'reports').glob('attest-*.json'))

    def log(self) -> str:
        path = self.home / '.rightsframes' / 'attest' / 'rf-attest.log'
        return path.read_text() if path.exists() else ''

    def ledger_rows(self) -> list[tuple[str, str]]:
        with contextlib.closing(sqlite3.connect(self.data / 'ledger.db')) as conn:
            return conn.execute('SELECT entry_type, payload FROM ledger_entries ORDER BY id').fetchall()


@pytest.fixture
def node(tmp_path):
    return Node(tmp_path)


def statuses(checks: dict) -> dict:
    return {cid: c['status'] for cid, c in checks.items()}


def test_healthy_sealed_node_passes_strict_with_json_only_on_stdout(node):
    node.seal()
    proc, report, checks = node.attest('--strict')
    assert proc.returncode == 0, proc.stderr
    assert statuses(checks) == {
        'checkout.origin': 'pass', 'checkout.clean': 'pass', 'checkout.current': 'pass',
        **{cid: 'pass' for cid in LEDGER_IDS},
        'secrets.files': 'pass', 'secrets.environment': 'pass',
        'termux.packages': 'skip', 'termux.sshd': 'skip'}
    assert report['schema'] == 'rf.node-attestation.v1'
    assert report['summary'] == {'pass': 12, 'warn': 0, 'fail': 0, 'skip': 2}
    assert 'anchor_pinned' in checks['ledger.pinned']['detail']
    (saved,) = node.reports()
    assert saved.stat().st_mode & 0o777 == 0o600
    assert json.loads(saved.read_text()) == report
    assert f'sha256 {hashlib.sha256(saved.read_bytes()).hexdigest()}' in proc.stderr


def test_plaintext_keys_and_missing_requirement_warn_and_fail_only_under_strict(node):
    proc, _, checks = node.attest()
    assert proc.returncode == 0
    assert checks['keys.sealed']['status'] == 'warn'
    assert 'rf_seal_keys.py' in checks['keys.sealed']['detail']
    assert checks['keys.required']['status'] == 'warn'
    assert node.run('--strict').returncode == 4


def test_credentials_are_reported_by_location_and_never_by_value(node):
    bashrc = node.home / '.bashrc'
    bashrc.write_text(f'# shell\nalias ll=ls\nexport ANTHROPIC_API_KEY={FAKE_ANTHROPIC}\n')
    bashrc.chmod(0o600)
    proc, _, checks = node.attest()
    assert proc.returncode == 0
    assert checks['secrets.files']['status'] == 'warn'
    assert '~/.bashrc:3 anthropic_api_key' in checks['secrets.files']['detail']

    history = node.home / '.bash_history'
    history.write_text(f'ls\ngit push https://{FAKE_GITHUB}@github.com/x/y\n')
    history.chmod(0o600)
    env_file = node.home / 'app' / '.env'
    env_file.parent.mkdir()
    env_file.write_text(f'AWS_ACCESS_KEY_ID={FAKE_AWS}\nDB=postgres://rf:{FAKE_PASSWORD}@127.0.0.1/rf\n')
    env_file.chmod(0o644)  # the exposed case, whatever the umask (Termux nodes often use 077)
    proc, _, checks = node.attest(ANTHROPIC_API_KEY=FAKE_ANTHROPIC)
    assert proc.returncode == 4
    detail = checks['secrets.files']['detail']
    assert checks['secrets.files']['status'] == 'fail'
    assert '~/.bash_history:2 github_token [shell history]' in detail
    assert '~/app/.env:1 aws_access_key [mode 644]' in detail
    assert '~/.bashrc:3 anthropic_api_key' in detail and '~/.bashrc:3 anthropic_api_key [' not in detail
    assert detail.index('[shell history]') < detail.index('~/.bashrc:3'), 'exposed findings first'
    assert '4 plaintext credential(s), 3 exposed' in detail
    assert '~/app/.env:1 aws_access_key' in detail and '~/app/.env:2 url_password' in detail
    assert detail.count('~/.bash_history:2') == 1, 'one finding per line'
    assert checks['secrets.environment']['status'] == 'warn'
    assert 'ANTHROPIC_API_KEY' in checks['secrets.environment']['detail']

    seen = proc.stdout + proc.stderr + node.log() + ''.join(p.read_text() for p in node.reports())
    for value in (FAKE_ANTHROPIC, FAKE_GITHUB, FAKE_AWS, FAKE_PASSWORD):
        assert value not in seen


def test_group_readable_credential_file_fails_and_variable_references_do_not_count(node):
    profile = node.home / '.profile'
    profile.write_text('export RF_KEY_PASSPHRASE="$(cat ~/.pp)"\nDB=postgres://rf:${PGPASS}@db/rf\n')
    profile.chmod(0o600)
    _, _, checks = node.attest()
    assert checks['secrets.files']['status'] == 'pass'
    profile.write_text('export RF_KEY_PASSPHRASE=plain-text-passphrase\n')
    profile.chmod(0o644)
    proc, _, checks = node.attest()
    assert proc.returncode == 4
    assert checks['secrets.files']['status'] == 'fail'
    assert '~/.profile:1 inline_passphrase [mode 644]' in checks['secrets.files']['detail']


def test_a_private_key_counts_only_with_key_material_after_its_header(node):
    # Built from pieces so that no scanner mistakes this file for one holding a key.
    header, footer = '-----BEGIN ' + 'PRIVATE KEY-----', '-----END ' + 'PRIVATE KEY-----'
    body = 'MC4CAQAwBQYDK2VwBCIEI' + 'Qk9HVVM' * 7  # 70 base64 characters, not a key
    history = node.home / '.bash_history'
    # A search for unsealed key files names the header, and so does a header pasted alone.
    history.write_text(f"find ~ -name '*.pem' -exec grep -l -- '{header}' {{}} +\n"
                       f"grep -rl -- '{header}' /storage/emulated/RightsFramesBackups/KeyKitArchive/PhoneCopies\n"
                       f"grep -rl -- '{header}' /sdcard/RightsFrames/keys/backup/phone/kit/2026/12/03\n"
                       f'ls\n{header}\nrf-daily status\n')
    history.chmod(0o600)
    _, _, checks = node.attest()
    assert checks['secrets.files']['status'] == 'pass', checks['secrets.files']['detail']

    history.write_text(f"ls\ncat > k.pem <<'EOF'\n{header}\n{body}\n{footer}\nEOF\n")
    proc, _, checks = node.attest()
    assert proc.returncode == 4
    assert checks['secrets.files']['status'] == 'fail'
    assert '~/.bash_history:3 private_key [shell history]' in checks['secrets.files']['detail']

    history.write_text('ls\n')
    env_file = node.home / 'svc.env'
    # A one-line key with escaped newlines, and an encrypted PKCS#1 key.
    env_file.write_text(f'KEY="{header}\\n{body}\\n{footer}"\n'
                        f"OLD='{'-----BEGIN ' + 'RSA PRIVATE KEY-----'}\nProc-Type: 4,ENCRYPTED\n")
    env_file.chmod(0o600)
    proc, _, checks = node.attest()
    detail = checks['secrets.files']['detail']
    assert checks['secrets.files']['status'] == 'warn'
    assert '~/svc.env:1 private_key' in detail and '~/svc.env:2 private_key' in detail
    seen = proc.stdout + proc.stderr + node.log() + ''.join(p.read_text() for p in node.reports())
    assert body not in seen


def test_record_appends_the_digest_of_the_saved_report(node):
    before = len(node.ledger_rows())
    proc, report, _ = node.attest('--record')
    assert proc.returncode == 0, proc.stderr
    assert 'recorded as ledger entry #' in proc.stderr
    rows = node.ledger_rows()
    assert len(rows) == before + 1
    entry_type, payload = rows[-1]
    payload = json.loads(payload)
    (saved,) = node.reports()
    assert entry_type == 'node.attestation'
    assert payload['report_sha256'] == hashlib.sha256(saved.read_bytes()).hexdigest()
    assert payload['checks'] == {c['id']: c['status'] for c in report['checks']}
    assert 'detail' not in json.dumps(payload), 'details stay in the local report'
    _, _, checks = node.attest()
    assert checks['ledger.integrity']['status'] == 'pass'


def test_tampered_ledger_fails_and_nothing_is_recorded(node):
    with contextlib.closing(sqlite3.connect(node.data / 'ledger.db')) as conn, conn:
        conn.execute("UPDATE ledger_entries SET payload = '{\"n\":99}' WHERE id = 2")
    before = node.ledger_rows()
    proc, _, checks = node.attest('--record')
    assert proc.returncode == 4
    assert checks['ledger.integrity']['status'] == 'fail'
    assert checks['ledger.pinned']['status'] == 'skip'
    assert 'not recorded' in proc.stderr
    assert node.ledger_rows() == before


def test_pins_that_disagree_with_the_ledger_fail(node):
    pin = json.loads(node.pins.read_text())
    pin['anchor_hash'] = '0' * 64
    node.pins.write_text(json.dumps(pin) + '\n')
    proc, _, checks = node.attest()
    assert proc.returncode == 4
    assert checks['ledger.pinned']['status'] == 'fail'
    assert 'does not match' in checks['ledger.pinned']['detail']


def test_unpinned_ledger_warns_and_stale_pin_warns(node):
    node.pins.unlink()
    proc, _, checks = node.attest()
    assert proc.returncode == 0
    assert checks['ledger.pinned']['status'] == 'warn'
    assert 'rf_pin_anchor.py pin' in checks['ledger.pinned']['detail']
    assert checks['ledger.pin_age']['status'] == 'skip'
    assert node.run('--strict').returncode == 4

    node.python('tools/rf_pin_anchor.py', 'pin', '--pins', str(node.pins))
    node.python('-c', NEXT_ANCHOR)
    pin = json.loads(node.pins.read_text())
    old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)
    pin['pinned_at'] = old.isoformat().replace('+00:00', 'Z')
    node.pins.write_text(json.dumps(pin) + '\n')
    _, _, checks = node.attest()
    assert checks['ledger.pinned']['status'] == 'pass'
    assert checks['ledger.pin_age']['status'] == 'warn'
    assert '1 anchor(s) since the newest pin #1, 30 days ago' in checks['ledger.pin_age']['detail']
    _, _, checks = node.attest(RF_ATTEST_MAX_AGE_DAYS='60')
    assert checks['ledger.pin_age']['status'] == 'pass'


def test_ledger_without_anchors_or_keys_warns_instead_of_failing(node, tmp_path):
    evidence = tmp_path / 'evidence'
    evidence.mkdir(mode=0o700)
    node.env['RF_DATA_DIR'] = str(evidence)
    node.python('-c', "import sys; sys.path.insert(0, '.'); from core import rf_core; "
                "rf_core.init_db(); rf_core.append_entry('evidence.event', {'n': 1})")
    for key in evidence.glob('signing_key*'):
        key.unlink()
    proc, _, checks = node.attest(RF_PINS_FILE=str(tmp_path / 'node-pins.jsonl'))
    assert proc.returncode == 0, checks
    assert checks['ledger.integrity']['status'] == 'pass'
    assert checks['ledger.pinned']['status'] == 'warn'
    assert 'no anchors yet' in checks['ledger.pinned']['detail']
    assert '--create-anchor' in checks['ledger.pinned']['detail']
    assert checks['keys.sealed']['status'] == 'skip'
    assert sorted(p.name for p in evidence.iterdir() if p.name.startswith('signing')) == [], \
        'a read-only check must not create keys'


def test_foreign_sqlite_file_is_named_not_a_ledger_and_left_untouched(node, tmp_path):
    other = tmp_path / 'other'
    other.mkdir(mode=0o700)
    with contextlib.closing(sqlite3.connect(other / 'ledger.db')) as conn, conn:
        conn.execute('CREATE TABLE events (id INTEGER PRIMARY KEY)')
    before = (other / 'ledger.db').read_bytes()
    proc, _, checks = node.attest(RF_DATA_DIR=str(other))
    assert proc.returncode == 4
    assert checks['ledger.integrity']['status'] == 'fail'
    assert 'is not a RightsFrames ledger' in checks['ledger.integrity']['detail']
    assert (other / 'ledger.db').read_bytes() == before


def test_loose_permissions_and_passphrase_inside_data_dir(node):
    (node.data / 'signing_key.pem').chmod(0o644)
    node.data.chmod(0o755)
    proc, _, checks = node.attest()
    assert proc.returncode == 4
    detail = checks['keys.permissions']['detail']
    assert checks['keys.permissions']['status'] == 'fail'
    assert 'data dir is 755' in detail and 'signing_key.pem is 644' in detail

    node.data.chmod(0o700)
    (node.data / 'signing_key.pem').chmod(0o600)
    inside = node.data / 'passphrase'
    inside.write_text('correct horse battery staple\n')
    inside.chmod(0o600)
    _, _, checks = node.attest(RF_KEY_PASSPHRASE_FILE=str(inside))
    assert checks['keys.permissions']['status'] == 'warn'
    assert 'inside the data dir' in checks['keys.permissions']['detail']


def test_checkout_origin_credentials_and_drift(node):
    node.git('remote', 'set-url', 'origin', 'https://github.com/someone-else/RightsFrames-Termux.git')
    _, _, checks = node.attest()
    assert checks['checkout.origin']['status'] == 'fail'

    token_url = f'https://node:{FAKE_GITHUB}@github.com/cloydRightsFrames/RightsFrames-Termux.git'
    node.git('remote', 'set-url', 'origin', token_url)
    proc, _, checks = node.attest()
    assert checks['checkout.origin']['status'] == 'fail'
    assert 'embeds a credential' in checks['checkout.origin']['detail']
    assert FAKE_GITHUB not in proc.stdout + proc.stderr

    node.git('remote', 'set-url', 'origin', 'git@github.com:cloydRightsFrames/RightsFrames-Termux.git')
    (node.repo / 'README.md').write_text('edited\n')
    (node.repo / 'NEW.md').write_text('upstream\n')
    node.git('add', 'NEW.md')
    node.git('commit', '-q', '-m', 'upstream')
    node.git('update-ref', 'refs/remotes/origin/main', 'HEAD')
    node.git('reset', '-q', 'HEAD~1')
    _, _, checks = node.attest()
    assert checks['checkout.origin']['status'] == 'pass'
    assert checks['checkout.clean']['status'] == 'warn'
    assert 'README.md' in checks['checkout.clean']['detail']
    assert checks['checkout.current']['status'] == 'warn'
    assert '1 commit(s) behind' in checks['checkout.current']['detail']

    node.git('checkout', '-q', '-b', 'feature')
    node.git('commit', '-q', '-am', 'feature work')
    _, _, checks = node.attest()
    assert checks['checkout.current']['status'] == 'warn'
    assert '1 commit(s) on feature not yet on origin/main' in checks['checkout.current']['detail']


@pytest.mark.parametrize('config, expected', [
    ('PasswordAuthentication no\n', 'pass'),
    ('# defaults\nPrintMotd yes\n', 'warn'),
    ('PasswordAuthentication yes\n', 'warn'),
    ('Match User guest\n  PasswordAuthentication no\n', 'warn'),
    ('PasswordAuthentication no\nPermitEmptyPasswords yes\n', 'fail'),
])
def test_sshd_configuration(node, config, expected):
    cfg = node.prefix / 'etc' / 'ssh' / 'sshd_config'
    cfg.parent.mkdir(parents=True)
    cfg.write_text(config)
    _, _, checks = node.attest()
    assert checks['termux.sshd']['status'] == expected


@pytest.mark.parametrize('effective, expected', [('no', 'pass'), ('yes', 'warn')])
def test_sshd_effective_configuration_wins_over_the_file(node, effective, expected):
    cfg = node.prefix / 'etc' / 'ssh' / 'sshd_config'
    cfg.parent.mkdir(parents=True)
    cfg.write_text('Include sshd_config.d/*.conf\nPasswordAuthentication yes\n' if effective == 'no'
                   else 'PasswordAuthentication no\n')
    node.stub('sshd', f'[ "$1" = -T ] && [ "$3" = "{cfg}" ] || exit 1\n'
                      f'echo "port 8022"\necho "passwordauthentication {effective}"\n'
                      'echo "permitemptypasswords no"\n')
    _, _, checks = node.attest()
    assert checks['termux.sshd']['status'] == expected
    assert 'from sshd -T' in checks['termux.sshd']['detail']


def test_package_freshness_and_pending_upgrades(node):
    lists = node.prefix / 'var' / 'lib' / 'apt' / 'lists'
    lists.mkdir(parents=True)
    packages = lists / 'packages-cf.termux.dev_main_binary-aarch64_Packages'
    packages.write_text('')
    node.stub('apt', 'echo "Listing..."\n')
    _, _, checks = node.attest()
    assert checks['termux.packages']['status'] == 'pass'

    node.stub('apt', 'echo "openssl/stable 3.6.1 aarch64 [upgradable from: 3.6.0]"\n'
                     'echo "curl/stable 8.17.0 aarch64 [upgradable from: 8.16.0]"\n')
    _, _, checks = node.attest()
    assert checks['termux.packages']['status'] == 'warn'
    assert '2 package(s)' in checks['termux.packages']['detail']

    node.stub('apt-mark', 'echo openssl\n')
    _, _, checks = node.attest()
    assert checks['termux.packages']['status'] == 'warn'
    assert checks['termux.packages']['detail'].startswith('1 package(s)')
    assert '(held: openssl)' in checks['termux.packages']['detail']
    node.stub('apt-mark', 'echo openssl\necho curl\n')
    _, _, checks = node.attest()
    assert checks['termux.packages']['status'] == 'pass'
    assert 'held: openssl curl' in checks['termux.packages']['detail']

    old = time.time() - 30 * 86400
    os.utime(packages, (old, old))
    _, _, checks = node.attest()
    assert '30 days old' in checks['termux.packages']['detail']


def test_without_a_data_dir_ledger_checks_are_skipped(node):
    env = dict(node.env)
    del env['RF_DATA_DIR']
    proc = subprocess.run([BASH, str(SCRIPT), '--json'], cwd=node.tmp, env=env,
                          text=True, capture_output=True, timeout=300)
    checks = {c['id']: c['status'] for c in json.loads(proc.stdout)['checks']}
    assert proc.returncode == 0
    assert all(checks[cid] == 'skip' for cid in LEDGER_IDS)
    assert subprocess.run([BASH, str(SCRIPT), '--record'], cwd=node.tmp, env=env,
                          text=True, capture_output=True, timeout=300).returncode == 4


def test_runs_through_a_symlink_and_installs_one(node):
    link = node.tmp / 'bin' / 'rf-attest'
    link.parent.mkdir()
    link.symlink_to(SCRIPT)
    _, _, checks = node.attest()
    proc = node.run('--json', script=link)
    assert proc.returncode == 0
    assert json.loads(proc.stdout)['summary'] == {
        s: sum(c['status'] == s for c in checks.values()) for s in ('pass', 'warn', 'fail', 'skip')}

    copy = node.tmp / 'copy' / 'termux' / 'rf-attest.sh'
    copy.parent.mkdir(parents=True)
    shutil.copy2(SCRIPT, copy)
    (node.prefix / 'bin').mkdir()
    proc = node.run('--install', script=copy)
    assert proc.returncode == 0, proc.stderr
    installed = node.prefix / 'bin' / 'rf-attest'
    assert installed.is_symlink() and installed.resolve() == copy.resolve()


def test_bad_arguments_and_settings(node):
    assert node.run('--bogus').returncode == 1
    assert node.run('--pins').returncode == 1
    assert node.run(RF_ATTEST_MAX_AGE_DAYS='soon').returncode == 1
    version = node.run('--version')
    assert version.returncode == 0 and version.stdout.startswith('rf-attest ')
    assert 'Exit codes' in node.run('--help').stdout
