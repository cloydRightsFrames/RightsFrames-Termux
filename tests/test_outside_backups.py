"""rf-backup with the real rclone against real servers.

tests/test_rf_backup.py uses a stand-in for rclone that keeps a folder. Here rclone is the
published program, and it speaks to two servers of others over the network: OpenSSH (the
backup to a PC over SFTP) and versitygw, an S3 server. What the phone's own target, Google
Drive, does can only be seen on the phone: `rf backup drill` restores from it there.
"""
from __future__ import annotations

import getpass
import json
import os
import re
import shutil
import sys
from contextlib import ExitStack
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from outside_programs import answers, find, free_port, needs, serving  # noqa: E402
from test_rf_backup import archives, backup, entries, new_phone, next_second, published_node  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which('git') is None, reason='needs git')
SFTP, S3 = needs('rclone', 'sshd'), needs('rclone', 'versitygw')


class Server:
    """One server of others: `target` is what rf-backup is told, `folder` where the server keeps it,
    `refused` the settings of a login that is not allowed in."""

    def __init__(self, tmp: Path):
        self.home, self.port = tmp / type(self).__name__.lower(), free_port()
        self.home.mkdir()
        self.log = self.home / 'server.log'

    def running(self):
        return serving(*self.command, log=self.log, ready=answers(self.port), env=self.env)


class OpenSSH(Server):
    def __init__(self, tmp: Path):
        super().__init__(tmp)
        host, public_host = self.key('host')
        login, public_login = self.key('login')
        (self.home / 'authorized_keys').write_text(public_login + '\n')
        (self.home / 'known_hosts').write_text(f'[127.0.0.1]:{self.port} {public_host}\n')
        (self.home / 'sshd_config').write_text(f'''ListenAddress 127.0.0.1:{self.port}
HostKey {host}
AuthorizedKeysFile {self.home}/authorized_keys
PidFile none
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
Subsystem sftp internal-sftp
''')
        self.command, self.env = ['sshd', '-D', '-e', '-f', self.home / 'sshd_config'], None
        self.folder = self.home / 'backups'
        self.target = f'pc:{self.folder}'
        self.remote = {'type': 'sftp', 'host': '127.0.0.1', 'port': self.port, 'user': getpass.getuser(),
                       'key_file': login, 'known_hosts_file': self.home / 'known_hosts'}
        # Not another user: Termux's own sshd takes every name for the phone's one user.
        self.refused = {'key_file': self.key('stranger')[0]}

    def key(self, name: str) -> tuple[Path, str]:
        key, path = Ed25519PrivateKey.generate(), self.home / name
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                           serialization.NoEncryption()))
        path.chmod(0o600)
        return path, key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                   serialization.PublicFormat.OpenSSH).decode()


class Versity(Server):
    def __init__(self, tmp: Path):
        super().__init__(tmp)
        (self.home / 'store').mkdir()
        self.command = ['versitygw', '--port', f'127.0.0.1:{self.port}', 'posix', self.home / 'store']
        self.env = {**os.environ, 'ROOT_ACCESS_KEY_ID': 'test-login', 'ROOT_SECRET_ACCESS_KEY': 'test-secret'}
        self.folder = self.home / 'store' / 'a-bucket' / 'RightsFrames'
        self.target = 's3:a-bucket/RightsFrames'
        self.remote = {'type': 's3', 'provider': 'Other', 'access_key_id': 'test-login', 'region': 'us-east-1',
                       'secret_access_key': 'test-secret', 'endpoint': f'http://127.0.0.1:{self.port}'}
        self.refused = {'secret_access_key': 'wrong'}


def configure(node, *servers: Server, **changes: str) -> str:
    """rclone's settings where the documentation puts them; the targets as rf-backup takes them."""
    conf = node.home / '.rightsframes' / 'backup' / 'rclone.conf'
    conf.parent.mkdir(exist_ok=True)
    conf.write_text(''.join(f'[{server.target.partition(":")[0]}]\n' + ''.join(
        f'{name} = {value}\n' for name, value in {**server.remote, **changes}.items()) for server in servers))
    return ' '.join(server.target for server in servers)


@pytest.fixture
def phone(tmp_path):
    node = published_node(tmp_path)
    tools = tmp_path / 'tools'  # rclone alone, so that nothing else of that folder comes with it
    tools.mkdir()
    (tools / 'rclone').symlink_to(find('rclone'))
    node.env['PATH'] = f'{tools}:{node.env["PATH"]}'
    return node


@pytest.fixture(params=[pytest.param(OpenSSH, marks=SFTP), pytest.param(Versity, marks=S3)])
def server(request, tmp_path):
    made = request.param(tmp_path)
    with made.running():
        yield made


def test_a_backup_on_a_real_server_is_proven_and_restores_on_a_new_phone(phone, server):
    target, before = configure(phone, server), entries(phone.data)
    proc = backup(phone, targets=target)
    assert proc.returncode == 0, proc.out
    assert f'● {target} copy read back byte for byte' in proc.out
    [archive] = archives(server.folder)  # as the server keeps it: sealed, and named by its anchor
    assert archive.name.endswith('-a00000002.rfb')
    assert b'SQLite format' not in archive.read_bytes() and b'PRIVATE KEY' not in archive.read_bytes()
    assert phone.entry_types()[-1] == 'node.backup'
    assert json.loads(entries(phone.data)[-1][3])['targets'] == {target: 'proven'}
    proc = backup(phone, 'status', targets=target)
    assert proc.returncode == 0 and '1 backup(s)' in proc.out and 'anchors to #2' in proc.out, proc.out
    proc = backup(phone, 'drill', target)
    assert proc.returncode == 0 and entries(phone.data)[-1][2] == 'node.backup.drill', proc.out

    env = new_phone(phone)
    conf = Path(env['HOME']) / '.rightsframes' / 'backup' / 'rclone.conf'
    conf.parent.mkdir()
    shutil.copy(phone.home / '.rightsframes' / 'backup' / 'rclone.conf', conf)
    proc = backup(phone, 'restore', target, **env)
    assert proc.returncode == 0, proc.out
    assert entries(Path(env['HOME']) / 'rightsframes-data') == before


def test_a_copy_changed_on_the_server_restores_nothing(phone, server):
    target = configure(phone, server)
    assert backup(phone, targets=target).returncode == 0
    [archive] = archives(server.folder)
    data = archive.read_bytes()
    with open(archive, 'r+b') as handle:
        handle.seek(len(data) // 2)
        handle.write(bytes([data[len(data) // 2] ^ 1]))
    env = {**new_phone(phone), 'RCLONE_CONFIG': str(phone.home / '.rightsframes' / 'backup' / 'rclone.conf')}
    proc = backup(phone, 'restore', target, **env)
    assert proc.returncode == 4 and 'it was changed' in proc.out, proc.out
    assert not (Path(env['HOME']) / 'rightsframes-data').exists()


def test_old_copies_go_from_the_server_only_after_a_new_one_is_proven(phone, server):
    target = configure(phone, server)
    made = []
    for _ in range(4):
        next_second()
        proc = backup(phone, targets=target, RF_BACKUP_KEEP='2')
        assert proc.returncode == 0, proc.out
        made.append(re.search(r'rf-backup-\S+\.rfb', proc.out)[0])
    # The newest two, and the first of the month.
    assert [archive.name for archive in archives(server.folder)] == [made[0], *made[2:]]


def test_a_login_the_server_refuses_is_incomplete_and_says_why(phone, server):
    proc = backup(phone, targets=configure(phone, server, **server.refused))
    assert proc.returncode == 2 and 'not backed up: ' in proc.out, proc.out
    assert not server.folder.exists() and phone.entry_types()[-1] != 'node.backup'


@SFTP
@S3
def test_one_server_that_is_down_does_not_keep_the_other_from_its_copy(phone, tmp_path):
    pc, s3 = OpenSSH(tmp_path), Versity(tmp_path)
    targets = configure(phone, pc, s3)
    with ExitStack() as stack:
        stack.enter_context(s3.running())
        proc = backup(phone, targets=targets)
        assert proc.returncode == 2 and f'▲ {pc.target} not backed up: ' in proc.out, proc.out
        assert len(archives(s3.folder)) == 1 and not pc.folder.exists()
        stack.enter_context(pc.running())
        assert backup(phone, targets=targets).returncode == 0
        assert len(archives(s3.folder)) == 2 and len(archives(pc.folder)) == 1
        assert archives(pc.folder)[0].read_bytes() == archives(s3.folder)[1].read_bytes()
