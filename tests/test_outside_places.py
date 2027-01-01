"""core/operate.py against the servers of others that a company has: git, SFTP and S3.

tests/test_operate.py publishes to a repository in a folder. Here the record goes to git's own server
program behind TLS and a token, and to OpenSSH, and the copies and backups go with the real rclone to
OpenSSH and to versitygw, an S3 server.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / 'core'), str(Path(__file__).resolve().parent)]
import operate  # noqa: E402
import tsa_stub  # noqa: E402
from git_server import TOKEN, GitOverHttps  # noqa: E402
from outside_programs import find, needs  # noqa: E402
from test_operate import DAY, HOUR, git, server  # noqa: E402, F401
from test_outside_backups import S3, SFTP, OpenSSH, Versity  # noqa: E402

pytestmark = needs('git')


@pytest.mark.skipif(os.name == 'nt', reason="Git for Windows asks Windows whom to trust, not GIT_SSL_CAINFO")
def test_the_record_goes_to_a_git_server_with_https_and_a_token(server, monkeypatch):  # noqa: F811
    there = GitOverHttps(server.tmp)
    server.bare = there.bare
    monkeypatch.setenv('no_proxy', '127.0.0.1')
    monkeypatch.setenv('GIT_SSL_CAINFO', str(there.trusted))
    token = server.tmp / 'token'
    token.write_text(TOKEN + '\n')
    with there.running():
        server.write()
        assert server.round(RF_PUBLISH_TO=there.url, RF_PUBLISH_TOKEN_FILE=str(token)) == 0, server.said
        server.write()
        assert server.round(DAY) == 0 and server.pins() == [1, 2], server.said
        assert server.buyer_check()[0] == 0

        token.write_text('expired')
        server.write()
        assert server.round(DAY) == 5 and server.pins() == [1, 2]
        assert 'Authentication failed' in server.problems['publish'], server.problems
        token.write_text(TOKEN)
        stranger = server.tmp / 'stranger.pem'
        stranger.write_bytes(tsa_stub.StubTSA(name='Somebody else').roots_pem())
        monkeypatch.setenv('GIT_SSL_CAINFO', str(stranger))
        assert server.round(HOUR) == 5 and 'certificate' in server.problems['publish'], server.problems
        monkeypatch.setenv('GIT_SSL_CAINFO', str(there.trusted))
        assert server.round(HOUR) == 0 and server.pins() == [1, 2, 3], server.said
    # The token went to that server alone, and the node keeps it nowhere.
    assert server.said and not any(TOKEN.encode() in path.read_bytes() for path in server.data.rglob('*') if path.is_file())


@needs('ssh', 'sshd')
def test_the_record_goes_to_a_git_server_with_ssh(server):  # noqa: F811
    there = OpenSSH(server.tmp)
    subprocess.run(['git', 'init', '-q', '--bare', str(server.bare)], check=True)
    known, key = there.remote['known_hosts_file'], there.remote['key_file']
    stranger = there.refused['key_file']
    with there.running():
        server.write()
        url = f'ssh://{there.remote["user"]}@127.0.0.1:{there.port}{server.bare}'
        assert server.round(RF_PUBLISH_TO=url, RF_PUBLISH_KEY_FILE=str(key), RF_PUBLISH_KNOWN_HOSTS=str(known)) == 0, server.said
        assert server.pins() == [1]
        server.write()
        assert server.round(DAY, RF_PUBLISH_KEY_FILE=str(stranger)) == 5
        assert 'Permission denied' in server.problems['publish'], server.problems
        # Somebody else in the place of the server gets nothing.
        other = server.tmp / 'other_hosts'
        other.write_text(f'[127.0.0.1]:{there.port} ' + there.key('other')[1] + '\n')
        assert server.round(HOUR, RF_PUBLISH_KEY_FILE=str(key), RF_PUBLISH_KNOWN_HOSTS=str(other)) == 5
        assert 'Host key verification failed' in server.problems['publish'], server.problems
        assert server.pins() == [1]
        assert server.round(HOUR, RF_PUBLISH_KNOWN_HOSTS=str(known)) == 0 and server.pins() == [1, 2], server.said


@pytest.mark.parametrize('kind', [pytest.param(OpenSSH, marks=SFTP), pytest.param(Versity, marks=S3)])
def test_copies_and_backups_go_to_storage_of_others_and_the_node_comes_back_from_there(server, kind, monkeypatch,  # noqa: F811
                                                                                       capsys):
    there = kind(server.tmp)
    tools = server.tmp / 'tools'
    tools.mkdir()
    (tools / 'rclone').symlink_to(find('rclone'))
    monkeypatch.setenv('PATH', f'{tools}:{os.environ["PATH"]}')
    conf = server.tmp / 'rclone.conf'
    conf.write_text(f'[{there.target.partition(":")[0]}]\n' + ''.join(f'{k} = {v}\n' for k, v in there.remote.items()))
    monkeypatch.setenv('RCLONE_CONFIG', str(conf))
    record, backups = f'{there.target}/record', f'{there.target}/node'
    with there.running():
        for _ in range(2):
            server.write()
            assert server.round(DAY, RF_PUBLISH_COPIES=record, RF_BACKUP_TO=backups) == 0, server.said
        kept = {path.relative_to(there.folder / 'record').as_posix(): path.read_bytes()
                for path in (there.folder / 'record').rglob('*') if path.is_file()}
        assert set(kept) == server.published() and len(kept) == 3
        assert all(data.decode().strip() == git(server.bare, 'show', f'rf-node-pins:{name}') for name, data in kept.items())
        assert len(list((there.folder / 'node').glob('*.rfb'))) == 2
        types = server.types()
        shutil.rmtree(server.data)
        assert operate.restore(server.settings(), backups) == 0, capsys.readouterr().out
        assert server.types() == types[:len(server.types())] and server.anchors() == 2
        server.write()
        assert server.round(DAY) == 0 and server.pins() == [1, 2, 3], server.said
