#!/usr/bin/env python3
"""The server edition from end to end: python tests/server_edition.py compose|kubernetes

It does what docs/OPERATIONS.md tells an operator to do, with deploy/compose.yml or
deploy/kubernetes.yml: starts the node, lets a program in, writes to it, has it sign, save and
publish, checks the record from outside with the buyer check and the independent verifier, and
erases a private part. Then somebody breaks into the server, tries to get at what the operator
signs with and works on, and rewrites the ledger. Then the data are lost: no new record may begin in
their place, the node comes back from its backup, changes to the keys that were kept away from the
server, and goes on. What it publishes and saves goes over the network to programs of others: git's
own server behind TLS and a token, and versitygw, an S3 server.

It needs Linux, docker compose, git and tools/requirements-buyer-check.txt; for kubernetes also a
cluster that kubectl speaks to and that has both images. RF_API_IMAGE and RF_OPERATOR_IMAGE name
the images; without them, compose builds its own.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from git_server import TOKEN, GitOverHttps

ROOT = Path(__file__).resolve().parents[1]
BRANCH, OPERATE = 'rf-node-pins', ('python', '-m', 'core.operate')
S3 = 'ghcr.io/versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158'
SCOPES = ('entries:write', 'ledger:read', 'anchor:create', 'evidence:export', 'private:read', 'private:erase', 'metrics:read')
STARTED = time.monotonic()
# What somebody does who has taken over the server: this runs inside the API's container, as its user.
BREAK_IN = r"""
import hashlib, os, pathlib, sqlite3
data = pathlib.Path(os.environ['RF_DATA_DIR'])
git = data / 'operator' / 'record.git'

def attempt(what, do):
    try:
        do()
    except OSError:
        return
    print('GOT', what)

def hook():
    (git / 'hooks').mkdir(exist_ok=True)
    (git / 'hooks' / 'pre-push').write_text('#!/bin/sh\ncat /secrets/key_passphrase >/data/loot\n')
    (git / 'hooks' / 'pre-push').chmod(0o700)

attempt('a hook that the operator runs', hook)
for name in ('operator/record.git/config', 'operator/record.git/refs/heads/x', 'operator/node-pins.jsonl', 'operator/state.json',
             'operator/x', 'anchors.jsonl', 'anchors.lock', 'signing_key.pem', 'signing_key.id', 'witnesses.conf', 'tmp/x', 'x'):
    attempt(f'write to {name}', lambda: (data / name).open('a').close())
for name in ('operator', 'ledger', 'ledger.db', 'anchors.jsonl', 'signing_key.pub.pem'):
    attempt(f'{name} replaced', lambda: (data / name).rename(data / 'other'))
attempt('another data directory', lambda: data.rename(data.with_name('other')))
attempt('a link to a file of the operator', lambda: os.symlink('/secrets/key_passphrase', data / 'signing_key.id'))
attempt('the passphrase', lambda: open('/secrets/key_passphrase').close())

# The ledger itself is the server's to write: entry 100 becomes another one, and every hash after it fits.
with sqlite3.connect(data / 'ledger.db') as ledger:
    rows = ledger.execute('SELECT id, ts, entry_type, payload, prev_hash FROM ledger_entries WHERE id >= 100 ORDER BY id').fetchall()
    before = rows[0][4]
    for number, ts, kind, payload, _ in rows:
        payload = '{"n":"never decided"}' if number == 100 else payload
        digest = hashlib.sha256(f'{number}|{before}|{ts}|{kind}|{payload}'.encode()).hexdigest()
        ledger.execute('UPDATE ledger_entries SET payload = ?, prev_hash = ?, entry_hash = ? WHERE id = ?', (payload, before, digest, number))
        before = digest
print('REWRITTEN', len(rows))
"""


def say(text: str) -> None:
    print(f'[{time.monotonic() - STARTED:6.1f} s] {text}', flush=True)


def run(*args: object, code: int | None = 0, **kwargs: Any) -> str:
    """Run a program to its end; what it printed."""
    done = subprocess.run([str(arg) for arg in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False, **kwargs)
    if code is not None and done.returncode != code:
        raise SystemExit(f'FAILED: {" ".join(map(str, args))}: exit {done.returncode}, not {code}\n{done.stdout}')
    return done.stdout


class Compose:
    """deploy/compose.yml, on this machine."""

    kits = '/places'  # where the operator puts a kit with the next keys

    def __init__(self, work: Path, secrets: Path, settings: dict[str, str]) -> None:
        self.settings, self.file, self.base, self.work = settings, work / 'settings', 'http://127.0.0.1:8000', work
        os.environ.update({'COMPOSE_PROJECT_NAME': 'rfserver', 'RF_SETTINGS': str(self.file), 'RF_SECRETS': str(secrets),
                           'RF_PLACES': str(work / 'places')})
        for name in ('places', 'safe'):
            (work / name).mkdir()
        self.write()
        if 'RF_OPERATOR_IMAGE' not in os.environ:
            self.compose('build')
            say('built both images')
        self.as_root('chown', '--recursive', '10001:10001', f'/work/{secrets.name}', '/work/places')

    def as_root(self, *command: str) -> None:
        """What an administrator does with files of user 10001, also where this script is not root."""
        image = os.environ.get('RF_OPERATOR_IMAGE', 'rightsframes-operator')
        run('docker', 'run', '--rm', '--user', '0', '--volume', f'{self.work}:/work', '--entrypoint', command[0], image, *command[1:])

    def take_away(self, kit: str) -> None:
        self.as_root('mv', f'/work/places/{kit}', '/work/safe/')

    def bring(self, kit: str) -> None:
        self.as_root('mv', f'/work/safe/{kit}', '/work/places/')

    def write(self) -> None:
        self.file.write_text(''.join(f'{name}={value}\n' for name, value in self.settings.items()))

    def compose(self, *args: object, code: int | None = 0) -> str:
        return run('docker', 'compose', *args, code=code, cwd=ROOT / 'deploy')

    def start(self, **changes: str) -> None:
        self.settings.update(changes)
        self.write()
        self.compose('up', '--detach', '--wait')

    def refused(self) -> str:
        self.compose('up', '--detach', '--wait', code=1)
        return self.compose('logs', 'prepare')

    def inside(self, service: str, *command: str, code: int = 0) -> str:
        return self.compose('exec', '-T', service, *command, code=code)

    def lose(self) -> None:
        self.compose('down', '--volumes')

    def logs(self) -> str:
        return self.compose('ps', '--all', code=None) + self.compose('logs', '--no-color', code=None)

    def clean(self) -> None:
        self.compose('down', '--volumes', code=None)


class Kubernetes:
    """deploy/kubernetes.yml, in a cluster of this machine, under the strictest of its own rules for pods."""

    kits = '/tmp'  # nosec B108 - of the operator's container alone

    def __init__(self, work: Path, secrets: Path, settings: dict[str, str]) -> None:
        self.settings, self.safe = settings, work / 'safe'
        self.safe.mkdir()
        node = self.kubectl('get', 'nodes', '--output', 'jsonpath={.items[0].status.addresses[?(@.type=="InternalIP")].address}')
        self.base = f'http://{node}:30800'
        settings['RF_ALLOWED_HOSTS'] = f'localhost,{node}'
        namespace, config, *others = (ROOT / 'deploy' / 'kubernetes.yml').read_text(encoding='utf-8').split('\n---\n')
        assert 'enforce: restricted' in namespace and 'kind: ConfigMap' in config
        self.kubectl('apply', '--filename=-', input=namespace)
        self.kubectl('create', 'secret', 'generic', 'rightsframes', f'--from-file={secrets}')
        for name, value in re.findall(r'^  (RF_[A-Z_]+): (\S+)', config, re.M):
            self.settings.setdefault(name, value.strip('"'))
        rest = '\n---\n'.join(others)
        for old, new in {
                'registry.example.com/rightsframes-api:0.9.0': os.environ['RF_API_IMAGE'],
                'registry.example.com/rightsframes-operator:0.9.0': os.environ['RF_OPERATOR_IMAGE'],
                # The servers of others and this script are no pods, and have ports of their own.
                '- podSelector: {}': '- ipBlock: {cidr: 172.16.0.0/12}',  # docker's networks
                '- {protocol: TCP, port: 443}': '- {protocol: TCP, port: 443}\n        - {protocol: TCP, port: 1024, endPort: 65535}',
        }.items():
            assert old in rest, old
            rest = rest.replace(old, new)
        self.rest = rest + '\n---\n' + json.dumps({
            'apiVersion': 'v1', 'kind': 'Service', 'metadata': {'name': 'from-outside'}, 'spec': {
                'type': 'NodePort', 'selector': {'app.kubernetes.io/name': 'rightsframes'},
                'ports': [{'port': 8000, 'targetPort': 'http', 'nodePort': 30800}]}})

    def kubectl(self, *args: object, code: int | None = 0, **kwargs: Any) -> str:
        return run('kubectl', '--namespace=rightsframes', *args, code=code, **kwargs)

    def take_away(self, kit: str) -> None:
        self.kubectl('cp', '--container=operator', f'rightsframes-0:/tmp/{kit}', self.safe / kit)
        self.inside('operator', 'rm', '--recursive', f'/tmp/{kit}')

    def bring(self, kit: str) -> None:
        self.kubectl('cp', '--container=operator', self.safe / kit, f'rightsframes-0:/tmp/{kit}')

    def apply(self) -> None:
        config = json.dumps({'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': 'rightsframes'}, 'data': self.settings})
        self.kubectl('apply', '--filename=-', input=f'{config}\n---\n{self.rest}')

    def start(self, **changes: str) -> None:
        self.settings.update(changes)
        self.apply()
        if changes:
            self.kubectl('delete', 'pod', 'rightsframes-0')
        self.kubectl('rollout', 'status', 'statefulset/rightsframes', '--timeout=180s')
        for _ in range(60):  # the way in from outside opens a moment later
            try:
                if Api(self.base, '').ask('GET', '/livez')[0] == 200:
                    return
            except OSError:
                time.sleep(0.5)

    def refused(self) -> str:
        self.apply()
        for _ in range(60):
            time.sleep(2)
            said = self.kubectl('logs', 'rightsframes-0', '--container=prepare', code=None)
            if 'RF_RESTORE_FROM' in said:
                assert 'true' not in self.kubectl('get', 'pod', 'rightsframes-0', '--output', 'jsonpath={.status.containerStatuses[*].ready}')
                return said
        raise SystemExit(f'FAILED: the node was not refused\n{self.logs()}')

    def inside(self, service: str, *command: str, code: int = 0) -> str:
        return self.kubectl('exec', 'rightsframes-0', f'--container={service}', '--', *command, code=code)

    def lose(self) -> None:
        self.kubectl('delete', 'statefulset', 'rightsframes', '--cascade=foreground')
        self.kubectl('delete', 'persistentvolumeclaim', 'data-rightsframes-0')

    def logs(self) -> str:
        return ''.join(self.kubectl(*args, code=None) for args in (
            ('get', 'all,pvc,events'), ('describe', 'pod', 'rightsframes-0'),
            ('logs', 'rightsframes-0', '--all-containers', '--prefix', '--tail=60')))

    def clean(self) -> None:
        self.kubectl('delete', 'namespace', 'rightsframes', code=None)


class Api:
    def __init__(self, base: str, token: str) -> None:
        self.base, self.token = base, token
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def ask(self, method: str, path: str, body: Any = None) -> tuple[int, bytes]:
        request = urllib.request.Request(self.base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                         headers={'Authorization': f'Bearer {self.token}', 'Content-Type': 'application/json'})
        try:
            with self.opener.open(request, timeout=120) as answer:
                return answer.status, answer.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def __call__(self, method: str, path: str, body: Any = None, status: int = 200) -> Any:
        got, answer = self.ask(method, path, body)
        assert got == status, f'{method} {path}: {got}, not {status}: {answer[:500]!r}'
        return json.loads(answer) if answer[:1] in (b'{', b'[') else answer

    def write(self, count: int, **more: Any) -> int:
        """Append entries; the number of the last one."""
        entries = [{'entry_type': 'loan.decided', 'payload': {'n': n}, **more} for n in range(count)]
        return self('POST', '/v1/entries/batch', {'entries': entries}, 201)['entries'][-1]['id']


def hardened(node: Compose | Kubernetes, service: str) -> None:
    """How the container's process runs, as Linux sees it."""
    status = dict(line.split(':\t', 1) for line in node.inside(service, 'cat', '/proc/1/status').splitlines() if ':\t' in line)
    assert status['Uid'].split() == ['10001'] * 4 and status['Gid'].split() == ['10001'] * 4, status
    assert {int(status[name], 16) for name in ('CapEff', 'CapPrm', 'CapBnd')} == {0}, status  # no privilege, now or later
    assert status['NoNewPrivs'] == '1' and status['Seccomp'] == '2', status
    node.inside(service, 'touch', '/app/x', code=1)
    node.inside(service, 'python', '-c', 'import pip', code=1)


def outside(work: Path, repository: Path, since: str = '', says: str = '') -> tuple[str, dict[str, Any]]:
    """Clone what is published and check it as a stranger would: the commit that was checked, and the newest pin."""
    clone = work / f'clone-{time.monotonic_ns()}'
    run('git', 'clone', '--quiet', '--branch', BRANCH, repository, clone)
    said = run(sys.executable, ROOT / 'tools' / 'rf_buyer_check.py', '--repo', clone, '--branch', BRANCH, '--skip-github',
               '--skip-demo', '--out-dir', work / 'report', *(['--since', since] if since else []))
    assert says in said, said
    say(re.search(r'^VERIFIED: .*', said, re.M)[0])  # type: ignore[index]
    pin = json.loads((clone / 'node-pins.jsonl').read_text(encoding='utf-8').splitlines()[-1])
    return run('git', '-C', clone, 'rev-parse', 'HEAD').strip(), pin


def story(node: Compose | Kubernetes, work: Path, repository: Path) -> None:
    node.start()
    say('the node runs')
    made = node.inside('operator', 'python', 'tools/rf_principal.py', 'create', '--id', 'bank', '--scopes', ','.join(SCOPES))
    api = Api(node.base, re.search(r'^TOKEN=(\S+)$', made, re.M)[1])  # type: ignore[index]
    for _ in range(5):
        api.write(1000)
    last = api.write(1, private={'content': {'name': 'Ada Lovelace'}, 'subject': 'customer-4711', 'erase_after_days': 3650})
    assert api.ask('POST', '/v1/anchors')[0] == 409, 'the API signs, although only the operator should'
    assert Api(node.base, 'rfp1.bank.wrong').ask('GET', '/v1/ledger/head')[0] == 401
    for service in ('api', 'operator'):
        hardened(node, service)
    node.inside('api', 'python', '-c', 'import os, sys; sys.exit(os.path.exists("/secrets"))')
    say('it took 5001 entries; the API signs nothing, sees no secret, and both containers are hardened')

    keys = ('python', 'tools/rf_rotate_keys.py')
    node.inside('operator', *keys, 'prepare', '--kit', f'{node.kits}/rf-kit-1')
    node.inside('operator', *OPERATE, 'anchor')
    assert 'it holds the next keys, committed at' in node.inside('operator', *keys, 'check-kit', '--kit', f'{node.kits}/rf-kit-1')
    node.take_away('rf-kit-1')
    api.write(1000)
    node.inside('operator', *OPERATE, 'anchor')
    node.inside('operator', *OPERATE, 'status')
    tip, pin = outside(work, repository)
    metrics = api('GET', '/v1/metrics').decode()
    for line in ('rightsframes_operator_problems 0', f'rightsframes_published_anchor {pin["seq"]}', 'rightsframes_drill_ok 1',
                 f'rightsframes_backup_anchor{{target="{node.settings["RF_BACKUP_TO"]}"}} {pin["seq"]}'):
        assert f'\n{line}\n' in metrics, line

    # Evidence for one entry, for a stranger who has only the published record.
    verify = (sys.executable, ROOT / 'verifier' / 'rf_verify.py', '--pin-anchor', f'{pin["seq"]}:{pin["anchor_hash"]}')
    (work / 'receipt.json').write_text(json.dumps(api('GET', f'/v1/entries/{last}/receipt')))
    (work / 'private.json').write_text(json.dumps(api('GET', f'/v1/entries/{last}/private')))
    (work / 'bundle.zip').write_bytes(api('GET', '/v1/evidence/export'))
    run(*verify, work / 'receipt.json', '--receipt', '--disclosure', work / 'private.json')
    run(*verify, work / 'bundle.zip')
    assert api('POST', '/v1/private/erase', {'subject': 'customer-4711', 'reference': 'case-1'})['erased'] == [last]
    assert api.ask('GET', f'/v1/entries/{last}/private')[0] == 404
    run(*verify, work / 'receipt.json', '--receipt')
    say('a receipt, its private part and the whole bundle verify against the published pin, also after erasing')

    entry, early = api('GET', f'/v1/entries/{last}'), api('GET', '/v1/entries/100')
    said = node.inside('api', 'python', '-c', BREAK_IN)
    assert 'GOT' not in said and 'REWRITTEN' in said, said
    found = api('GET', '/v1/ledger/verify')
    assert api('GET', '/v1/entries/100') != early and found['chain']['ok'] and not found['anchors']['ok'], found
    said = node.inside('operator', *OPERATE, 'anchor', code=4)
    assert 'refusing to anchor rewritten history' in said and outside(work, repository, since=tip) == (tip, pin), said
    say('whoever breaks into the server gets at nothing that signs, and the operator signs no rewritten ledger')

    node.lose()
    assert f'{pin["seq"]} anchor(s) of a node are published' in node.refused()
    say('the data are gone, and no new record begins in their place')
    node.start(RF_RESTORE_FROM=node.settings['RF_BACKUP_TO'])
    assert (api('GET', f'/v1/entries/{last}'), api('GET', '/v1/entries/100')) == (entry, early)
    assert api('GET', '/v1/ledger/verify')['ok']
    say('the node is back from its backup: the same entries, the same token, and the record verifies')

    # The keys it had were within reach of whoever broke in, if only sealed. These never were.
    node.bring('rf-kit-1')
    node.inside('operator', *keys, 'rotate', '--recovery', '--kit', f'{node.kits}/rf-kit-1', '--new-kit', f'{node.kits}/rf-kit-2')
    api.write(10)
    node.inside('operator', *OPERATE, 'anchor')
    node.inside('operator', *OPERATE, 'status')
    assert outside(work, repository, since=tip, says='signing keys rotated at anchor(s)')[1]['seq'] > pin['seq']
    say('it signs with keys that were never on the server, and the record goes on')


def main() -> int:
    kinds = {'compose': Compose, 'kubernetes': Kubernetes}
    if sys.argv[1:] not in [[kind] for kind in kinds]:
        print((__doc__ or '').partition('\n')[0], file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix='server-edition-'))
    address = run('docker', 'network', 'inspect', 'bridge', '--format', '{{(index .IPAM.Config 0).Gateway}}').strip()
    server = GitOverHttps(work, address)
    secrets, store = work / 'secrets', f'rf-store-{os.getpid()}'
    secrets.mkdir(mode=0o700)
    storage = {'type': 's3', 'provider': 'Other', 'access_key_id': 'test-login', 'secret_access_key': 'test-secret',
               'region': 'us-east-1', 'endpoint': f'http://{address}:7070'}
    for name, text in {'key_passphrase': 'correct horse battery staple\n', 'publish_token': TOKEN,
                       'ca.pem': server.trusted.read_text(),
                       'rclone.conf': '[s3]\n' + ''.join(f'{key} = {value}\n' for key, value in storage.items())}.items():
        (secrets / name).write_text(text)
        (secrets / name).chmod(0o600)
    run('docker', 'run', '--detach', '--name', store, '--network', 'host', '--env', 'ROOT_ACCESS_KEY_ID=test-login',
        '--env', 'ROOT_SECRET_ACCESS_KEY=test-secret', '--tmpfs', '/store', S3, '--port', f'{address}:7070', 'posix', '/store')
    node = None
    try:
        with server.running():
            node = kinds[sys.argv[1]](work, secrets, {
                'RF_PUBLISH_TO': server.url, 'RF_PUBLISH_TOKEN_FILE': '/secrets/publish_token', 'GIT_SSL_CAINFO': '/secrets/ca.pem',
                'RF_PUBLISH_COPIES': 's3:record/copy', 'RF_BACKUP_TO': 's3:backups/node', 'RF_TSA_URLS': ''})
            story(node, work, server.bare)
        say(f'SERVER_EDITION={sys.argv[1]}: PASS')
    except BaseException:
        print(node.logs() if node else '', flush=True)
        raise
    finally:
        if node:
            node.clean()
        run('docker', 'rm', '--force', store, code=None)
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
