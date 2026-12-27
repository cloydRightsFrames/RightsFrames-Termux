"""site/publish.py puts the front page live, or leaves the live site as it was.

A stand-in plays Cloudflare's interface and the live site: what the site serves is taken from
the version that is deployed, with what Cloudflare puts into every page: a script, and mail
addresses hidden behind a key that changes on every visit. The Worker's own code runs in Node,
where there is one (GitHub's runners have it).
"""
from __future__ import annotations

import base64
import http.server
import importlib.util
import itertools
import json
import re
import shutil
import subprocess
import threading
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / 'site'
KEY = 'cfut_' + 'k3Y' * 14
OLD_BUILD = '20261119T100408Z'
OLD_CODE = f"const OLD = '<h1>Old page</h1>'; // rf-site {OLD_BUILD}"


@pytest.fixture
def publish():
    spec = importlib.util.spec_from_file_location('rf_site_publish', SITE / 'publish.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VISITS = itertools.count(1)


def _as_cloudflare_serves_it(page: str) -> str:
    """Copied from the live site in December 2026, where /gateway.html changes on every visit."""
    visit = next(VISITS)

    def hidden(address: str) -> str:
        return bytes([visit % 256, *(byte ^ visit % 256 for byte in address.encode())]).hex()
    page = re.sub(r'mailto:([^"]+)', lambda found: '/cdn-cgi/l/email-protection#' + hidden(found.group(1)), page)
    page = re.sub(r'>([\w.]+@[\w.]+)<', lambda found: (
        f'><span class="__cf_email__" data-cfemail="{hidden(found.group(1))}">[email&#160;protected]</span><'), page)
    return page.replace('</body>', (
        '<script data-cfasync="false" src="/cdn-cgi/scripts/5c5dd728/cloudflare-static/email-decode.min.js"></script>'
        f"<script>(function(){{d.innerHTML=\"window.__CF$cv$params={{r:'{visit}'}};\"}})();</script></body>"))


def _version(name: str, code: str, **more) -> dict:
    module = {'name': 'old.js', 'content_type': 'application/javascript+module',
              'content_base64': base64.b64encode(code.encode()).decode()}
    return {'id': name, 'main_module': 'old.js', 'modules': [module], **more}


class Cloud:
    """Cloudflare as far as publish.py uses it, and the website behind it."""

    def __init__(self) -> None:
        self.workers = {
            'mailer': {'id': 'a' * 32, 'versions': {'m1': _version('m1', 'export default {}')},
                       'live': [{'version_id': 'm1', 'percentage': 100}]},
            'never-live': {'id': 'b' * 32, 'versions': {}, 'live': None},
            'website': {'id': 'c' * 32, 'live': [{'version_id': 'v7', 'percentage': 90}, {'version_id': 'v6', 'percentage': 10}],
                        'versions': {'v6': _version('v6', 'older'), 'v7': _version(
                            'v7', OLD_CODE, compatibility_date='2026-11-01', compatibility_flags=['nodejs_compat'],
                            bindings=[{'type': 'secret_text', 'name': 'TOKEN'}, {'type': 'assets', 'name': 'ASSETS'}])}}}
        self.calls: list[tuple[str, str]] = []
        self.interface_versions: set[str | None] = set()
        self.keys_seen_by_the_site: list[str] = []
        self.others = {'/gateway.html': '<p>Gateway, <a href="mailto:a@b.c?subject=x&amp;body=y">a@b.c</a></p></body>', '/demo/report.html': '<p>Report</p></body>',
                       '/robots.txt': 'User-agent: *', '/.well-known/security.txt': 'Contact: x'}
        self.after_the_switch = lambda path, page: page   # what goes wrong once a new version is live
        self.unanswered = 0                                # how many requests the site then leaves unanswered
        self.limited = 0                                   # how many calls are asked to slow down

    def changes(self) -> list[str]:
        return [path for method, path in self.calls if method == 'POST']

    # --- the interface ------------------------------------------------------------------------
    def api(self, method: str, path: str, key: str, body: dict | None):
        self.calls.append((method, path))
        if key != f'Bearer {KEY}':
            return 403, {'success': False, 'errors': [{'code': 9109, 'message': 'Invalid access token'}], 'result': None}
        if self.limited:
            self.limited -= 1
            return 429, {'success': False, 'errors': [{'code': 10429, 'message': 'Rate limited.'}], 'result': None}
        return 200, {'success': True, 'errors': [], 'result': self.answer(method, path.split('?')[0], path, body)}

    def answer(self, method: str, path: str, whole: str, body: dict | None):
        if path == '/accounts':
            return [{'id': 'f' * 32, 'name': 'Home'}]
        rest = path.removeprefix('/accounts/' + 'f' * 32 + '/workers/')
        if rest == 'workers':
            return [{'id': worker['id'], 'name': name} for name, worker in self.workers.items()]
        kind, name, what = rest.split('/')[:3]
        worker = self.workers.get(name) or next(w for w in self.workers.values() if w['id'] == name)
        if (kind, what) == ('scripts', 'deployments'):
            if method == 'POST':
                assert body['strategy'] == 'percentage' and sum(v['percentage'] for v in body['versions']) == 100
                worker['live'] = body['versions']
                return {'id': 'd'}
            return {'deployments': [{'id': 'd', 'versions': worker['live']}] if worker['live'] else []}
        assert (kind, what) == ('workers', 'versions')
        if method == 'POST':
            worker['versions']['new'] = {'id': 'new', **body}
            return {'id': 'new'}
        assert whole.endswith('?include=modules')
        return worker['versions'][rest.split('/')[3]]

    # --- the website --------------------------------------------------------------------------
    def site(self, path: str) -> tuple[int, str, str] | None:
        new = 'website' in self.workers and self.workers['website']['live'][0]['version_id'] == 'new'
        if new and self.unanswered:
            self.unanswered -= 1
            return None
        build, front = OLD_BUILD, '<h1>Old page</h1></body>'
        if new:
            version = self.workers['website']['versions']['new']
            code = base64.b64decode(version['modules'][0]['content_base64']).decode()
            values = {k: json.loads(v) for k, v in re.findall(r'^const ([A-Z_]+) = (".*");$', code, re.M)}
            build, front = values['BUILD'], values['INDEX']
        if path in ('/', '/index.html'):
            answer = 200, front, f'rf-site {build}'
        else:
            answer = (200, self.others[path], '') if path in self.others else (404, '<h1>Old page</h1></body>', '')
        return (answer[0], self.after_the_switch(path, answer[1]), answer[2]) if new else answer


@pytest.fixture
def cloud(publish, monkeypatch, tmp_path):
    cloud = Cloud()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            size = int(self.headers.get('Content-Length') or 0)
            body = json.loads(self.rfile.read(size)) if size else None
            if self.path.startswith('/api/'):
                cloud.interface_versions.add(self.headers.get('api-version'))
                status, answer = cloud.api(self.command, self.path.removeprefix('/api'), self.headers.get('Authorization'), body)
                self.reply(status, json.dumps(answer), '')
                return
            cloud.keys_seen_by_the_site += [value for value in self.headers.values() if KEY in value]
            answer = cloud.site(urllib.parse.urlsplit(self.path).path)
            if answer is None:
                self.connection.close()
                return
            self.reply(answer[0], _as_cloudflare_serves_it(answer[1]), answer[2])

        do_POST = do_GET

        def reply(self, status, text, served_by):
            data = text.encode()
            self.send_response(status)
            self.send_header('Content-Length', str(len(data)))
            if served_by:
                self.send_header('x-rf-served-by', served_by)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    address = f'http://127.0.0.1:{server.server_port}'
    monkeypatch.setattr(publish, 'API', address + '/api')
    monkeypatch.setattr(publish, 'SITE', address)
    monkeypatch.setattr(publish, 'WWW', address)
    monkeypatch.setattr(publish, 'OPENER', urllib.request.build_opener(urllib.request.ProxyHandler({}), publish.NoRedirect))
    monkeypatch.setattr(publish, 'PATIENCE', 0.5)
    monkeypatch.setattr(publish, 'PAUSE', 0.01)
    monkeypatch.setattr(publish.Path, 'home', lambda: tmp_path)
    monkeypatch.setattr(publish, 'open_key_page', lambda: None)
    monkeypatch.setattr(publish.getpass, 'getpass', lambda prompt: KEY)
    monkeypatch.delenv('CLOUDFLARE_API_TOKEN', raising=False)
    monkeypatch.setattr(publish.sys, 'argv', ['publish.py'])
    yield cloud
    server.shutdown()
    server.server_close()
    thread.join(5)


def test_the_page_goes_live(publish, cloud, tmp_path, capsys):
    cloud.limited = 2
    assert publish.main() == 0
    out, err = capsys.readouterr()
    website = cloud.workers['website']
    assert website['live'] == [{'version_id': 'new', 'percentage': 100}]
    assert cloud.workers['mailer']['live'] == [{'version_id': 'm1', 'percentage': 100}]
    new = website['versions']['new']
    code = base64.b64decode(new['modules'][0]['content_base64']).decode()
    for name, file in (('INDEX', 'index.html'), ('NOT_FOUND', '404.html'), ('SITEMAP', 'sitemap.xml')):
        assert f'const {name} = {json.dumps((SITE / file).read_text(encoding="utf-8"))};\n' in code
    assert code.endswith((SITE / 'worker.mjs').read_text(encoding='utf-8'))
    # Everything else about the Worker stays: its settings, and its secrets by name.
    assert (new['compatibility_date'], new['compatibility_flags']) == ('2026-11-01', ['nodejs_compat'])
    assert new['bindings'] == [{'type': 'inherit', 'name': 'TOKEN', 'version_id': 'v7'}]
    kept = json.loads((tmp_path / 'rf-site-old' / f'rf-site-{OLD_BUILD}.json').read_text(encoding='utf-8'))
    assert base64.b64decode(kept['modules'][0]['content_base64']).decode() == OLD_CODE
    assert out.splitlines()[-1].startswith('DONE - the new page is live') and not err
    assert cloud.interface_versions == {'2026-10-01.epoch'}
    # The key goes to Cloudflare and nowhere else.
    assert KEY not in out and not cloud.keys_seen_by_the_site
    assert not [path for path in tmp_path.rglob('*') if path.is_file() and KEY in path.read_text(encoding='utf-8')]
    # A second run has nothing to do and asks for no key.
    before = len(cloud.calls)
    assert publish.main() == 0 and len(cloud.calls) == before
    assert 'already shows this page' in capsys.readouterr().out


@pytest.mark.parametrize(('spoiled', 'why'), [
    ('/', 'is not the new page'), ('/gateway.html', 'is not what it was')])
def test_a_switch_that_goes_wrong_is_taken_back(publish, cloud, capsys, spoiled, why):
    before = cloud.workers['website']['live']
    cloud.after_the_switch = lambda path, page: 'spoiled' if path == spoiled else page
    assert publish.main() == 1
    out, err = capsys.readouterr()
    assert cloud.workers['website']['live'] == before
    assert why in err and 'the old page is live again' in err and 'DONE' not in out


def test_a_weak_connection_does_not_take_a_good_page_back(publish, cloud, monkeypatch, capsys):
    monkeypatch.setattr(publish, 'PATIENCE', 60.0)  # over as soon as the page is right, also on a slow machine
    cloud.unanswered = 3
    assert publish.main() == 0
    assert cloud.workers['website']['live'][0]['version_id'] == 'new'
    assert 'DONE' in capsys.readouterr().out


def test_ctrl_c_during_the_switch_takes_it_back(publish, cloud, monkeypatch, capsys):
    before = cloud.workers['website']['live']

    def interrupted(*args):
        raise KeyboardInterrupt
    monkeypatch.setattr(publish, 'wait_for', interrupted)
    assert publish.main() == 1
    assert cloud.workers['website']['live'] == before
    assert 'the old page is live again' in capsys.readouterr().err


def test_nothing_changes_without_the_right_key_or_the_right_worker(publish, cloud, monkeypatch, capsys):
    monkeypatch.setattr(publish.getpass, 'getpass', lambda prompt: 'cfut_' + 'wrong' * 8)
    assert publish.main() == 1
    assert 'does not accept this key' in capsys.readouterr().err
    monkeypatch.setattr(publish.getpass, 'getpass', lambda prompt: KEY)
    website = cloud.workers['website']
    cloud.workers['copy'] = {**website, 'id': 'e' * 32}
    assert publish.main() == 1
    assert '2 of the Workers' in capsys.readouterr().err
    del cloud.workers['copy']
    website['versions']['v7'] = _version('v7', 'no build stamp in here')
    assert publish.main() == 1
    assert '0 of the Workers' in capsys.readouterr().err
    assert cloud.changes() == []


def test_check_only_looks(publish, cloud, monkeypatch, capsys):
    monkeypatch.setattr(publish.sys, 'argv', ['publish.py', '--check'])
    assert publish.main() == 1 and capsys.readouterr().out.startswith('NOT LIVE')
    monkeypatch.setattr(cloud, 'site', lambda path: (200, (SITE / 'index.html').read_text(encoding='utf-8'), 'rf-site x'))
    assert publish.main() == 0 and capsys.readouterr().out.startswith('LIVE')
    assert cloud.calls == []


def test_the_key_is_found_in_what_was_pasted(publish, monkeypatch):
    monkeypatch.setattr(publish, 'open_key_page', lambda: None)
    monkeypatch.delenv('CLOUDFLARE_API_TOKEN', raising=False)
    old = 'A1_b-' * 8
    for pasted, key in ((KEY, KEY), (f'  {KEY}\n', KEY), (old, old), (f'\x1b[200~{KEY}\x1b[201~', KEY), (f'\x1b[200~{old}\x1b[201~', old),
                        (f'curl "https://api.cloudflare.com/x" -H "Authorization: Bearer {KEY}"', KEY)):
        monkeypatch.setattr(publish.getpass, 'getpass', lambda prompt, pasted=pasted: pasted)
        assert publish.read_key() == key
    for pasted in ('', 'python site/publish.py', 'short'):
        monkeypatch.setattr(publish.getpass, 'getpass', lambda prompt, pasted=pasted: pasted)
        with pytest.raises(publish.Problem, match='not a key'):
            publish.read_key()

    def closed(prompt):
        raise EOFError
    monkeypatch.setattr(publish.getpass, 'getpass', closed)
    with pytest.raises(publish.Problem, match='not a key'):
        publish.read_key()


def test_the_key_page_asks_for_two_permissions_only(publish):
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(publish.KEY_PAGE).query)
    assert json.loads(query['permissionGroupKeys'][0]) == [
        {'key': 'workers_scripts', 'type': 'edit'}, {'key': 'account_settings', 'type': 'read'}]


@pytest.mark.skipif(not shutil.which('node'), reason='needs Node to run the Worker')
def test_the_worker_serves_its_pages_and_passes_the_rest_on(publish, tmp_path):
    (tmp_path / 'worker.mjs').write_text(publish.worker('20261227T000000Z'), encoding='utf-8')
    (tmp_path / 'ask.mjs').write_text('''
import worker from './worker.mjs';
globalThis.fetch = async request => {
  const path = new URL(request.url).pathname;
  if (path === '/gateway.html') return new Response('gateway', { headers: { 'content-type': 'text/html' } });
  if (path === '/api') return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
  return new Response('the old copy', { status: 404, headers: { 'content-type': 'text/html' } });
};
const answers = [];
for (const [method, path] of JSON.parse(process.argv[2])) {
  const answer = await worker.fetch(new Request('https://rightsframes.online' + path, { method }));
  answers.push([answer.status, await answer.text(), Object.fromEntries(answer.headers)]);
}
console.log(JSON.stringify(answers));
''', encoding='utf-8')
    asked = [['GET', '/'], ['GET', '/index.html?x=1'], ['HEAD', '/'], ['GET', '/sitemap.xml'], ['GET', '/gateway.html'],
             ['GET', '/nothing'], ['GET', '/api'], ['POST', '/nothing']]
    run = subprocess.run(['node', str(tmp_path / 'ask.mjs'), json.dumps(asked)], capture_output=True, encoding='utf-8', timeout=60)
    assert run.returncode == 0, run.stderr
    answers = json.loads(run.stdout)
    index, missing, sitemap = ((SITE / name).read_text(encoding='utf-8') for name in ('index.html', '404.html', 'sitemap.xml'))
    assert [answer[:2] for answer in answers] == [
        [200, index], [200, index], [200, ''], [200, sitemap], [200, 'gateway'], [404, missing], [404, '{}'], [404, 'the old copy']]
    for number, kind in ((0, 'text/html'), (3, 'application/xml'), (5, 'text/html')):
        headers = answers[number][2]
        assert headers['content-type'] == f'{kind}; charset=utf-8' and headers['x-rf-served-by'] == 'rf-site 20261227T000000Z'
        assert "frame-ancestors 'none'" in headers['content-security-policy'] and headers['x-content-type-options'] == 'nosniff'
    assert answers[5][2]['cache-control'] == 'no-store' and 'x-rf-served-by' not in answers[4][2]
