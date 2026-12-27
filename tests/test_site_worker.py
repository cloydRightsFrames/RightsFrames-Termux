"""site/worker.mjs serves rightsframes.online and keeps it equal to site/ in `main`.

The Worker's own code runs in Node (GitHub's runners have it), with a stand-in for its store,
for GitHub and for the server behind it.
"""
from __future__ import annotations

import importlib.util
import io
import json
import re
import shutil
import subprocess
from email.message import Message
from pathlib import Path

import pytest

SITE = Path(__file__).resolve().parents[1] / 'site'
FILES = {name: (SITE / name).read_text(encoding='utf-8') for name in ('index.html', '404.html', 'sitemap.xml')}
CHANGED = FILES['index.html'].replace('</h1>', ' (changed)</h1>', 1)
MAIN = '/cloydRightsFrames/RightsFrames-Termux/main/site/'

HARNESS = '''
import { readFileSync } from 'node:fs';
import worker from './worker.mjs';
const { looks, broken, asks } = JSON.parse(readFileSync(process.argv[2], 'utf-8'));
const kept = new Map(), writes = [];
const env = {
  VERSION: { id: 'v', tag: '', timestamp: '2026-12-27T23:33:10.123456Z' },
  PAGES: {
    async get(name) { if (broken) throw new Error('no store'); return kept.get(name) ?? null; },
    async put(name, text) { writes.push(name); kept.set(name, text); },
  },
};
let github = {};
globalThis.fetch = async asked => {
  const { hostname, pathname } = new URL(asked.url ?? asked);
  if (hostname === 'raw.githubusercontent.com') {
    const [status, text] = github[pathname] ?? [404, '404: Not Found'];
    return new Response(text, { status });
  }
  if (pathname === '/gateway.html') return new Response('gateway', { headers: { 'content-type': 'text/html' } });
  if (pathname === '/api') return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
  return new Response('the old copy', { status: 404, headers: { 'content-type': 'text/html' } });
};
for (github of looks) await worker.scheduled({}, env);
const answers = [];
for (const [method, path] of asks) {
  const answer = await worker.fetch(new Request('https://rightsframes.online' + path, { method }), env);
  answers.push([answer.status, await answer.text(), Object.fromEntries(answer.headers)]);
}
console.log('\\n' + JSON.stringify({ answers, writes }));
'''


@pytest.fixture
def worker(tmp_path):
    """Runs the Worker: its looks at GitHub first, then what visitors ask."""
    if not shutil.which('node'):
        pytest.skip('needs Node to run the Worker')
    code = (SITE / 'worker.mjs').read_text(encoding='utf-8')
    # Cloudflare's tool puts these files in as text; Node cannot import them.
    code, found = re.subn(r"^import (\w+) from '\./([\w.]+)';$",
                          lambda m: f'const {m[1]} = {json.dumps(FILES[m[2]])};', code, flags=re.M)
    assert found == len(FILES)
    (tmp_path / 'worker.mjs').write_text(code, encoding='utf-8')
    (tmp_path / 'harness.mjs').write_text(HARNESS, encoding='utf-8')

    def run(*asks, looks=(), broken=False):
        (tmp_path / 'case.json').write_text(json.dumps({'looks': looks, 'broken': broken, 'asks': asks}), encoding='utf-8')
        done = subprocess.run(['node', str(tmp_path / 'harness.mjs'), str(tmp_path / 'case.json')],
                              capture_output=True, encoding='utf-8', timeout=60)
        assert done.returncode == 0, done.stderr
        result = json.loads(done.stdout.splitlines()[-1])
        return result['answers'], result['writes']
    return run


def _github(**changes) -> dict:
    """What GitHub answers for the three files in `main`: status and text."""
    files = {name: [200, text] for name, text in FILES.items()}
    files.update({name.replace('_html', '.html'): answer for name, answer in changes.items()})
    return {MAIN + name: answer for name, answer in files.items()}


def test_it_serves_the_three_files_and_passes_the_rest_on(worker):
    answers, _ = worker(['GET', '/'], ['GET', '/index.html?x=1'], ['HEAD', '/'], ['GET', '/sitemap.xml'], ['GET', '/nothing'],
                        ['GET', '/gateway.html'], ['GET', '/api'], ['POST', '/nothing'])
    assert [answer[:2] for answer in answers] == [
        [200, FILES['index.html']], [200, FILES['index.html']], [200, ''], [200, FILES['sitemap.xml']],
        [404, FILES['404.html']], [200, 'gateway'], [404, '{}'], [404, 'the old copy']]
    for number, kind in ((0, 'text/html'), (3, 'application/xml'), (4, 'text/html')):
        headers = answers[number][2]
        assert headers['content-type'] == f'{kind}; charset=utf-8' and headers['x-rf-served-by'] == 'rf-site 20261227T233310Z'
        assert "frame-ancestors 'none'" in headers['content-security-policy'] and headers['x-content-type-options'] == 'nosniff'
    assert answers[4][2]['cache-control'] == 'no-store' and 'x-rf-served-by' not in answers[5][2]


def test_a_merge_changes_the_page(worker):
    after = _github(index_html=[200, CHANGED])
    answers, writes = worker(['GET', '/'], ['GET', '/nothing'], looks=[_github(), after, after])
    assert [answer[1] for answer in answers] == [CHANGED, FILES['404.html']]
    # The files as they are in the repository are accepted, and only a change is written again.
    assert writes == ['index.html', '404.html', 'sitemap.xml', 'index.html']


@pytest.mark.parametrize('answer', [
    [200, FILES['index.html'][:5000]], [200, ''], [200, '{"a": 1}'], [404, '404: Not Found'],
    [429, '429: Too Many Requests'], [503, FILES['index.html']]],
    ids=['cut off', 'empty', 'not a page', 'not there', 'too many requests', 'an error with a page'])
def test_what_github_cannot_deliver_changes_nothing(worker, answer):
    answers, writes = worker(['GET', '/'], looks=[_github(index_html=[200, CHANGED]), _github(index_html=answer)])
    assert answers[0][:2] == [200, CHANGED] and writes.count('index.html') == 1


def test_without_its_store_it_serves_what_it_came_with(worker):
    answers, _ = worker(['GET', '/'], broken=True)
    assert answers[0][:2] == [200, FILES['index.html']]


def test_the_configuration_gives_the_worker_what_it_uses():
    text = re.sub(r'^\s*//.*$', '', (SITE / 'wrangler.jsonc').read_text(encoding='utf-8'), flags=re.M)
    settings = json.loads(text)
    code = (SITE / settings['main']).read_text(encoding='utf-8')
    given = {store['binding'] for store in settings['kv_namespaces']} | {settings['version_metadata']['binding']}
    assert set(re.findall(r'\benv\.([A-Z_]+)', code)) == given
    assert settings['triggers']['crons'] == ['*/15 * * * *']


@pytest.fixture
def check(monkeypatch):
    spec = importlib.util.spec_from_file_location('rf_site_check', SITE / 'check.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.live = FILES['index.html']

    class Opener:
        def open(self, request, timeout):
            answer = io.BytesIO(module.live.encode())
            answer.headers = Message()
            answer.headers['x-rf-served-by'] = 'rf-site 20261227T233310Z'
            return answer
    monkeypatch.setattr(module.urllib.request, 'build_opener', Opener)
    return module


def _as_cloudflare_serves_it(page: str, key: int) -> str:
    """Copied from the live site in December 2026: a script, and mail addresses behind a key."""
    def hidden(address: str) -> str:
        return bytes([key, *(byte ^ key for byte in address.encode())]).hex()
    page = re.sub(r'mailto:([^"]+)', lambda found: '/cdn-cgi/l/email-protection#' + hidden(found[1]), page)
    page = re.sub(r'>([\w.]+@[\w.]+)<', lambda found: (
        f'><span class="__cf_email__" data-cfemail="{hidden(found[1])}">[email&#160;protected]</span><'), page)
    return page.replace('</body>', (
        '<script data-cfasync="false" src="/cdn-cgi/scripts/5c5dd728/cloudflare-static/email-decode.min.js"></script>'
        f"<script>(function(){{d.innerHTML=\"window.__CF$cv$params={{r:'{key}'}};\"}})();</script></body>"))


def test_the_check_sees_through_what_cloudflare_adds(check, capsys):
    assert '@gmail.com' in check.live  # so that there is an address to hide
    for key in (7, 200):
        check.live = _as_cloudflare_serves_it(FILES['index.html'], key)
        assert '@gmail.com' not in check.live
        assert check.main() == 0 and capsys.readouterr().out.startswith('LIVE')
    check.live = _as_cloudflare_serves_it(CHANGED, 7)
    assert check.main() == 1 and capsys.readouterr().out.startswith('NOT LIVE')
