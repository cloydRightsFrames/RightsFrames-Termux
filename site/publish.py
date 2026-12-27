#!/usr/bin/env python3
"""Puts the front page in this folder live on rightsframes.online.

    python site/publish.py            publish; asks for a Cloudflare key and does not keep it
    python site/publish.py --check    say whether the live page is the one in this folder

A Cloudflare Worker serves the front page. This uploads a new version of it, made of
worker.mjs, index.html, 404.html and sitemap.xml, switches to it and looks at the live site.
If the front page is not the one in this folder then, or another page of the site is not what
it was, it switches back to the version that was live before. A copy of that version goes to
~/rf-site-old. The Worker's address, variables and secrets stay as they are.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import html
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
API = 'https://api.cloudflare.com/client/v4'
# The version of that interface this was written for, so that a later one changes nothing here.
API_VERSION = '2026-10-01.epoch'
SITE = 'https://rightsframes.online'
WWW = 'https://www.rightsframes.online'
# Pages that come from the server behind the Worker and must not change.
OTHER_PAGES = ('/gateway.html', '/demo/report.html', '/robots.txt', '/.well-known/security.txt')
# Opens Cloudflare's form for a new key with the two permissions this needs filled in:
# Workers Scripts (edit) and Account Settings (read, to find the account).
KEY_PAGE = ('https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_scripts%22'
            '%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22account_settings%22%2C%22type%22%3A%22read%22%7D%5D'
            '&accountId=%2A&zoneId=all&name=RightsFrames%20website')
# How long the live site may take to show a switch, and how long to wait between two looks.
PATIENCE = 90.0
PAUSE = 3.0
# What Cloudflare puts into the HTML it serves, different on every visit: scripts of its own (a bot
# check, a visitor counter), and mail addresses hidden behind a key, in links and in the text.
SCRIPT = re.compile(r'<script\b(?:(?!</script>).)*?(?:/cdn-cgi/|__CF\$cv\$params|cloudflareinsights\.com)'
                    r'(?:(?!</script>).)*</script>', re.S)
MAIL_LINK = re.compile(r'/cdn-cgi/l/email-protection#([0-9a-f]+)')
MAIL_TEXT = re.compile(r'<(a|span)\b[^>]*\bdata-cfemail="([0-9a-f]+)"[^>]*>.*?</\1>', re.S)


class Problem(Exception):
    """Why it stopped, in words for the person who runs it."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would send the key on to wherever it points."""

    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def ask(url: str, headers: dict | None = None, body: bytes | None = None) -> tuple[int, http.client.HTTPMessage, bytes]:
    request = urllib.request.Request(url, data=body, headers={'User-Agent': 'rf-site-publish', **(headers or {})})
    try:
        with OPENER.open(request, timeout=30) as answer:
            return answer.status, answer.headers, answer.read()
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.headers, error.read()
    except (OSError, http.client.HTTPException) as error:
        raise Problem(f'No answer from {request.host}: {getattr(error, "reason", error)}') from None


def cloudflare(key: str, path: str, body: dict | None = None):
    """What Cloudflare's interface returns for a call; a refusal ends the run with its reason."""
    headers = {'Authorization': f'Bearer {key}', 'Content-Type': 'application/json', 'api-version': API_VERSION}
    data = None if body is None else json.dumps(body).encode()
    status, _, raw = ask(API + path, headers, data)
    for _ in range(5):
        if status != 429:  # asked to slow down
            break
        time.sleep(PAUSE * 2)
        status, _, raw = ask(API + path, headers, data)
    try:
        answer = json.loads(raw)
    except ValueError:
        answer = {}
    if not answer.get('success'):
        reasons = '; '.join(f'{e.get("message")} ({e.get("code")})' for e in answer.get('errors') or [])
        call = re.sub(r'[0-9a-f]{32}', '...', path.split('?')[0])
        raise Problem(f'Cloudflare refused {call}: {reasons or "no reason given"} (HTTP {status})')
    return answer['result']


def shown(code: str) -> str:
    """A mail address that Cloudflare has hidden: the first byte is the key of the others."""
    key, *rest = bytes.fromhex(code)
    return bytes(byte ^ key for byte in rest).decode('utf-8', 'replace')


def same(text: str) -> str:
    """A page as it was made: without what Cloudflare adds to it, and without a care for white space."""
    text = MAIL_LINK.sub(lambda found: 'mailto:' + shown(found.group(1)), SCRIPT.sub('', text))
    return ' '.join(html.unescape(MAIL_TEXT.sub(lambda found: shown(found.group(2)), text)).split())


def live(address: str, fresh: str = '') -> tuple[int, str, str]:
    """What the live site answers: status, the build of the Worker that made it, the page."""
    status, headers, body = ask(address + fresh, {'Cache-Control': 'no-cache'})
    return status, headers.get('x-rf-served-by') or '', same(body.decode('utf-8', 'replace'))


def pages() -> dict[str, str]:
    return {name: (HERE / name).read_text(encoding='utf-8') for name in ('index.html', '404.html', 'sitemap.xml')}


def worker(build: str) -> str:
    """The code of the Worker: worker.mjs behind the pages, each a JavaScript string."""
    files = pages()
    values = {'BUILD': build, 'INDEX': files['index.html'], 'NOT_FOUND': files['404.html'], 'SITEMAP': files['sitemap.xml']}
    return ''.join(f'const {name} = {json.dumps(value)};\n' for name, value in values.items()) + (
        HERE / 'worker.mjs').read_text(encoding='utf-8')


def open_key_page() -> None:
    """Opens the form for a new key in the browser, or prints its address where that cannot be done."""
    termux = shutil.which('termux-open-url')
    opened = False
    if termux:
        opened = subprocess.run([termux, KEY_PAGE], check=False, timeout=20).returncode == 0
    elif sys.platform in ('win32', 'darwin'):
        opened = webbrowser.open(KEY_PAGE)
    print('\nThis needs a key from Cloudflare. ' + (
        'Your browser opens the page that makes one.' if opened else f'Make one here:\n{KEY_PAGE}\n'))
    print('Sign in there, then: Continue to summary, Create token, Copy.\n'
          '(No form? Then: Create token, and take the template "Edit Cloudflare Workers".)')


def read_key() -> str:
    text = os.environ.get('CLOUDFLARE_API_TOKEN')
    if not text:
        open_key_page()
        try:
            text = getpass.getpass('Come back here, paste the key and press Enter. Nothing shows while you paste: ')
        except EOFError:
            text = ''
    text = re.sub(r'\x1b\[20[01]~', '', text)  # marks that some terminals put around what is pasted
    # The page that shows a new key also shows a command with the key in it.
    found = re.search(r'cf(?:ut|at)_[^\s"\']+', text)
    key = found.group(0) if found else text.strip()
    if not re.fullmatch(r'[!-~]{20,300}', key):
        raise Problem('That is not a key. Run this again and paste the text that the Copy button on the key page gives you.')
    return key


def find_worker(key: str, served_by: str) -> tuple[str, dict, list, dict]:
    """The Worker that serves the front page: its account's path, itself, what is live of it, that version."""
    try:
        accounts = cloudflare(key, '/accounts?per_page=50')
    except Problem as problem:
        raise Problem(f'Cloudflare does not accept this key. Make a new one and run this again.\n{problem}') from None
    if not accounts:
        raise Problem('This key opens no Cloudflare account. Make it with the link above, without changing the form.')
    name, _, build = served_by.partition(' ')
    by_code, by_name, seen = [], [], []
    for account in accounts:
        base = f'/accounts/{account["id"]}/workers'
        for item in cloudflare(key, f'{base}/workers?per_page=100'):
            seen.append(item['name'])
            try:
                deployments = cloudflare(key, f'{base}/scripts/{item["name"]}/deployments')['deployments']
                versions = deployments[0]['versions']
                most = max(versions, key=lambda version: version['percentage'])['version_id']
                version = cloudflare(key, f'{base}/workers/{item["id"]}/versions/{most}?include=modules')
            except (Problem, IndexError):  # never put live, or not readable: not this one
                continue
            code = b'\n'.join(base64.b64decode(module['content_base64']) for module in version.get('modules') or [])
            code += json.dumps(version.get('bindings') or []).encode()
            found = (base, item, versions, version)
            if build and build.encode() in code:
                by_code.append(found)
            if item['name'] == name:
                by_name.append(found)
    match = by_code or by_name
    if len(match) != 1:
        raise Problem(f'{len(match)} of the Workers in this account look like the front page. Nothing was changed. '
                      f'Workers: {", ".join(sorted(seen)) or "none"}. Live now: {served_by or "no Worker"}.')
    return match[0]


def keep_old(served_by: str, version: dict) -> Path:
    folder = Path.home() / 'rf-site-old'
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / (re.sub(r'[^\w.-]+', '-', served_by or 'unknown').strip('-') + '.json')
    path.write_text(json.dumps(version, indent=1), encoding='utf-8')
    path.chmod(0o600)
    return path


def wrong(build: str, before: dict[str, tuple]) -> str:
    """What is not as it should be on the live site, or nothing; the front page is asked past any cache."""
    new = (200, f'rf-site {build}', same(pages()['index.html']))
    for address in (f'{SITE}/', f'{SITE}/index.html', f'{WWW}/'):
        if live(address, f'?{build}') != new:
            return f'{address} is not the new page'
    for path, answer in before.items():
        if live(SITE + path) != answer:
            return f'{SITE}{path} is not what it was'
    return ''


def wait_for(build: str, before: dict[str, tuple]) -> None:
    end = time.monotonic() + PATIENCE
    while True:
        try:
            found = wrong(build, before)
        except Problem as problem:  # a weak connection is no reason to take a good page back
            found = str(problem)
        if not found:
            return
        if time.monotonic() > end:
            raise Problem(f'The live site is not right: {found}.')
        time.sleep(PAUSE)


def go_back(key: str, switch: str, old: list) -> None:
    body = {'strategy': 'percentage',
            'versions': [{'version_id': part['version_id'], 'percentage': part['percentage']} for part in old]}
    end = time.monotonic() + PATIENCE
    while True:
        try:
            cloudflare(key, f'{switch}?force=true', body)
            return
        except Problem:
            if time.monotonic() > end:
                raise
            time.sleep(PAUSE)


def publish() -> None:
    index = same(pages()['index.html'])
    _, served_by, now = live(f'{SITE}/')
    if now == index:
        print(f'DONE - rightsframes.online already shows this page ({served_by}).')
        return
    print(f'Live now: {served_by or "a page without a build stamp"}. This replaces it.')
    key = read_key()
    base, item, old, version = find_worker(key, served_by)
    before = {path: live(SITE + path) for path in OTHER_PAGES}
    print(f'Found the website at Cloudflare: {item["name"]}.')
    print(f'Kept a copy of the old one: {keep_old(served_by, version)}')

    build = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    new = cloudflare(key, f'{base}/workers/{item["id"]}/versions', {
        'main_module': 'worker.mjs',
        'modules': [{'name': 'worker.mjs', 'content_type': 'application/javascript+module',
                     'content_base64': base64.b64encode(worker(build).encode()).decode()}],
        'compatibility_date': version.get('compatibility_date') or '2026-11-19',
        'compatibility_flags': version.get('compatibility_flags') or [],
        'bindings': [{'type': 'inherit', 'name': binding['name'], 'version_id': version['id']}
                     for binding in version.get('bindings') or [] if binding.get('type') != 'assets'],
        'annotations': {'workers/message': f'Front page from the repository, build {build}'},
    })
    switch = f'{base}/scripts/{item["name"]}/deployments'
    print('Uploaded. Switching over and looking at the live site ...')
    try:
        cloudflare(key, switch, {'strategy': 'percentage', 'versions': [{'version_id': new['id'], 'percentage': 100}]})
        wait_for(build, before)
    except (Problem, KeyboardInterrupt) as problem:
        why = str(problem) or 'Interrupted.'
        try:
            go_back(key, switch, old)
        except (Problem, KeyboardInterrupt) as again:
            raise Problem(f'{why}\nCould not switch back: {again or "interrupted"}. The new page may be live: '
                          'run this with --check to see.') from None
        raise Problem(f'{why}\nSwitched back: the old page is live again.') from None

    files = pages()
    for name, address, wanted in (('page for wrong addresses', f'{SITE}/no-such-page-{build}', (404, files['404.html'])),
                                  ('sitemap', f'{SITE}/sitemap.xml', (200, files['sitemap.xml']))):
        try:
            status, _, text = live(address)
        except Problem:  # the front page is right; these two are extras
            continue
        if (status, text) != (wanted[0], same(wanted[1])):
            print(f'Note: the {name} still comes from the server behind it.')
    print(f'DONE - the new page is live on rightsframes.online (rf-site {build}).')


def check() -> int:
    _, served_by, now = live(f'{SITE}/')
    current = now == same(pages()['index.html'])
    print(f'{"LIVE" if current else "NOT LIVE"}: rightsframes.online shows {"the" if current else "another"} page '
          f'{"in this folder" if current else "than the one in this folder"} ({served_by or "no build stamp"}).')
    return 0 if current else 1


def main() -> int:
    parser = argparse.ArgumentParser(description='Put the front page in this folder live on rightsframes.online.')
    parser.add_argument('--check', action='store_true', help='only say whether the live page is the one in this folder')
    options = parser.parse_args()
    try:
        if options.check:
            return check()
        publish()
    except Problem as problem:
        print(f'STOPPED: {problem}', file=sys.stderr)
        return 1
    except (KeyError, TypeError) as error:
        print(f'STOPPED: Cloudflare answered in a form that this does not know ({error!r}).', file=sys.stderr)
        return 1
    except KeyboardInterrupt:  # once the site is being switched, publish() handles it
        print('\nSTOPPED. The live page was not changed.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
