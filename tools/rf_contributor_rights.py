#!/usr/bin/env python3
"""Refuse a pull request with commits from an account outside the contributor register.

    python tools/rf_contributor_rights.py --repo OWNER/NAME --pr N [--register-ref REF]
    python tools/rf_contributor_rights.py --commits-json FILE [--register FILE]

The register (.github/contributor-rights.json) lists every GitHub account that may
author or commit here and why the owner holds the rights in what it contributes
(docs/IP-OWNERSHIP.md). For each commit of the pull request, as GitHub reports it:
- its author and its committer must be registered accounts (a commit whose email is
  linked to no GitHub account fails);
- a committer-only account (GitHub's web-flow) may not be the author;
- each Co-authored-by trailer must name a registered account, its holder, or an AI
  tool the register describes. Trailers are matched by name: they are self-asserted
  text, and the register keeps no e-mail addresses.

With --register-ref (CI passes HEAD^1, the base branch of the merge commit) the
register is read from that commit, so a pull request cannot register its own author.
If that commit has no register yet, the working tree's copy is used and said so.
Run it from the repository root.

Exit status: 0 every commit passes, 1 some commit does not, 2 could not check.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REGISTER = '.github/contributor-rights.json'
SCHEMA = 'rf.contributor-rights.v1'
KINDS = {'owner', 'contributor', 'ai-tool', 'automation', 'platform'}
REPO = re.compile(r'^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}\Z')
LOGIN = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?\Z')
TRAILER = re.compile(r'^co-authored-by:\s*(.*?)\s*<[^<>]*>\s*$', re.IGNORECASE)
API = 'https://api.github.com'
MAX_PAGES = 3  # GitHub lists at most 250 commits of a pull request


class RegisterError(ValueError):
    pass


def load_register(text: str) -> dict:
    """Parse and validate the register; raise RegisterError on anything unexpected."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RegisterError(f'register is not JSON: {exc}') from None
    if not isinstance(data, dict) or data.get('schema') != SCHEMA:
        raise RegisterError(f'register schema is not {SCHEMA}')
    if not isinstance(data.get('owner'), str) or not data['owner'].strip():
        raise RegisterError('register names no owner')
    accounts = data.get('accounts')
    if not isinstance(accounts, dict) or not accounts:
        raise RegisterError('register lists no accounts')
    for login, entry in accounts.items():
        if not LOGIN.match(login):
            raise RegisterError(f'not a GitHub login: {login!r}')
        if not isinstance(entry, dict) or entry.get('kind') not in KINDS:
            raise RegisterError(f'{login}: kind must be one of {sorted(KINDS)}')
        if not isinstance(entry.get('basis'), str) or not entry['basis'].strip():
            raise RegisterError(f'{login}: no basis given')
        if entry['kind'] != 'platform' and entry.get('holder') != data['owner']:
            raise RegisterError(f'{login}: the rights holder must be the owner')
        if entry.get('committer_only') not in (None, True) or (
                entry.get('committer_only') and entry['kind'] != 'platform'):
            raise RegisterError(f'{login}: only a platform account can be committer_only')
        names = entry.get('co_author_names', [])
        if not isinstance(names, list) or not all(isinstance(n, str) and n for n in names):
            raise RegisterError(f'{login}: co_author_names must be a list of names')
        pattern = entry.get('co_author_pattern')
        if pattern is not None:
            if not isinstance(pattern, str) or not pattern.startswith('^') or not pattern.endswith('$'):
                raise RegisterError(f'{login}: co_author_pattern must be anchored ^...$')
            try:
                re.compile(pattern)
            except re.error as exc:
                raise RegisterError(f'{login}: bad co_author_pattern: {exc}') from None
    return data


def _co_author_ok(name: str, register: dict) -> bool:
    accounts = register['accounts']
    if name in accounts or name == register['owner']:
        return True
    for entry in accounts.values():
        if name in entry.get('co_author_names', []):
            return True
        pattern = entry.get('co_author_pattern')
        if pattern and re.fullmatch(pattern, name):
            return True
    return False


def co_authors(message: str) -> list[str]:
    return [m.group(1) for line in message.splitlines() if (m := TRAILER.match(line.strip()))]


def check_commits(commits: list, register: dict) -> list[str]:
    """Problems, one line each; empty when every commit passes."""
    if not isinstance(commits, list) or not commits:
        return ['GitHub reported no commits for this pull request']
    accounts = register['accounts']
    problems = []
    for item in commits:
        try:
            sha = str(item['sha'])[:12]
            message = item['commit']['message']
            author = (item.get('author') or {}).get('login')
            committer = (item.get('committer') or {}).get('login')
        except (KeyError, TypeError):
            problems.append('a commit record from GitHub is malformed')
            continue
        for role, login in (('author', author), ('committer', committer)):
            if not login:
                problems.append(f'{sha}: the {role} is not linked to any GitHub account')
            elif login not in accounts:
                problems.append(f'{sha}: {role} {login} is not in the contributor register')
        if author in accounts and accounts[author].get('committer_only'):
            problems.append(f'{sha}: {author} may commit but not author')
        for name in co_authors(message if isinstance(message, str) else ''):
            if not _co_author_ok(name, register):
                problems.append(f'{sha}: co-author {name!r} is not in the contributor register')
    return problems


def _git_show(ref: str, path: str) -> str | None:
    proc = subprocess.run(['git', 'show', f'{ref}:{path}'], capture_output=True, check=False)
    return proc.stdout.decode('utf-8') if proc.returncode == 0 else None


def fetch_commits(repo: str, pr: int, token: str | None, opener=None) -> list:
    """The pull request's commits from the GitHub REST API (HTTPS only, at most 250)."""
    opener = opener or urllib.request.build_opener(urllib.request.HTTPSHandler())
    commits: list = []
    for page in range(1, MAX_PAGES + 1):
        request = urllib.request.Request(
            f'{API}/repos/{repo}/pulls/{pr}/commits?per_page=100&page={page}',
            headers={'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
                     'User-Agent': 'rf-contributor-rights',
                     **({'Authorization': f'Bearer {token}'} if token else {})})
        with opener.open(request, timeout=30) as response:
            batch = json.loads(response.read(8 * 1024 * 1024))
        if not isinstance(batch, list):
            raise ValueError('GitHub did not return a list of commits')
        commits += batch
        if len(batch) < 100:
            break
    return commits


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Check pull-request commits against the contributor register.')
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--pr', type=int, help='pull request number (needs --repo)')
    source.add_argument('--commits-json', help='commits as returned by GitHub, from a file')
    parser.add_argument('--repo', help='OWNER/NAME')
    parser.add_argument('--register', help=f'register file (default {REGISTER})')
    parser.add_argument('--register-ref', help='read the register from this git commit instead')
    args = parser.parse_args(argv)
    if args.pr is not None and (not args.repo or not REPO.match(args.repo) or args.pr < 1):
        parser.error('--pr needs a positive number and --repo OWNER/NAME')

    text = None
    if args.register_ref:
        text = _git_show(args.register_ref, REGISTER)
        if text is None:
            print(f'note: {args.register_ref} has no {REGISTER} yet; using the working tree copy')
    try:
        if text is None:
            text = Path(args.register or REGISTER).read_text(encoding='utf-8')
        register = load_register(text)
    except (OSError, RegisterError) as exc:
        print(f'CONTRIBUTOR_RIGHTS=ERROR {exc}')
        return 2

    try:
        if args.commits_json:
            commits = json.loads(Path(args.commits_json).read_text(encoding='utf-8'))
        else:
            token = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')
            commits = fetch_commits(args.repo, args.pr, token)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        print(f'CONTRIBUTOR_RIGHTS=ERROR cannot read the commits: {exc}')
        return 2

    problems = check_commits(commits, register)
    for problem in problems:
        print(f'PROBLEM: {problem}')
    count = len(commits) if isinstance(commits, list) else 0
    if problems:
        print(f'CONTRIBUTOR_RIGHTS=FAIL commits={count} problems={len(problems)}')
        print('An account must be added to .github/contributor-rights.json, with its basis, '
              'in a separate reviewed pull request before its commits can be merged.')
        return 1
    print(f'CONTRIBUTOR_RIGHTS=PASS commits={count}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
