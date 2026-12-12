"""The contributor-rights check refuses commits from accounts outside the register."""
from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('rf_contributor_rights', ROOT / 'tools' / 'rf_contributor_rights.py')
cr = importlib.util.module_from_spec(_spec)
sys.modules['rf_contributor_rights'] = cr
_spec.loader.exec_module(cr)

REGISTER = cr.load_register((ROOT / '.github' / 'contributor-rights.json').read_text(encoding='utf-8'))


def _commit(sha='a' * 40, author='cloydRightsFrames', committer='web-flow', message='change\n'):
    return {'sha': sha, 'commit': {'message': message},
            'author': {'login': author} if author else None,
            'committer': {'login': committer} if committer else None}


def test_the_register_names_the_owner_accounts_and_tools():
    accounts = REGISTER['accounts']
    assert REGISTER['owner'] == 'Charlie Loyd'
    assert {a for a, e in accounts.items() if e['kind'] == 'owner'} == {'cloydRightsFrames'}
    assert {a for a, e in accounts.items() if e['kind'] == 'contributor'} == {
        'charlieloydrightsframes2027', 'JessicaGypsy'}
    assert all('assignment' in accounts[a]['basis'] for a in ('charlieloydrightsframes2027', 'JessicaGypsy'))
    assert accounts['web-flow']['committer_only'] is True
    assert all(e.get('holder') == 'Charlie Loyd' for e in accounts.values() if e['kind'] != 'platform')


@pytest.mark.parametrize('commit', [
    _commit(),
    _commit(author='JessicaGypsy', committer='JessicaGypsy'),
    _commit(author='claude', committer='claude',
            message='x\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>\n'),
    _commit(author='dependabot[bot]', message='bump\n\nCo-authored-by: dependabot[bot] <1+dependabot[bot]@users.noreply.github.com>\n'),
    _commit(message='fix\n\nCo-authored-by: Copilot Autofix powered by AI <1+x@users.noreply.github.com>\n'),
    _commit(message='x\n\nCo-authored-by: Charlie Loyd <someone@example.invalid>\n'
                    'co-authored-by: JessicaGypsy <someone@example.invalid>\n'),
    _commit(message='x\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n'),
])
def test_registered_identities_pass(commit):
    assert cr.check_commits([commit], REGISTER) == []


@pytest.mark.parametrize('commit, problem', [
    (_commit(author='mallory'), 'author mallory is not in the contributor register'),
    (_commit(committer='mallory'), 'committer mallory is not in the contributor register'),
    (_commit(author=None), 'the author is not linked to any GitHub account'),
    (_commit(committer=None), 'the committer is not linked to any GitHub account'),
    (_commit(author='web-flow'), 'web-flow may commit but not author'),
    (_commit(message='x\n\nCo-authored-by: Mallory <m@example.invalid>\n'), "co-author 'Mallory'"),
    (_commit(message='x\n\nCo-authored-by: Claude Code Impostor <x@example.invalid>\n'), 'co-author'),
    (_commit(message='x\n\nCo-authored-by: Charlie Loyd2 <x@example.invalid>\n'), 'co-author'),
    ({'sha': 'b' * 40}, 'malformed'),
])
def test_anything_else_fails(commit, problem):
    problems = cr.check_commits([_commit(), commit], REGISTER)
    assert len(problems) >= 1 and problem in problems[0], problems


def test_no_commits_is_not_a_pass():
    assert cr.check_commits([], REGISTER)
    assert cr.check_commits({'message': 'Not Found'}, REGISTER)


def _broken(mutate):
    data = json.loads((ROOT / '.github' / 'contributor-rights.json').read_text(encoding='utf-8'))
    mutate(data)
    return json.dumps(data)


@pytest.mark.parametrize('mutate, message', [
    (lambda d: d.update(schema='v0'), 'schema'),
    (lambda d: d.update(owner=''), 'owner'),
    (lambda d: d.update(accounts={}), 'no accounts'),
    (lambda d: d['accounts'].update({'bad login!': {'kind': 'owner', 'holder': 'Charlie Loyd', 'basis': 'x'}}), 'login'),
    (lambda d: d['accounts']['JessicaGypsy'].update(holder='Someone Else'), 'holder must be the owner'),
    (lambda d: d['accounts']['JessicaGypsy'].update(kind='friend'), 'kind'),
    (lambda d: d['accounts']['JessicaGypsy'].update(basis=''), 'basis'),
    (lambda d: d['accounts']['JessicaGypsy'].update(committer_only=True), 'committer_only'),
    (lambda d: d['accounts']['claude'].update(co_author_pattern='Claude.*'), 'anchored'),
    (lambda d: d['accounts']['claude'].update(co_author_pattern='^(Claude$'), 'bad co_author_pattern'),
])
def test_a_malformed_register_is_refused(mutate, message):
    with pytest.raises(cr.RegisterError, match=message):
        cr.load_register(_broken(mutate))
    with pytest.raises(cr.RegisterError):
        cr.load_register('not json')


def test_the_command_line_exit_codes(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    good, bad = tmp_path / 'good.json', tmp_path / 'bad.json'
    good.write_text(json.dumps([_commit()]), encoding='utf-8')
    bad.write_text(json.dumps([_commit(author='mallory')]), encoding='utf-8')
    assert cr.main(['--commits-json', str(good)]) == 0
    assert 'CONTRIBUTOR_RIGHTS=PASS commits=1' in capsys.readouterr().out
    assert cr.main(['--commits-json', str(bad)]) == 1
    assert 'CONTRIBUTOR_RIGHTS=FAIL' in capsys.readouterr().out
    assert cr.main(['--commits-json', str(tmp_path / 'missing.json')]) == 2
    broken = tmp_path / 'register.json'
    broken.write_text('{}', encoding='utf-8')
    assert cr.main(['--commits-json', str(good), '--register', str(broken)]) == 2
    with pytest.raises(SystemExit):
        cr.main(['--pr', '3'])
    with pytest.raises(SystemExit):
        cr.main(['--pr', '3', '--repo', 'not a repo'])


def _git(repo: Path, *args: str) -> None:
    subprocess.run(['git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@example.invalid',
                    *args], check=True, capture_output=True)


def test_the_register_is_read_from_the_base_commit_so_a_pr_cannot_add_its_author(tmp_path, monkeypatch, capsys):
    repo = tmp_path / 'repo'
    (repo / '.github').mkdir(parents=True)
    register = repo / '.github' / 'contributor-rights.json'
    register.write_text((ROOT / '.github' / 'contributor-rights.json').read_text(encoding='utf-8'), encoding='utf-8')
    _git(repo, 'init', '-q')
    _git(repo, 'add', '.')
    _git(repo, 'commit', '-q', '-m', 'base')
    # The pull request adds its own author to the register.
    data = json.loads(register.read_text(encoding='utf-8'))
    data['accounts']['mallory'] = {'kind': 'owner', 'holder': 'Charlie Loyd', 'basis': 'trust me'}
    register.write_text(json.dumps(data), encoding='utf-8')
    _git(repo, 'commit', '-q', '-am', 'register mallory')
    commits = tmp_path / 'commits.json'
    commits.write_text(json.dumps([_commit(author='mallory')]), encoding='utf-8')
    monkeypatch.chdir(repo)
    assert cr.main(['--commits-json', str(commits)]) == 0  # the working tree copy would let it in
    assert cr.main(['--commits-json', str(commits), '--register-ref', 'HEAD^1']) == 1
    assert 'mallory is not in the contributor register' in capsys.readouterr().out
    # A base commit without any register (the pull request that introduces it) falls back.
    assert cr.main(['--commits-json', str(commits), '--register-ref', '4b825dc642cb6eb9a060e54bf8d69288fbee4904']) == 0
    assert 'has no .github/contributor-rights.json yet' in capsys.readouterr().out


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Opener:
    def __init__(self, pages):
        self.pages, self.requests = list(pages), []

    def open(self, request, timeout):
        self.requests.append(request)
        return _Response(json.dumps(self.pages.pop(0)).encode())


def test_fetching_pages_through_the_rest_api():
    opener = _Opener([[_commit()] * 100, [_commit()] * 3])
    commits = cr.fetch_commits('o/r', 7, 'tok', opener)
    assert len(commits) == 103 and len(opener.requests) == 2
    first = opener.requests[0]
    assert first.full_url == 'https://api.github.com/repos/o/r/pulls/7/commits?per_page=100&page=1'
    assert first.get_header('Authorization') == 'Bearer tok'
    assert cr.fetch_commits('o/r', 7, None, _Opener([[]])) == []
    with pytest.raises(ValueError):
        cr.fetch_commits('o/r', 7, None, _Opener([{'message': 'Not Found'}]))
    assert len(cr.fetch_commits('o/r', 7, None, _Opener([[_commit()] * 100] * 4))) == 300  # capped at 3 pages


def test_the_workflow_takes_the_register_and_checker_from_the_base_branch():
    text = (ROOT / '.github' / 'workflows' / 'contributor-rights.yml').read_text(encoding='utf-8')
    assert 'pull_request_target' not in text
    assert 'fetch-depth: 2' in text and 'persist-credentials: false' in text
    assert 'git show HEAD^1:tools/rf_contributor_rights.py' in text
    assert '--register-ref HEAD^1' in text
    assert 'pull-requests: read' in text and 'write' not in text


def test_every_merged_history_identity_is_documented():
    doc = (ROOT / 'docs' / 'IP-OWNERSHIP.md').read_text(encoding='utf-8')
    declaration = (ROOT / 'legal' / 'OWNERSHIP-DECLARATION.md').read_text(encoding='utf-8')
    for login in REGISTER['accounts']:
        assert login in doc, login
    for login, entry in REGISTER['accounts'].items():
        if entry['kind'] in ('owner', 'contributor'):
            assert login in declaration, login
    for identity in ('RightsFrames.onmicrosoft.com', 'rightsframes.local'):
        assert identity in doc and identity in declaration
