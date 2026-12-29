"""The tests that need a Mac (.github/workflows/macos.yml), and asking again for one (mac-again.yml).

GitHub has too few Macs, and gives up on a job that gets none for a quarter of an hour. That is no
failure, and must not look like one, so the run is stopped before that and repeated later. The steps
are run as they stand in the files, with a stand-in for gh that applies --jq with the real jq.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = {path.name: path.read_text(encoding='utf-8') for path in (ROOT / '.github' / 'workflows').glob('*.yml')}
MACOS, AGAIN = WORKFLOWS['macos.yml'], WORKFLOWS['mac-again.yml']
on_linux = pytest.mark.skipif(sys.platform != 'linux' or not all(map(shutil.which, ('bash', 'jq'))),
                              reason="these steps run on GitHub's Ubuntu machines (Linux, bash, jq)")

GH = '''#!{python}
"""gh api PATH ..., answered from github.json: one answer per question, and the last one stays."""
import json, os, pathlib, subprocess, sys
world, args = pathlib.Path(os.environ['WORLD']), sys.argv[1:]
option = lambda name: args[args.index(name) + 1] if name in args else None
assert args[0] == 'api', args
path = next(arg for arg in args[1:] if arg.startswith('repos/')).removeprefix('repos/owner/name/actions/').split('?')[0]
fields = [args[n + 1] for n, arg in enumerate(args) if arg == '-f']
(world / 'asked').open('a').write(' '.join([option('-X') or 'GET', path, *fields]) + '\\n')
github = json.loads((world / 'github.json').read_text())
answers = github.get(path) or [None]
answer = answers.pop(0) if len(answers) > 1 else answers[0]
(world / 'github.json').write_text(json.dumps(github))
if answer is None: print('Forbidden'); sys.exit('gh: Resource not accessible by integration (HTTP 403)')
if option('--jq'): sys.exit(subprocess.run(['jq', '-r', option('--jq')], input=json.dumps(answer), text=True).returncode)
'''


def step(workflow: str, name: str) -> str:
    """The commands of one step."""
    found = re.search(rf'^ +- name: {re.escape(name)}\n(?:(?! +- ).*\n)*? +run: (?:\|\n((?: {{10}}.*\n|\n)+)|(.+)\n)', workflow, re.M)
    assert found, name
    return textwrap.dedent(found[1] or found[2])


class Actions:
    """One of GitHub's machines, which runs a step."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        (tmp / 'bin').mkdir()
        for name, text in {'gh': GH.format(python=sys.executable), 'sleep': f'#!{shutil.which("sh")}\n'}.items():
            (tmp / 'bin' / name).write_text(text)
            (tmp / 'bin' / name).chmod(0o700)
        self.answers()

    def answers(self, **known: list) -> None:
        (self.tmp / 'github.json').write_text(json.dumps(known))
        (self.tmp / 'asked').write_text('')

    def asked(self, method: str) -> list[str]:
        return [line for line in (self.tmp / 'asked').read_text().splitlines() if line.startswith(method)]

    def run(self, script: str, cwd: Path | None = None, **env: str) -> tuple[int, str]:
        env = {'PATH': f'{self.tmp / "bin"}{os.pathsep}{os.environ["PATH"]}', 'WORLD': str(self.tmp), 'GITHUB_REPOSITORY': 'owner/name',
               'GITHUB_RUN_ID': '77', 'GITHUB_RUN_ATTEMPT': '3'} | env
        done = subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', script], cwd=cwd, env=env, text=True, timeout=60,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        return done.returncode, done.stdout


@pytest.fixture
def actions(tmp_path):
    return Actions(tmp_path)


def test_one_job_of_one_workflow_needs_a_mac():
    """No other check may wait for one."""
    asking = {name: re.findall(r'\bmacos-[\w-]+', re.sub(r'#.*', '', text)) for name, text in WORKFLOWS.items()}
    assert {name: found for name, found in asking.items() if found} == {'macos.yml': ['macos-15']}


def test_the_two_workflows_use_the_same_image_of_termux():
    images = {name: set(re.findall(r'termux/termux-docker@sha256:[0-9a-f]{64}', text)) for name, text in WORKFLOWS.items()}
    assert images['macos.yml'] == images['validation.yml'] and len(images['macos.yml']) == 1


def test_it_stops_asking_some_time():
    """GitHub repeats a run fifty times at most, and the page for the maintainer says when it ends here."""
    signs, (tries, *others) = zip(*re.findall(r'^ +if: .*github\.run_attempt (<=|>) (\d+) \}\}$', MACOS, re.M), strict=True)
    assert sorted(signs) == ['<=', '<=', '>'] and set(others) == {tries} and 4 <= int(tries) < 50
    page = ' '.join((ROOT / '.github' / 'SECURITY_SETUP.md').read_text(encoding='utf-8').split())
    assert f'asks for one again, {int(tries) - 1} times at most' in page


@on_linux
def test_a_late_mac_compares_with_main_as_it_was(actions, tmp_path):
    """Two tests want a checkout that is not behind main: on a commit that is hours old, they would fail."""
    repo = tmp_path / 'repo'

    def git(*args: str) -> str:
        return subprocess.run(['git', '-C', str(repo), '-c', 'user.name=test', '-c', 'user.email=test@example.org', *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    subprocess.run(['git', 'init', '-q', str(repo)], check=True)
    commits = []
    for name in ('tested', 'later'):
        git('commit', '-q', '--allow-empty', '-m', name)
        commits.append(git('rev-parse', 'HEAD'))
    # Main is further on than the commit under test; then it is where the commit under test began.
    for main, head, expected in ((1, 0, 0), (0, 1, 0), (1, 1, 1)):
        git('update-ref', 'refs/remotes/origin/main', commits[main])
        git('checkout', '-q', '--detach', commits[head])
        assert actions.run(step(MACOS, 'Compare with main as it was for this commit'), cwd=repo) == (0, '')
        assert git('rev-parse', 'origin/main') == commits[expected]


STOP, DISPATCH, CANCEL = 'Stop before GitHub gives up', 'workflows/mac-again.yml/dispatches', 'runs/77/cancel'
LINUX = {'labels': ['ubuntu-24.04'], 'status': 'completed', 'runner_name': 'GitHub Actions 1', 'created_at': '2026-12-29T19:00:00Z'}


def jobs(minutes: float, status: str = 'queued', runner: str | None = None) -> dict:
    """What GitHub says about the run while its job for the Mac is so many minutes old."""
    since = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    return {'jobs': [LINUX, {'labels': ['macos-15'], 'status': status, 'runner_name': runner, 'created_at': f'{since:%Y-%m-%dT%H:%M:%SZ}'}]}


@on_linux
@pytest.mark.parametrize('status', ['in_progress', 'completed'])
def test_once_a_mac_came_the_run_goes_on(actions, status):
    """However late it came, and whatever became of the job: what fails on a Mac fails the run."""
    actions.answers(**{'runs/77/jobs': [{'jobs': []}, jobs(1), None, jobs(13), jobs(14, status, 'GitHub Actions 2')]})
    assert actions.run(step(MACOS, STOP), BRANCH='main')[1].endswith('\nA Mac came.\n')
    assert len(actions.asked('GET')) == 5 and not actions.asked('POST')


@on_linux
@pytest.mark.parametrize('last', [jobs(14), jobs(15, 'completed', '')])
def test_without_a_mac_the_run_is_stopped_and_repeated(actions, last):
    for answers, times in ([{}], 1), ([None, {}], 2):
        actions.answers(**{'runs/77/jobs': [jobs(13), last], DISPATCH: answers, CANCEL: answers})
        code, out = actions.run(step(MACOS, STOP), BRANCH='main')
        assert code == 0 and '::warning title=No Mac yet::' in out and '(try 3)' in out and 'Nobody' not in out and 'cannot' not in out, out
        assert actions.asked('POST') == [f'POST {DISPATCH} ref=main inputs[run]=77'] * times + [f'POST {CANCEL}'] * times, out


@on_linux
def test_a_run_that_may_start_nothing_is_still_stopped(actions):
    """A pull request from a fork may do neither. Before mac-again.yml is on main, GitHub knows no such workflow."""
    actions.answers(**{'runs/77/jobs': [jobs(14)], CANCEL: [{}]})
    code, out = actions.run(step(MACOS, STOP), BRANCH='main')
    assert code == 0 and 'Nobody asks again' in out and 'cannot be stopped' not in out and actions.asked('POST')[-1] == f'POST {CANCEL}', out
    actions.answers(**{'runs/77/jobs': [jobs(14)]})
    code, out = actions.run(step(MACOS, STOP), BRANCH='main')
    assert code == 0 and 'Nobody asks again' in out and 'cannot be stopped' in out, out


REPEAT, RERUN = 'Repeat what was stopped', 'runs/77/rerun-failed-jobs'


def run(event: str = 'push', status: str = 'completed', **more: object) -> dict:
    return {'event': event, 'status': status, 'head_sha': 'abc', 'pull_requests': []} | more


@on_linux
def test_what_was_stopped_is_repeated_once_the_run_is_over(actions):
    actions.answers(**{'runs/77': [run(status='in_progress'), None, run()], RERUN: [None, None, {}]})
    code, out = actions.run(step(AGAIN, REPEAT), RUN='77')
    assert code == 0 and out.endswith('Asked again: https://github.com/owner/name/actions/runs/77\n'), out
    assert actions.asked('') == ['GET runs/77'] * 4 + [f'POST {RERUN}'] * 3


@on_linux
def test_what_github_refuses_for_good_is_said_and_makes_no_failed_check(actions):
    """This runs on main, so a failure here would mark main's newest commit as failed."""
    for refused in 'runs/77', RERUN:
        actions.answers(**{'runs/77': [run()], RERUN: [{}]} | {refused: [None]})
        code, out = actions.run(step(AGAIN, REPEAT), RUN='77')
        assert code != 0 and 'HTTP 403' in out and 'Asked again' not in out, out
    assert re.search(rf'- name: {REPEAT}\n(?: +#.*\n)* +continue-on-error: true\n +timeout-minutes: \d\n', AGAIN)


@on_linux
def test_a_pull_request_gets_a_mac_only_for_its_newest_commit_and_while_it_is_open(actions):
    """A repeat for an older commit would also stop the run for the newest one."""
    for pulls, again in ([{'head': {'sha': 'abc'}}], True), ([{'head': {'sha': 'newer'}}], False), ([], False):
        actions.answers(**{'runs/77': [run('pull_request', pull_requests=pulls)], RERUN: [{}]})
        code, out = actions.run(step(AGAIN, REPEAT), RUN='77')
        assert code == 0 and bool(actions.asked('POST')) == again == ('closed or has a newer commit' not in out), out


@on_linux
def test_it_takes_only_the_number_of_a_run(actions):
    for odd in ('', '77/../78', '77 78', '$(id)'):
        assert actions.run(step(AGAIN, REPEAT), RUN=odd) == (1, '::error::That is not the number of a run.\n'), odd
    assert not actions.asked('')
