"""The tests that need a Mac (.github/workflows/macos.yml), and asking again for one (mac-again.yml).

GitHub has too few Macs, and a job that gets none ends as cancelled. That is no failure, and must not
look like one; but it must not look like a passed test either, and what fails on a Mac has to show.
The steps are run as they stand in the files, with a stand-in for gh that applies --jq with the real jq.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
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
    """Each job that asks for one can go without, and holds up whatever waits for it."""
    asking = {name: re.findall(r'\bmacos-[\w-]+', re.sub(r'#.*', '', text)) for name, text in WORKFLOWS.items()}
    assert {name: found for name, found in asking.items() if found} == {'macos.yml': ['macos-15']}
    assert re.search(r'^  mac:\n(?:    .*\n)*?    runs-on: macos-15\n(?:    .*\n)*?    continue-on-error: true\n', MACOS, re.M)


def test_the_two_workflows_use_the_same_image_of_termux():
    images = {name: set(re.findall(r'termux/termux-docker@sha256:[0-9a-f]{64}', text)) for name, text in WORKFLOWS.items()}
    assert images['macos.yml'] == images['validation.yml'] and len(images['macos.yml']) == 1


def test_it_stops_asking_some_time():
    """GitHub repeats a run fifty times at most, and the page for the maintainer says when it ends here."""
    tries = int(re.search(r'^  mac:\n(?:    .*\n)*?    if: \$\{\{ !cancelled\(\) && github\.run_attempt <= (\d+) \}\}$', MACOS, re.M)[1])
    assert 4 <= tries < 50
    assert f'asks for one again, {tries - 1} times at most' in (ROOT / '.github' / 'SECURITY_SETUP.md').read_text(encoding='utf-8')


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


WITHOUT = {'id': 5, 'labels': ['macos-15'], 'status': 'completed', 'conclusion': 'cancelled', 'runner_name': '', 'steps': []}
WITH = WITHOUT | {'conclusion': 'failure', 'runner_name': 'GitHub Actions 2', 'steps': [{}]}
OTHERS = [{'id': 4, 'labels': ['ubuntu-24.04'], 'status': 'completed', 'conclusion': 'success', 'runner_name': 'GitHub Actions 1', 'steps': [{}]},
          {'id': 6, 'labels': ['ubuntu-24.04'], 'status': 'completed', 'conclusion': 'skipped', 'runner_name': None, 'steps': []}]
RESULT, DISPATCH = 'Passed, failed, or no Mac', 'workflows/mac-again.yml/dispatches'


@on_linux
@pytest.mark.parametrize('mac, says', [({'MAC': 'success', 'PASSED': 'yes'}, 'Everything passed on a Mac.\n'),
                                       ({'MAC': 'skipped', 'PASSED': ''}, '::warning title=Not tested on a Mac::')])
def test_it_says_that_all_passed_or_that_no_mac_ever_came(actions, mac, says):
    code, out = actions.run(step(MACOS, RESULT), BRANCH='main', **mac)
    assert code == 0 and out.startswith(says) and not actions.asked(''), out


# GitHub hands on a failed job as a success, because the job may fail (continue-on-error).
@on_linux
@pytest.mark.parametrize('mac', ['success', 'cancelled', 'failure'])
def test_a_failure_on_a_mac_fails_the_run(actions, mac):
    """Also when the machine was lost, or stopped at the time limit: a job that had one has its name."""
    for job in (WITH, WITH | {'conclusion': 'cancelled', 'steps': []}):
        actions.answers(**{'runs/77/jobs': [None, {'jobs': [*OTHERS, job]}], DISPATCH: [{}]})
        code, out = actions.run(step(MACOS, RESULT), BRANCH='main', MAC=mac, PASSED='')
        assert code == 1 and '::error title=Failed on a Mac::' in out and not actions.asked('POST'), out


@on_linux
@pytest.mark.parametrize('mac', ['success', 'cancelled', 'failure'])
def test_without_a_mac_it_fails_nothing_and_asks_again(actions, mac):
    jobs = {'runs/77/jobs': [{'jobs': [*OTHERS, WITHOUT]}]}
    for answers, times in ([{}], 1), ([None, {}], 2):
        actions.answers(**jobs, **{DISPATCH: answers})
        code, out = actions.run(step(MACOS, RESULT), BRANCH='main', MAC=mac, PASSED='')
        assert code == 0 and out.startswith('::warning title=No Mac yet::') and '(try 3)' in out and 'passed' not in out, out
        assert actions.asked('POST') == [f'POST {DISPATCH} ref=main inputs[run]=77'] * times and 'not be asked' not in out, out
    # A pull request from a fork may not start anything here.
    actions.answers(**jobs)
    code, out = actions.run(step(MACOS, RESULT), BRANCH='main', MAC=mac, PASSED='')
    assert code == 0 and 'It could not be asked again from here' in out, out


REPEAT = 'Repeat the job that got no Mac'


def run(event: str = 'push', status: str = 'completed', **more: object) -> dict:
    return {'event': event, 'status': status, 'head_sha': 'abc', 'pull_requests': []} | more


@on_linux
def test_the_job_that_got_no_mac_is_asked_for_again(actions):
    actions.answers(**{'runs/77': [run(status='in_progress'), None, run()], 'runs/77/jobs': [None, {'jobs': [*OTHERS, WITHOUT]}],
                       'jobs/5/rerun': [None, None, {}]})
    code, out = actions.run(step(AGAIN, REPEAT), RUN='77')
    assert code == 0 and out.endswith('Asked again: https://github.com/owner/name/actions/runs/77\n'), out
    assert actions.asked('POST') == ['POST jobs/5/rerun'] * 3


@on_linux
def test_what_github_refuses_for_good_is_said_and_makes_no_failed_check(actions):
    """This runs on main, so a failure here would mark main's newest commit as failed."""
    for refused in 'runs/77', 'runs/77/jobs', 'jobs/5/rerun':
        actions.answers(**{'runs/77': [run()], 'runs/77/jobs': [{'jobs': [WITHOUT]}], 'jobs/5/rerun': [{}]} | {refused: [None]})
        code, out = actions.run(step(AGAIN, REPEAT), RUN='77')
        assert code != 0 and 'HTTP 403' in out and 'Asked again' not in out, out
    assert re.search(rf'- name: {REPEAT}\n(?: +#.*\n)* +continue-on-error: true\n', AGAIN)


@on_linux
@pytest.mark.parametrize('job', [WITH, {'runner_name': 'GitHub Actions 2'}, {'steps': [{}]}, {'conclusion': 'success'},
                                 {'conclusion': 'skipped', 'runner_name': None}, {'labels': ['ubuntu-24.04']}])
def test_a_job_that_had_a_mac_is_not_repeated(actions, job):
    actions.answers(**{'runs/77': [run()], 'runs/77/jobs': [{'jobs': [*OTHERS, WITHOUT | job]}], 'jobs/5/rerun': [{}]})
    code, out = actions.run(step(AGAIN, REPEAT), RUN='77')
    assert code == 0 and out == 'No job of this run is without a Mac.\n' and not actions.asked('POST'), out


@on_linux
def test_a_pull_request_gets_a_mac_only_for_its_newest_commit_and_while_it_is_open(actions):
    """A repeat for an older commit would also stop the run for the newest one."""
    for pulls, again in ([{'head': {'sha': 'abc'}}], True), ([{'head': {'sha': 'newer'}}], False), ([], False):
        actions.answers(**{'runs/77': [run('pull_request', pull_requests=pulls)], 'runs/77/jobs': [{'jobs': [WITHOUT]}], 'jobs/5/rerun': [{}]})
        code, out = actions.run(step(AGAIN, REPEAT), RUN='77')
        assert code == 0 and bool(actions.asked('POST')) == again == ('closed or has a newer commit' not in out), out


@on_linux
def test_it_takes_only_the_number_of_a_run(actions):
    for odd in ('', '77/../78', '77 78', '$(id)'):
        assert actions.run(step(AGAIN, REPEAT), RUN=odd) == (1, '::error::That is not the number of a run.\n'), odd
    assert not actions.asked('')
