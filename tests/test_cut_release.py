"""scripts/cut_release.sh from the checks to the published release, and the text that the release gets.

GitHub is played by a bare repository for git, and by a stand-in for gh that answers from a file,
applying --jq with the real jq.
"""
from __future__ import annotations

import itertools
import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPO, TAG = 'cloydRightsFrames/RightsFrames-Termux', 'v9.9.9'
NAME = f'RightsFrames-Termux-{TAG}'
pytestmark = pytest.mark.skipif(os.name == 'nt' or not all(map(shutil.which, ('bash', 'git', 'jq', 'tar'))),
                                reason='needs a POSIX shell with git, jq and tar')

GH = '''#!{python}
"""Each kind of question has a list of answers in github.json: one per question, and the last one stays."""
import json, os, pathlib, subprocess, sys
world, args = pathlib.Path(os.environ['WORLD']), sys.argv[1:]
option = lambda name: args[args.index(name) + 1] if name in args else None
github = json.loads((world / 'github.json').read_text())
tagged = subprocess.run(['git', 'rev-parse', '--quiet', '--verify', 'refs/tags/{tag}'], cwd=world / 'github.git', capture_output=True).returncode == 0
if args[:2] == ['release', 'create']:
    notes = option('--notes-file')
    (world / 'created.json').write_text(json.dumps([args, notes and pathlib.Path(notes).read_text()]))
    sys.exit()
assert args[0] == 'api', args
path = next(arg for arg in args[1:] if arg.startswith('repos/'))
path = path.removeprefix('repos/{repo}/').split('?')[0]
if path == 'releases/tags/{tag}': kind = 'release'
elif path == 'git/ref/tags/{tag}': kind = 'ref'
elif path == 'actions/workflows/provenance-gate.yml/runs': kind = 'gate'
elif path == 'actions/runs': kind = 'runs'
elif path == 'actions/workflows/macos.yml/runs': kind = 'macs'
elif path.startswith('actions/runs/') and path.endswith('/jobs'): kind = 'jobs ' + path.split('/')[2]
elif path.startswith('actions/jobs/'): kind = 'job ' + path.rsplit('/', 1)[1]
elif path.endswith('/annotations'): kind = 'notes ' + path.split('/')[1]
elif path.endswith('/rerun-failed-jobs'): kind = 'again ' + path.split('/')[2]
elif path.endswith('/check-runs'): kind = 'checks'
else: kind = 'commit'
(world / 'asked').open('a').write(kind + '\\n')
answers = github.get(kind) or [None]
answer = answers.pop(0) if len(answers) > 1 else answers[0]
(world / 'github.json').write_text(json.dumps(github))
if answer is None or (kind == 'release' and not tagged):
    if '--include' in args: print('HTTP/2.0 404 Not Found')
    sys.exit('gh: Not Found (HTTP 404)')
if option('-X') == 'POST': sys.exit()
sys.exit(subprocess.run(['jq', '-r', option('--jq')], input=json.dumps(answer), text=True).returncode)
'''
# The check that a buyer makes has its own tests (tests/test_release_check.py).
BUYER = '''
echo "$1" >> "$WORLD/buyer"
[ "$(wc -l < "$WORLD/buyer")" -ge "$(cat "$WORLD/works_from" 2>/dev/null || echo 1)" ]
'''


def check(name: str, result: str | None = 'success', number: int = 1, run: int = 7) -> dict:
    return {'id': number, 'name': name, 'status': 'completed' if result else 'in_progress', 'conclusion': result,
            'details_url': f'https://github.com/{REPO}/actions/runs/{run}/job/{number}'}


def checks(*runs: dict) -> dict:
    return {'check_runs': list(runs)}


GREEN = checks(check('Core verification'), check('Report', 'skipped', 2), check('CodeQL', 'neutral', 3))
DONE = {'workflow_runs': [{'id': 7, 'name': 'verify', 'status': 'completed'}]}
# What "actions/runs/8/jobs" says about a run of macos.yml that got no Mac, and about one that did.
NO_MAC = {'jobs': [{'labels': ['ubuntu-24.04'], 'runner_name': 'GitHub Actions 5', 'run_id': 8}, {'labels': ['macos-15'], 'runner_name': '', 'run_id': 8}]}
A_MAC = {'jobs': [NO_MAC['jobs'][0], NO_MAC['jobs'][1] | {'runner_name': 'GitHub Actions 6'}]}
OUT_OF_TIME = [{'message': 'The job has exceeded the maximum execution time of 20m0s'}, {'message': 'The operation was canceled.'}]


class World:
    """GitHub, and a checkout of main on a phone, ready to be released."""

    def __init__(self, tmp: Path):
        self.tmp, self.github, self.phone, tools = tmp, tmp / 'github.git', tmp / 'phone', tmp / 'bin'
        tools.mkdir()
        (tools / 'gh').write_text(GH.format(python=sys.executable, tag=TAG, repo=REPO))
        (tools / 'gh').chmod(0o700)
        self.env = {name: value for name, value in os.environ.items() if not name.startswith(('GIT_', 'GH_', 'RF_', 'GITHUB_'))}
        self.env |= {'WORLD': str(tmp), 'PATH': f'{tools}:{os.environ["PATH"]}', 'RF_RELEASE_POLL': '0', 'RF_RELEASE_LOOKS': '6',
                     'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_AUTHOR_NAME': 'x',
                     'GIT_AUTHOR_EMAIL': 'x@example.org', 'GIT_COMMITTER_NAME': 'x', 'GIT_COMMITTER_EMAIL': 'x@example.org'}
        for path in (self.github, self.phone):
            path.mkdir()
        self.git('init', '-q', '--bare', '-b', 'main', at=self.github)
        self.git('init', '-q', '-b', 'main')
        for name, text in {'CHANGELOG.md': f'# Changelog\n\n## {TAG}\n', f'docs/releases/{TAG}.md': 'What is new.\n',
                           'tools/verify_release_external.sh': BUYER,
                           'core/rf_version.py': f"VERSION = '{TAG[1:]}'\n",
                           'scripts/cut_release.sh': (ROOT / 'scripts' / 'cut_release.sh').read_text(encoding='utf-8')}.items():
            (self.phone / name).parent.mkdir(parents=True, exist_ok=True)
            (self.phone / name).write_text(text, encoding='utf-8')
        self.commit('ready')
        self.git('remote', 'add', 'origin', str(self.github))
        self.git('push', '-q', 'origin', 'main')
        self.answers(runs=[DONE], macs=[{'workflow_runs': []}], checks=[GREEN], commit=[{'sha': 'x'}], gate=[{'workflow_runs': []}], ref=[{'object': {'type': 'tag'}}],
                     release=[None, {'assets': [{}] * 2}, {'assets': [{}] * 4}])

    def answers(self, **kinds: list) -> None:
        path = self.tmp / 'github.json'
        known = json.loads(path.read_text()) if path.exists() else {}
        path.write_text(json.dumps(known | kinds))

    def git(self, *args: str, at: Path | None = None) -> str:
        return subprocess.run(['git', *args], cwd=at or self.phone, env=self.env, text=True, capture_output=True, check=True).stdout.strip()

    def commit(self, message: str) -> str:
        self.git('add', '-A')
        self.git('commit', '-q', '--allow-empty', '-m', message)
        return self.git('rev-parse', 'HEAD')

    def on_github(self) -> dict[str, str]:
        rows = self.git('for-each-ref', '--format=%(refname) %(objecttype) %(objectname) %(*objectname)', at=self.github)
        return {name: rest for name, rest in (row.split(' ', 1) for row in rows.splitlines())}

    def buyer(self) -> list[str]:
        path = self.tmp / 'buyer'
        return path.read_text().split() if path.exists() else []

    def cut(self, tag: str = TAG, **env: str) -> tuple[int, str]:
        done = subprocess.run(['bash', 'scripts/cut_release.sh', tag], cwd=self.phone, env=self.env | env, text=True, timeout=120,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        return done.returncode, done.stdout

    def stops(self, reason: str, **env: str) -> str:
        """It stops for this reason, and no tag gets to GitHub."""
        code, out = self.cut(**env)
        assert code == 1 and f'NOT DONE: {reason}' in out and list(self.on_github()) == ['refs/heads/main'] and not self.buyer(), out
        return out


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def test_one_command_checks_tags_waits_and_checks_the_release(world):
    head = world.git('rev-parse', 'HEAD')
    code, out = world.cut()
    assert code == 0, out
    assert out.endswith(f'DONE: {TAG} is published and checked: https://github.com/{REPO}/releases/tag/{TAG}\n')
    assert 'all 3 checks on' in out and 'Mac' not in out
    refs = world.on_github()
    assert refs['refs/heads/main'].split()[1] == head and len(refs) == 2
    kind, _, target = refs[f'refs/tags/{TAG}'].split()
    assert (kind, target) == ('tag', head)
    assert world.git('tag', '-l', '--format=%(contents:subject)', TAG) == f'RightsFrames {TAG}'
    assert (world.tmp / 'asked').read_text().split().count('release') == 3 and world.buyer() == [TAG]


def test_it_waits_for_checks_that_are_not_done(world):
    """Also for a workflow of which no job is to be seen yet, and through an answer that got lost."""
    world.answers(checks=[checks(), checks(check('Core verification', None)), None, GREEN],
                  runs=[{'workflow_runs': [{'id': 7, 'name': 'verify', 'status': 'queued'}]}] * 4 + [DONE])
    code, out = world.cut()
    assert code == 0 and "waiting for GitHub's checks (0 of 0 not done)" in out, out
    assert (world.tmp / 'asked').read_text().split().count('runs') == 5

    world.answers(checks=[checks(check('Core verification'), check('test', None, 2))])
    world.git('tag', '-d', TAG)
    world.git('push', '-q', 'origin', f':refs/tags/{TAG}')
    (world.tmp / 'buyer').unlink()
    world.stops('GitHub has not finished its checks')


@pytest.mark.parametrize('result', ['failure', 'timed_out', 'action_required', 'cancelled'])
def test_a_failed_check_stops_it(world, result):
    world.answers(checks=[checks(check('Core verification'), check('test (ubuntu-24.04)', result, 2), check('Other', None, 3))])
    assert world.stops('not every check').endswith(f'nothing was tagged:\n  test (ubuntu-24.04): {result}\n')


MAC, WAIT = 'Suite and evidence on a Mac', 'Wait for a Mac'


def mac_run(status: str, attempt: int) -> dict:
    return {'workflow_runs': [{'id': 8, 'name': 'macOS', 'status': status, 'run_attempt': attempt}]}


@pytest.mark.parametrize('attempt', [1, 2])
def test_a_run_that_was_stopped_for_want_of_a_mac_is_no_failure(world, attempt):
    """What else was stopped with it is none either. But what failed in it is one, and so is a job that had a Mac."""
    stopped = [check('Core verification'), check(MAC, 'cancelled', 2, 8), check(WAIT, 'cancelled', 3, 8)]
    world.answers(checks=[checks(*stopped)], macs=[mac_run('completed', attempt)], **{'jobs 8': [A_MAC]})
    assert f'{MAC}: cancelled' in world.stops('not every check')
    world.answers(checks=[checks(*stopped, check('Evidence for the Mac', 'failure', 4, 8))], **{'jobs 8': [NO_MAC]})
    assert world.stops('not every check').endswith('nothing was tagged:\n  Evidence for the Mac: failure\n')
    world.answers(checks=[checks(*stopped, check('Termux', 'cancelled', 5))])
    assert world.stops('not every check').endswith('nothing was tagged:\n  Termux: cancelled\n')
    world.answers(checks=[checks(*stopped)])
    code, out = world.cut()
    assert code == 0 and 'all 1 checks on' in out and 'not waited for: the tests on a Mac, because GitHub has none to give\n' in out, out


def test_a_release_waits_for_the_first_try_to_get_a_mac_and_not_for_the_later_ones(world):
    """macos.yml goes on asking for hours. A Mac that did come is waited for, whichever try it was."""
    going, other = mac_run('in_progress', 1), {'id': 9, 'name': 'Fuzz', 'status': 'queued'}
    world.answers(checks=[checks(check('Core verification'), check(MAC, None, 2, 8), check(WAIT, None, 3, 8))], runs=[going],
                  macs=[going], **{'jobs 8': [NO_MAC]})
    assert '(2 of 3 not done)' in world.stops('GitHub has not finished its checks')
    second = mac_run('in_progress', 2)
    world.answers(runs=[second], macs=[second], **{'jobs 8': [A_MAC]})
    world.stops('GitHub has not finished its checks')
    world.answers(runs=[{'workflow_runs': [*second['workflow_runs'], other]}], **{'jobs 8': [NO_MAC]})
    world.stops('GitHub has not finished its checks')
    world.answers(runs=[second], macs=[None, second], **{'jobs 8': [None, NO_MAC]})
    code, out = world.cut()
    assert code == 0 and 'all 1 checks on' in out and 'not waited for: the tests on a Mac, because GitHub has none to give\n' in out, out


def test_jobs_that_ran_out_of_time_get_one_more_try(world):
    """GitHub gives it only when the whole workflow is over, and goes on showing the old result for a moment."""
    going = {'workflow_runs': [{'id': 7, 'name': 'verify', 'status': 'in_progress'}]}
    late = checks(check('Core verification'), check('Termux', 'cancelled', 2), check('Suite', 'cancelled', 3))
    world.answers(checks=[late] * 3 + [checks(check('Core verification'), check('Termux', None, 4), check('Suite', None, 5)), GREEN],
                  runs=[going, DONE, DONE, going, DONE], **{'again 7': [{}]},
                  **{f'job {number}': [{'run_id': 7, 'run_attempt': 1}] for number in (2, 3)}, **{f'notes {number}': [OUT_OF_TIME] for number in (2, 3)})
    code, out = world.cut()
    assert code == 0 and [out.count(f'GitHub stopped "{name}" at its time limit, so it gets one more try\n') for name in ('Termux', 'Suite')] == [1, 1], out
    asked = (world.tmp / 'asked').read_text().splitlines()
    assert asked.count('again 7') == 1 and asked[:asked.index('again 7')].count('runs') == 2 and asked.count('checks') == 5, asked


@pytest.mark.parametrize('what', ['its second try ran out of time too', 'GitHub refuses', 'somebody stopped it', 'another check failed'])
def test_nothing_else_gets_one_more_try(world, what):
    failed = what == 'another check failed'
    world.answers(checks=[checks(check('Termux', 'cancelled', 2), check('Core verification', 'failure' if failed else 'success'))],
                  **{'job 2': [{'run_id': 7, 'run_attempt': 2 if 'second' in what else 1}],
                     'notes 2': [OUT_OF_TIME[1:] if 'somebody' in what else OUT_OF_TIME], 'again 7': [None if 'refuses' in what else {}]})
    out = world.stops('not every check')
    assert '\n  Termux: cancelled' in out and ('\n  Core verification: failure' in out) == failed and 'one more try' not in out, out
    assert ('again 7' in (world.tmp / 'asked').read_text().splitlines()) == ('refuses' in what)


def test_what_is_not_ready_is_named(world):
    (world.phone / 'CHANGELOG.md').write_text('x')
    assert ' M CHANGELOG.md\n' in world.stops('these files are edited here')
    world.git('checkout', '-q', '--', '.')
    (world.phone / 'my notes.txt').write_text('a file that git does not know cannot get into a release')
    world.git('switch', '-q', '-c', 'other')
    world.stops('check out main first')
    world.git('switch', '-q', 'main')
    ready = world.git('rev-parse', 'HEAD')
    world.commit('not pushed')
    world.stops('main differs from origin/main')
    world.git('reset', '-q', '--hard', ready)
    world.answers(commit=[None])
    world.stops('gh cannot read the repository')
    world.answers(commit=[{'sha': 'x'}])
    for name, text in {f'docs/releases/{TAG}.md': '', 'CHANGELOG.md': '# Changelog\n\n## Unreleased\n',
                       'core/rf_version.py': "VERSION = '0.0.1'\n"}.items():
        (world.phone / name).write_text(text)
        world.commit(f'without {name}')
        world.git('push', '-q', 'origin', 'main')
        world.stops(name)
        world.git('reset', '-q', '--hard', ready)
        world.git('push', '-q', '-f', 'origin', 'main')
    world.git('remote', 'set-url', 'origin', str(world.tmp / 'nowhere'))
    world.stops('GitHub cannot be reached')
    assert world.cut('9.9.9') == (1, 'NOT DONE: usage: bash scripts/cut_release.sh vMAJOR.MINOR.PATCH\n')


def test_the_same_command_goes_on_where_it_stopped(world):
    """The tag was made and did not get out; it got out and the wait broke off, and main has moved on since."""
    refuse = world.github / 'hooks' / 'pre-receive'
    refuse.parent.mkdir(exist_ok=True)
    refuse.write_text(f'#!{shutil.which("sh")}\nexit 1\n')
    refuse.chmod(0o700)
    world.stops('the tag did not get to GitHub')
    refuse.unlink()
    made = world.git('rev-parse', f'refs/tags/{TAG}')
    world.answers(release=[None])
    code, out = world.cut()
    assert code == 1 and 'NOT DONE: the release is not there yet' in out, out
    assert world.on_github()[f'refs/tags/{TAG}'].split()[1] == made
    world.answers(commit=[None])  # gh is signed out by now: it says so at once, and does not wait
    code, out = world.cut()
    assert code == 1 and out.endswith('\nNOT DONE: gh cannot read the repository (gh auth login signs it in)\n'), out
    world.answers(commit=[{'sha': 'x'}])
    (world.phone / 'new').write_text('x')
    world.answers(release=[{'assets': [{}] * 4}], checks=[checks(check('test', 'failure'))])
    code, out = world.cut()
    assert code == 0 and 'the tag is on GitHub already' in out and world.on_github()[f'refs/tags/{TAG}'].split()[1] == made, out


def test_a_tag_on_another_commit_is_not_used(world):
    world.git('tag', '-a', TAG, '-m', 'too early')
    world.commit('one more')
    world.git('push', '-q', 'origin', 'main')
    world.stops(f'tag {TAG} is on another commit here')


def test_a_tag_that_github_would_not_publish_is_not_used(world):
    """With such a tag on GitHub, the same command would wait for a release that never comes."""
    world.git('tag', TAG)
    world.stops(f'tag {TAG} is not annotated here')
    world.git('tag', '-d', TAG)
    assert world.cut()[0] == 0


def test_a_tag_that_cannot_be_signed_is_not_made(world):
    world.git('config', 'user.signingkey', 'nobody')
    world.git('config', 'gpg.program', 'false')
    code, _ = world.cut()
    assert code != 0 and list(world.on_github()) == ['refs/heads/main'] and not world.git('tag')


def test_a_release_that_github_could_not_publish_is_named(world):
    world.answers(release=[None], gate=[{'workflow_runs': []}, {'workflow_runs': [{'id': 11, 'status': 'in_progress', 'conclusion': None}]},
                                        {'workflow_runs': [{'id': 11, 'status': 'completed', 'conclusion': 'failure'}]}])
    code, out = world.cut()
    assert code == 1 and f'NOT DONE: GitHub did not publish it: https://github.com/{REPO}/actions/runs/11\n' in out, out
    assert 'gh run rerun 11 --failed' in out and not world.buyer()


@pytest.mark.parametrize('works_from', [3, 4])
def test_a_release_that_fails_the_check_of_a_buyer_is_not_done(world, works_from):
    (world.tmp / 'works_from').write_text(str(works_from))
    code, out = world.cut()
    assert world.buyer() == [TAG] * 3
    assert (code, 'DONE: v9.9.9 is published and checked' in out, 'is published, but the check above failed' in out) == (
        (0, True, False) if works_from == 3 else (1, False, True)), out


def publishing_step() -> str:
    """The step of the workflow that publishes, as GitHub runs it."""
    text = (ROOT / '.github' / 'workflows' / 'provenance-gate.yml').read_text(encoding='utf-8')
    lines = text.split('- name: Publish release\n', 1)[1].split('run: |\n', 1)[1].splitlines()
    return textwrap.dedent('\n'.join(itertools.takewhile(lambda line: not line or line.startswith(' ' * 10), lines)))


@pytest.mark.parametrize('prepared', [True, False])
def test_the_text_of_the_release_is_the_one_in_its_archive(world, prepared):
    job = world.tmp / 'job'
    (job / 'dist').mkdir(parents=True)
    if not prepared:
        (world.phone / 'docs' / 'releases' / f'{TAG}.md').unlink()
        world.commit('no text')
    world.git('archive', '--format=tar.gz', f'--prefix={NAME}/', '-o', str(job / 'dist' / f'{NAME}.tar.gz'), 'HEAD')
    world.answers(release=[None])
    env = world.env | {'GITHUB_REF_NAME': TAG, 'GITHUB_REPOSITORY': REPO, 'RUNNER_TEMP': str(world.tmp), 'GH_TOKEN': 'x'}
    done = subprocess.run(['bash', '-c', publishing_step()], cwd=job, env=env, text=True, timeout=60, check=False,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert done.returncode == 0, done.stdout
    args, text = json.loads((world.tmp / 'created.json').read_text())
    assert args[2:4] == [TAG, '--verify-tag'] and args[-4:] == [f'dist/{NAME}.tar.gz', 'dist/SHA256SUMS', 'dist/release-manifest.json',
                                                                f'sbom/{NAME}.cdx.json']
    assert (text, '--generate-notes' in args) == (('What is new.\n', False) if prepared else (None, True))
