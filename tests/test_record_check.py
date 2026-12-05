"""The steps of the daily record check (.github/scripts/record-check.sh).

A stand-in `gh` answers from JSON files, applying --jq with the real jq, and a stand-in
Python records the arguments the buyer check would get. The buyer check itself is
tested in tests/test_rf_buyer_check.py.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / '.github' / 'scripts' / 'record-check.sh'
WORKFLOW = ROOT / '.github' / 'workflows' / 'record-check.yml'
TOOL = ROOT / 'tools' / 'rf_buyer_check.py'
TIP = 'af2fdaa5a298ed08dc58810ba6f0cd0098902e25'
BASH = shutil.which('bash')
pytestmark = pytest.mark.skipif(
    sys.platform != 'linux' or not all(shutil.which(tool) for tool in ('bash', 'jq', 'unzip', 'git')),
    reason="the record check runs on GitHub's Ubuntu runners (Linux, bash, jq, unzip, git)")

FAKE_GH = r'''#!/usr/bin/env bash
# gh api PATH [--jq EXPR], answered from $FAKE_API/NAME.json; a missing file is an API error.
path="$2"
echo "$path" >>"$FAKE_API/calls.log"
case "$path" in
  */actions/workflows/record-check.yml/runs*) name=runs ;;
  */actions/runs/1111/artifacts) name=artifacts ;;
  */actions/artifacts/2222/zip) exec cat "$FAKE_API/report.zip" ;;
  */rules/branches/*) name=rules ;;
  *) echo "gh: unexpected $path" >&2; exit 1 ;;
esac
if [[ ! -f $FAKE_API/$name.json ]]; then echo 'gh: HTTP 502: Bad Gateway' >&2; exit 1; fi
if [[ ${3:-} == --jq ]]; then exec jq -r "$4" "$FAKE_API/$name.json"; fi
exec cat "$FAKE_API/$name.json"
'''

# The real Python for the script's own helper (python -), a recorder for the check.
FAKE_PYTHON = r'''#!/usr/bin/env bash
if [[ ${1:-} == - ]]; then exec "$REAL_PYTHON" "$@"; fi
printf '%s\n' "$@" >"$FAKE_API/check-args.txt"
echo 'RightsFrames record check (stand-in)'
exit "${FAKE_CHECK_EXIT:-0}"
'''


class Actions:
    """A GitHub Actions job's environment, a checkout, and a stand-in for GitHub's API."""

    def __init__(self, tmp: Path):
        self.api, self.temp, self.repo = tmp / 'api', tmp / 'runner-temp', tmp / 'checkout'
        for directory in (self.api, self.temp, tmp / 'bin'):
            directory.mkdir()
        for name, text in (('gh', FAKE_GH), ('python-stand-in', FAKE_PYTHON)):
            path = tmp / 'bin' / name
            path.write_text(text)
            path.chmod(0o755)
        self.output, self.summary = tmp / 'github-output', tmp / 'step-summary'
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(('GITHUB_', 'GH_', 'RF_', 'GIT_'))}
        self.env.update(
            PATH=f'{tmp / "bin"}{os.pathsep}{os.environ["PATH"]}', FAKE_API=str(self.api),
            REAL_PYTHON=sys.executable, PYTHON=str(tmp / 'bin' / 'python-stand-in'),
            GITHUB_REPOSITORY='owner/repo', GITHUB_OUTPUT=str(self.output),
            GITHUB_STEP_SUMMARY=str(self.summary), RUNNER_TEMP=str(self.temp), DEFAULT_BRANCH='main',
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
        subprocess.run(['git', 'init', '-q', str(self.repo)], env=self.env, check=True)
        subprocess.run(['git', '-C', str(self.repo), 'remote', 'add', 'origin', 'https://github.com/owner/repo'],
                       env=self.env, check=True)
        self.answer('runs', {'total_count': 1, 'workflow_runs': [{'id': 1111, 'conclusion': 'success'}]})
        self.answer('artifacts', {'total_count': 2, 'artifacts': [
            {'id': 7, 'name': 'something-else', 'expired': False},
            {'id': 2222, 'name': 'rf-record-check', 'expired': False}]})
        self.answer('rules', [{'type': 'deletion'}, {'type': 'non_fast_forward'}, {'type': 'required_signatures'}])
        self.last_report({'tip': TIP, 'repository': 'https://github.com/owner/repo', 'branch': 'rf-node-pins'})

    def answer(self, name: str, value) -> None:
        (self.api / f'{name}.json').write_text(json.dumps(value))

    def last_report(self, report, name: str = 'rf-buyer-report.json') -> None:
        with zipfile.ZipFile(self.api / 'report.zip', 'w') as archive:
            archive.writestr(name, report if isinstance(report, str) else json.dumps(report))
            archive.writestr('summary.txt', 'VERIFIED\n')

    def run(self, step: str, **env: str) -> subprocess.CompletedProcess:
        proc = subprocess.run([BASH, str(SCRIPT), step], cwd=self.repo, env={**self.env, **env},
                              capture_output=True, text=True, timeout=120)
        proc.out = proc.stdout + proc.stderr
        return proc

    def outputs(self) -> str:
        return self.output.read_text() if self.output.exists() else ''

    def calls(self) -> list[str]:
        log = self.api / 'calls.log'
        return log.read_text().splitlines() if log.exists() else []

    def check_args(self) -> list[str]:
        return (self.api / 'check-args.txt').read_text().splitlines()


@pytest.fixture
def actions(tmp_path) -> Actions:
    return Actions(tmp_path)


# --------------------------------------------------------------- last-tip ---
def test_the_commit_the_last_successful_run_verified_is_passed_on(actions):
    proc = actions.run('last-tip')
    assert proc.returncode == 0, proc.out
    assert actions.outputs() == f'tip={TIP}\n'
    assert f'Run 1111 verified rf-node-pins at {TIP}' in proc.out
    assert actions.calls() == [
        'repos/owner/repo/actions/workflows/record-check.yml/runs?branch=main&status=success&per_page=1',
        'repos/owner/repo/actions/runs/1111/artifacts', 'repos/owner/repo/actions/artifacts/2222/zip']


def test_a_first_run_checks_the_whole_history(actions):
    actions.answer('runs', {'total_count': 0, 'workflow_runs': []})
    proc = actions.run('last-tip')
    assert proc.returncode == 0, proc.out
    assert actions.outputs() == ''
    assert 'No earlier successful run' in proc.out


def test_an_expired_report_is_a_warning(actions):
    actions.answer('artifacts', {'artifacts': [{'id': 2222, 'name': 'rf-record-check', 'expired': True}]})
    proc = actions.run('last-tip')
    assert proc.returncode == 0, proc.out
    assert actions.outputs() == ''
    assert '::warning::The report of run 1111 has expired' in proc.out


@pytest.mark.parametrize('repository, branch', [
    ('https://github.com/Owner/Repo.git', 'rf-node-pins'),
    ('https://github.com/owner/repo/', 'rf-node-pins'),
])
def test_github_names_match_without_case_or_a_git_suffix(actions, repository, branch):
    actions.last_report({'tip': TIP, 'repository': repository, 'branch': branch})
    proc = actions.run('last-tip')
    assert proc.returncode == 0, proc.out
    assert actions.outputs() == f'tip={TIP}\n'


@pytest.mark.parametrize('repository, branch', [
    ('https://github.com/someone/else', 'rf-node-pins'),
    ('https://github.com/owner/repo-copy', 'rf-node-pins'),
    ('https://github.com/owner/repo', 'another-branch'),
])
def test_a_report_about_another_record_is_not_used(actions, repository, branch):
    actions.last_report({'tip': TIP, 'repository': repository, 'branch': branch})
    proc = actions.run('last-tip')
    assert proc.returncode == 0, proc.out
    assert actions.outputs() == ''
    assert '::warning::Run 1111 checked another record' in proc.out


@pytest.mark.parametrize('report, name', [
    ({'repository': 'https://github.com/owner/repo', 'branch': 'rf-node-pins'}, 'rf-buyer-report.json'),
    ({'tip': 'af2fdaa', 'repository': 'https://github.com/owner/repo', 'branch': 'rf-node-pins'},
     'rf-buyer-report.json'),
    ({'tip': TIP.upper(), 'repository': 'https://github.com/owner/repo', 'branch': 'rf-node-pins'},
     'rf-buyer-report.json'),
    ('{"tip": ', 'rf-buyer-report.json'),
    ({'tip': TIP}, 'another-name.json'),
])
def test_an_unreadable_last_report_fails_the_run(actions, report, name):
    """Checking without --since would quietly make this run the next one's reference."""
    actions.last_report(report, name)
    proc = actions.run('last-tip')
    assert proc.returncode != 0, proc.out
    assert actions.outputs() == ''


@pytest.mark.parametrize('missing', ['runs', 'artifacts'])
def test_a_github_api_error_fails_the_run(actions, missing):
    (actions.api / f'{missing}.json').unlink()
    proc = actions.run('last-tip')
    assert proc.returncode != 0, proc.out
    assert actions.outputs() == ''
    assert 'HTTP 502' in proc.out


# ------------------------------------------------------------------ check ---
def test_the_check_gets_since_the_age_limit_and_the_witnesses(actions):
    proc = actions.run('check', SINCE=TIP, WITNESS_KEYS='w1+aaaa+AAAA= w2+bbbb+BBBB=\n\n  w3+cccc+CCCC=\n',
                       WITNESS_QUORUM='2')
    assert proc.returncode == 0, proc.out
    args = actions.check_args()
    assert Path(args[0]).resolve() == TOOL
    assert args[1:] == [
        '--repo', str(actions.repo.resolve()), '--remote', 'origin', '--branch', 'rf-node-pins', '--skip-demo',
        '--max-age-hours', '30', '--out-dir', 'rf-record-check', '--since', TIP,
        '--witness', 'w1+aaaa+AAAA=', '--witness', 'w2+bbbb+BBBB=', '--witness', 'w3+cccc+CCCC=',
        '--witness-quorum', '2', '--known-kit-replacements', 'none']
    assert (actions.repo / 'rf-record-check' / 'summary.txt').read_text() == 'RightsFrames record check (stand-in)\n'
    summary = actions.summary.read_text()
    assert '### Published record of owner/repo' in summary and 'RightsFrames record check (stand-in)' in summary


def test_a_first_check_without_witnesses_gets_neither(actions):
    proc = actions.run('check', MAX_AGE_HOURS='12')
    assert proc.returncode == 0, proc.out
    args = actions.check_args()
    assert '--since' not in args and '--witness' not in args and '--witness-quorum' not in args
    assert args[args.index('--max-age-hours') + 1] == '12'


def test_the_check_fails_on_any_kit_replacement_the_owner_did_not_name(actions):
    """By default no lost-kit replacement is expected: one made with stolen keys fails the run."""
    proc = actions.run('check')
    assert proc.returncode == 0, proc.out
    args = actions.check_args()
    assert args[args.index('--known-kit-replacements') + 1] == 'none'
    proc = actions.run('check', KIT_REPLACEMENTS='120,131')
    assert proc.returncode == 0, proc.out
    args = actions.check_args()
    assert args[args.index('--known-kit-replacements') + 1] == '120,131'


def test_a_failed_check_fails_the_step(actions):
    proc = actions.run('check', FAKE_CHECK_EXIT='1')
    assert proc.returncode == 1, proc.out
    assert 'RightsFrames record check (stand-in)' in actions.summary.read_text()


def test_another_repositorys_record_is_fetched_from_github(actions):
    for _ in range(2):  # the second run reuses the remote
        proc = actions.run('check', RECORD_REPOSITORY='node-owner/RightsFrames-Termux')
        assert proc.returncode == 0, proc.out
        args = actions.check_args()
        assert args[args.index('--remote') + 1] == 'record'
    url = subprocess.run(['git', '-C', str(actions.repo), 'remote', 'get-url', 'record'], env=actions.env,
                         capture_output=True, text=True, check=True).stdout.strip()
    assert url == 'https://github.com/node-owner/RightsFrames-Termux.git'


@pytest.mark.parametrize('step', ['last-tip', 'check', 'branch-rules'])
@pytest.mark.parametrize('variable, value, message', [
    ('RECORD_REPOSITORY', 'owner/repo/../other', 'RECORD_REPOSITORY must be owner/name'),
    ('RECORD_REPOSITORY', 'owner/repo;id', 'RECORD_REPOSITORY must be owner/name'),
    ('RECORD_REPOSITORY', 'just-a-name', 'RECORD_REPOSITORY must be owner/name'),
    ('BRANCH', '../main', 'BRANCH is not a branch name GitHub allows'),
    ('BRANCH', 'rf-node-pins?x=1', 'BRANCH is not a branch name GitHub allows'),
])
def test_names_github_does_not_allow_never_reach_the_api(actions, step, variable, value, message):
    proc = actions.run(step, **{variable: value})
    assert proc.returncode == 1, proc.out
    assert f'::error::{message}' in proc.out
    assert actions.calls() == []
    assert not (actions.api / 'check-args.txt').exists()


# ----------------------------------------------------------- branch-rules ---
def test_the_branch_rules_pass_while_github_refuses_rewrites(actions):
    proc = actions.run('branch-rules')
    assert proc.returncode == 0, proc.out
    assert 'Rules GitHub enforces on rf-node-pins of owner/repo: deletion non_fast_forward required_signatures' in proc.out
    assert actions.calls() == ['repos/owner/repo/rules/branches/rf-node-pins']


@pytest.mark.parametrize('rules, missing', [
    ([{'type': 'deletion'}], 'non_fast_forward'),
    ([{'type': 'non_fast_forward'}, {'type': 'pull_request'}], 'deletion'),
    ([], 'deletion'),
])
def test_a_removed_branch_rule_fails(actions, rules, missing):
    actions.answer('rules', rules)
    proc = actions.run('branch-rules')
    assert proc.returncode == 1, proc.out
    assert f'::error::GitHub no longer enforces the {missing} rule on rf-node-pins' in proc.out


def test_the_rules_of_the_watched_repository_are_read(actions):
    proc = actions.run('branch-rules', RECORD_REPOSITORY='node-owner/RightsFrames-Termux')
    assert proc.returncode == 0, proc.out
    assert actions.calls() == ['repos/node-owner/RightsFrames-Termux/rules/branches/rf-node-pins']


def test_an_unknown_step_is_a_usage_error(actions):
    assert actions.run('everything').returncode == 2


# --------------------------------------------------------------- workflow ---
def test_the_workflow_runs_every_step_and_the_check_knows_every_option():
    text = WORKFLOW.read_text()
    for step in ('last-tip', 'check', 'branch-rules'):
        assert f'run: bash .github/scripts/record-check.sh {step}\n' in text
    assert 'SINCE: ${{ steps.last.outputs.tip }}' in text and 'id: last' in text
    assert 'KIT_REPLACEMENTS: ${{ vars.RF_KIT_REPLACEMENTS }}' in text
    assert re.search(r"^\s+- cron: '\d+ \d+ \* \* \*'$", text, re.MULTILINE)
    assert 'secrets.' not in text, 'the check needs no secret'
    assert re.search(r'^permissions:\n  contents: read\n', text, re.MULTILINE)
    assert 'name: rf-record-check\n' in text and 'readonly ARTIFACT="rf-record-check"' in SCRIPT.read_text()
    usage = subprocess.run([sys.executable, str(TOOL), '--help'], capture_output=True, text=True, check=True).stdout
    options = set(re.findall(r'(?<![\w-])(--[a-z][a-z-]*)', SCRIPT.read_text())) - {'--jq', '--show-toplevel'}
    assert {'--since', '--skip-demo', '--max-age-hours', '--witness', '--witness-quorum',
            '--known-kit-replacements'} <= options
    for option in options:
        assert option in usage, f'record-check.sh passes {option}, which rf_buyer_check.py does not take'
