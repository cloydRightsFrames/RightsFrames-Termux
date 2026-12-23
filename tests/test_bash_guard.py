"""Every bash script in the repository runs itself with bash when another shell starts it.

On Termux, sh is dash. A bash script started with sh stops at its first bash construct
with an error such as "Bad substitution" or "Illegal option -o pipefail", and a script
whose first bash construct comes late runs some of its commands before it stops. So
every bash script starts with the same POSIX guard. Under any other shell, the guard
runs the script again with bash, with the same arguments. When that is not possible
(the script was piped to the shell, there is no bash, or the bash found is not bash),
it says that the script needs bash and exits 1 before anything else runs.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

GUARD = [
    'if [ -z "${BASH_VERSION:-}" ]; then',
    '  rf_shebang=',
    '  if [ -f "$0" ] && [ -r "$0" ]; then IFS= read -r rf_shebang < "$0"; fi',
    '  case "$rf_shebang" in',
    "    '#!'*bash*)",
    '      if [ -z "${RF_BASH_REEXEC:-}" ] && command -v bash >/dev/null 2>&1; then',
    '        RF_BASH_REEXEC=1; export RF_BASH_REEXEC; exec bash -- "$0" "$@"',
    '      fi ;;',
    '  esac',
    "  printf '%s\\n' 'this script needs bash: run it with bash' >&2",
    '  exit 1',
    'fi',
]
NEEDS_BASH = 'this script needs bash: run it with bash\n'

# Shells that are not bash, as Termux, Debian, Alpine and macOS install them.
OTHER_SHELLS = [argv for argv in (['dash'], ['busybox', 'sh'], ['zsh'], ['mksh'], ['ksh'],
                                  ['yash'], ['posh']) if shutil.which(argv[0])]
DASH = shutil.which('dash')
BASH = shutil.which('bash')

runs_scripts = pytest.mark.skipif(
    sys.platform not in ('linux', 'android') or BASH is None or not OTHER_SHELLS,
    reason='needs Linux or Android with bash and another shell (dash, busybox, zsh, ...)')


def _bash_scripts() -> list[str] | None:
    """Every tracked file that bash runs, or None outside a git checkout."""
    try:
        out = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'], capture_output=True,
                             check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    scripts = []
    for name in out.decode('utf-8').split('\0'):
        path = ROOT / name
        if name and path.is_file() and not path.is_symlink():
            with path.open('rb') as handle:
                first = handle.readline()
            if first.startswith(b'#!') and b'bash' in first:
                scripts.append(name)
    return sorted(scripts)


def _env(home: Path, **extra: str) -> dict[str, str]:
    # No BASH_ENV, ENV or exported functions, and a UTF-8 locale as on Termux (yash
    # refuses to read the scripts' non-ASCII comments in the C locale).
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('RF_', 'BASH')) and k not in ('ENV', 'LC_ALL')}
    env.update(HOME=str(home), LC_ALL='C.UTF-8', **extra)
    return env


def _version(script: str) -> str:
    text = (ROOT / script).read_text(encoding='utf-8')
    return re.search(r'^readonly RF_[A-Z_]*VERSION="([0-9.]+)"$', text, re.M).group(1)


def test_the_node_scripts_name_termuxs_own_bash():
    """Android has no /usr/bin/env: it works only where termux-exec is loaded, so a command
    such as rf-backup would not start in a session without it."""
    for script in sorted((ROOT / 'termux').glob('*.sh')):
        first = script.read_text(encoding='utf-8').splitlines()[0]
        assert first == '#!/data/data/com.termux/files/usr/bin/bash', script.name


def test_every_bash_script_starts_with_the_guard():
    scripts = _bash_scripts()
    if scripts is None:
        pytest.skip('not a git checkout')
    assert {'termux/rf.sh', 'termux/rf-daily.sh', 'termux/rf-attest.sh', 'termux/rf-sync.sh',
            'termux/rf-pinnacle.sh', 'tools/verify_release_external.sh'} <= set(scripts)
    for name in scripts:
        lines = (ROOT / name).read_text(encoding='utf-8').splitlines()
        # Nothing but comments and blank lines may come before the guard: a shell that
        # is not bash runs each command as it reads it.
        first = next(i for i, line in enumerate(lines)
                     if i and line.strip() and not line.lstrip().startswith('#'))
        assert lines[first:first + len(GUARD)] == GUARD, name


@runs_scripts
@pytest.mark.parametrize('shell', OTHER_SHELLS, ids=' '.join)
@pytest.mark.parametrize('script', ['termux/rf.sh', 'termux/rf-daily.sh', 'termux/rf-attest.sh',
                                    'termux/rf-sync.sh'])
def test_another_shell_runs_the_script_with_bash(tmp_path, shell, script):
    result = subprocess.run([*shell, str(ROOT / script), '--version'], cwd=tmp_path,
                            env=_env(tmp_path), stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=60)
    name = Path(script).stem
    assert (result.returncode, result.stdout, result.stderr) == (
        0, f'{name} {_version(script)}\n', '')


@runs_scripts
@pytest.mark.parametrize('shell', OTHER_SHELLS, ids=' '.join)
def test_the_arguments_reach_bash_unchanged(tmp_path, shell):
    # A script in a directory with a space in its name, given arguments with spaces,
    # an empty one, a glob, a leading dash and a double dash.
    folder = tmp_path / 'my scripts'
    folder.mkdir()
    script = folder / 'show-args.sh'
    script.write_text('\n'.join(['#!/usr/bin/env bash', '# show the arguments', *GUARD,
                                 'printf "bash=%s " "${BASH_VERSION:+yes}"',
                                 'printf "[%s]" "$@"', 'echo']) + '\n', encoding='utf-8')
    args = ['a b', '', '*', '-x', '--', "it's"]
    result = subprocess.run([*shell, str(script), *args], cwd=tmp_path, env=_env(tmp_path),
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert (result.returncode, result.stdout, result.stderr) == (
        0, "bash=yes [a b][][*][-x][--][it's]\n", '')


@runs_scripts
@pytest.mark.parametrize('script', _bash_scripts() or [])
def test_without_bash_every_script_stops_before_running_anything(tmp_path, script):
    # RF_BASH_REEXEC is set by the guard when it has already handed the script to a bash
    # that turned out not to be bash; nothing may run before or after the message.
    home = tmp_path / 'home'
    home.mkdir()
    for shell in OTHER_SHELLS:
        result = subprocess.run([*shell, str(ROOT / script)], cwd=tmp_path,
                                env=_env(home, RF_BASH_REEXEC='1'), stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=60)
        assert (result.returncode, result.stdout, result.stderr) == (1, '', NEEDS_BASH), shell
    assert list(home.iterdir()) == []
    assert sorted(p.name for p in tmp_path.iterdir()) == ['home']


@runs_scripts
@pytest.mark.skipif(DASH is None, reason='needs dash')
def test_no_bash_on_path_says_so(tmp_path):
    empty = tmp_path / 'bin'
    empty.mkdir()
    result = subprocess.run([DASH, str(ROOT / 'termux' / 'rf-daily.sh'), '--version'],
                            cwd=tmp_path, env=_env(tmp_path, PATH=str(empty)),
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert (result.returncode, result.stdout, result.stderr) == (1, '', NEEDS_BASH)


@runs_scripts
@pytest.mark.skipif(DASH is None, reason='needs dash')
def test_a_bash_that_is_not_bash_cannot_make_it_loop(tmp_path):
    fake = tmp_path / 'bin'
    fake.mkdir()
    (fake / 'bash').write_text(f'#!{DASH}\nexec {DASH} "$@"\n', encoding='utf-8')
    (fake / 'bash').chmod(0o755)
    result = subprocess.run([DASH, str(ROOT / 'termux' / 'rf-daily.sh'), '--version'],
                            cwd=tmp_path, env=_env(tmp_path, PATH=str(fake)),
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert (result.returncode, result.stdout, result.stderr) == (1, '', NEEDS_BASH)


@runs_scripts
@pytest.mark.skipif(DASH is None, reason='needs dash')
def test_a_script_piped_to_a_shell_is_not_run_again(tmp_path):
    # Read from standard input, $0 is the shell itself, even as an absolute path to a
    # regular file: the guard must not hand the shell's own binary to bash.
    with (ROOT / 'termux' / 'rf-daily.sh').open('rb') as script:
        result = subprocess.run([DASH, '-s', '--', '--version'], stdin=script, cwd=tmp_path,
                                env=_env(tmp_path), capture_output=True, text=True, timeout=60)
    assert (result.returncode, result.stdout, result.stderr) == (1, '', NEEDS_BASH)
