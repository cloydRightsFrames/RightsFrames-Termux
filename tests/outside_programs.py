"""Programs of other projects that the tests run RightsFrames against.

Most tests check this project's code with this project's code. The tests that import this
module (tests/test_outside_*.py) put real programs of others in its place. The ones written
in Go are fixed to a version and a hash in tests/outside; build them once, then run:

    go build -C tests/outside -mod=readonly -o "$HOME/rf-outside/" tool ./crosscheck ./order ./unseal
    RF_OUTSIDE_DIR=$HOME/rf-outside python -m pytest tests/test_outside_*.py

The API fuzzer goes into an environment of its own, from .github/scripts/requirements-schemathesis.txt,
with a link to its program `schemathesis` in the same folder.

A test whose program is missing is skipped, unless RF_REQUIRE_OUTSIDE=1 says that all of
them must be there, as in the "Outside programs" job on GitHub.
"""
from __future__ import annotations

import multiprocessing
import os
import runpy
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

BASH = shutil.which('bash')
FOLDER = os.environ.get('RF_OUTSIDE_DIR', '')
REQUIRED = os.environ.get('RF_REQUIRE_OUTSIDE') == '1'
# Debian and Termux keep sshd and its helpers out of a user's PATH.
MORE_FOLDERS = ('/usr/sbin', '/usr/lib/openssh', '/usr/libexec/openssh')


def find(name: str) -> str | None:
    """Where the program `name` is: in RF_OUTSIDE_DIR, in PATH, or in the system's own folders."""
    return shutil.which(name, path=os.pathsep.join(
        folder for folder in (FOLDER, os.environ.get('PATH', ''), *MORE_FOLDERS) if folder))


def needs(*names: str) -> pytest.MarkDecorator:
    """Skip a test, or a whole module, that needs these programs where one is missing."""
    missing = [name for name in names if find(name) is None]
    if BASH is None:
        missing.append('bash')
    if missing and REQUIRED:
        raise RuntimeError(f'RF_REQUIRE_OUTSIDE=1 but {", ".join(missing)} cannot be found (tests/outside_programs.py)')
    return pytest.mark.skipif(bool(missing), reason=f'needs {", ".join(missing)} (tests/outside_programs.py)')


def openssl() -> str | None:
    """An OpenSSL that knows the post-quantum signatures: 3.5 or newer."""
    name = find('openssl')
    said = run(name, 'version').stdout.split() if name else ['', '0']
    return name if said[0] == 'OpenSSL' and tuple(map(int, said[1].split('.')[:2])) >= (3, 5) else None


def needs_openssl() -> pytest.MarkDecorator:
    missing = openssl() is None
    if missing and REQUIRED:
        raise RuntimeError('RF_REQUIRE_OUTSIDE=1 but there is no OpenSSL 3.5 or newer (tests/outside_programs.py)')
    return pytest.mark.skipif(missing, reason='needs OpenSSL 3.5 or newer (tests/outside_programs.py)')


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def answers(port: int) -> Callable[[], bool]:
    """Whether something listens on this port of 127.0.0.1."""
    def ask() -> bool:
        with socket.socket() as probe:
            probe.settimeout(1)
            return probe.connect_ex(('127.0.0.1', port)) == 0
    return ask


def run(name: str, *args: object, code: int | None = 0, **kwargs) -> subprocess.CompletedProcess:
    """Run an outside program to its end; `code` is the exit code it must have (None: any)."""
    done = subprocess.run([find(name) or name, *map(str, args)], capture_output=True, text=True,
                          timeout=kwargs.pop('timeout', 120), check=False, **kwargs)
    assert code is None or done.returncode == code, f'{name}: exit {done.returncode}\n{done.stdout}{done.stderr}'
    return done


def _become(module: str, env: dict[str, str], log: str) -> None:
    os.environ.clear()
    os.environ.update(env)
    with open(log, 'ab') as out:
        for descriptor in (1, 2):
            os.dup2(out.fileno(), descriptor)
    sys.argv = [module]
    runpy.run_module(module, run_name='__main__')


def program(module: str, env: dict[str, str], log: Path) -> multiprocessing.process.BaseProcess:
    """This project's own program (python -m MODULE) as a process that a test can kill()."""
    return multiprocessing.get_context('spawn').Process(target=_become, args=(module, env, str(log)))


@contextmanager
def serving(name: str, *args: object, log: Path, ready: Callable[[], bool],
            env: dict[str, str] | None = None) -> Iterator[None]:
    """Run an outside server for the time of a with block.

    A shell starts it and stops it when the pipe to that shell closes: at the end of the
    block, and also when the test run itself is killed.
    """
    end, hold = os.pipe()

    def serve() -> None:
        with open(log, 'wb') as out:
            subprocess.run([BASH, '-c', '"$@" & trap "kill $! 2>/dev/null; wait" EXIT; read -r _', 'serve',
                            find(name) or name, *map(str, args)],
                           stdin=end, stdout=out, stderr=subprocess.STDOUT, env=env, check=False)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 30
        while not ready():
            assert time.monotonic() < deadline, f'{name} does not answer:\n{log.read_text(errors="replace")}'
            time.sleep(0.05)
        yield
    finally:
        os.close(hold)
        thread.join(30)
        os.close(end)
    assert not thread.is_alive(), f'{name} did not stop'
