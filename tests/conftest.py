"""Shared test setup.

A node without post-quantum keys now creates signature suite v6 keys (Ed25519 +
ML-DSA-87 + SLH-DSA-SHA2-256s), and an SLH-DSA signature takes about a second in pure
Python. Most tests were written for suite v5 (Ed25519 + ML-DSA-65) and test behaviour
that does not depend on the suite, so they run with RF_SIGNATURE_SUITE=v5. Tests of
suite v6 mark themselves with @pytest.mark.suite_v6 and run with the default.
"""
from __future__ import annotations

import os
import shutil
import signal
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

SUITE_VARIABLE = 'RF_SIGNATURE_SUITE'
# Settings that steer the test run itself, not the code under test.
TEST_CONTROLS = frozenset({SUITE_VARIABLE, 'RF_SLOW_TESTS', 'RF_REQUIRE_SOFTHSM', 'RF_ACVP_DIR',
                           'RF_REQUIRE_OUTSIDE', 'RF_OUTSIDE_DIR'})


def node_settings(environ: dict[str, str]) -> list[str]:
    """The node's own RF_* settings in an environment: its key passphrase, sealed-key
    mode, data directory, signers and the like."""
    return sorted(k for k in environ if k.startswith('RF_') and k not in TEST_CONTROLS
                  and not k.startswith('RF_TEST_'))


# Commands a node installs for itself. The tests bring stand-ins for them, and a node's own
# (its rf launcher, rfn, a running tailscale) must not answer in their place.
NODE_COMMANDS = frozenset({'rf', 'rfn', 'rf-node', 'rf-all', 'rf-sync', 'rf-attest', 'rf-daily', 'rf-backup',
                           'tailscale', 'tailscaled'})
_MIRRORS: dict[str, str] = {}


def node_free_path(path: str) -> str:
    """PATH with each folder that holds a node command replaced by a mirror of it without
    those commands; on a machine with none of them (CI), PATH unchanged."""
    out = []
    for folder in (p for p in path.split(os.pathsep) if p):
        try:
            names = os.listdir(folder)
        except OSError:
            out.append(folder)
            continue
        if NODE_COMMANDS.isdisjoint(names):
            out.append(folder)
            continue
        if folder not in _MIRRORS:
            mirror = Path(tempfile.mkdtemp(prefix='rf-test-path-'))
            for name in names:
                if name not in NODE_COMMANDS:
                    (mirror / name).symlink_to(os.path.join(folder, name))
            _MIRRORS[folder] = str(mirror)
        out.append(_MIRRORS[folder])
    return os.pathsep.join(out)


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line('markers', 'suite_v6: run with the default signature suite (v6), '
                                       'not RF_SIGNATURE_SUITE=v5')
    # Run on a live node (rf oversight run -- python -m pytest), the tests would otherwise
    # inherit its settings: its real key passphrase, which a failing test's traceback then
    # prints, and modes such as RF_REQUIRE_SEALED_KEYS that the tests do not expect.
    # Each test sets what it needs itself.
    for name in node_settings(dict(os.environ)):
        del os.environ[name]
    # Module-scoped fixtures are set up before the function-scoped fixture below runs.
    os.environ[SUITE_VARIABLE] = 'v5'
    # Started in the background (`&` in a script, nohup), this process ignores Ctrl-C and a
    # hang-up, and so would every program that a test starts. A handler is not inherited.
    for number in (getattr(signal, name, None) for name in ('SIGINT', 'SIGHUP')):
        if number is not None and signal.getsignal(number) is signal.SIG_IGN:
            signal.signal(number, lambda *_: None)


def pytest_unconfigure(config: pytest.Config) -> None:
    for mirror in _MIRRORS.values():
        shutil.rmtree(mirror, ignore_errors=True)


@pytest.fixture(autouse=True)
def _no_node_settings() -> None:
    # Nor does a test inherit such settings from an earlier test: a tool's main() run
    # in-process sets RF_DATA_DIR in os.environ for the rest of the run (rf_rotate_keys does).
    for name in node_settings(dict(os.environ)):
        del os.environ[name]


@pytest.fixture(autouse=True)
def _signature_suite(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if request.node.get_closest_marker('suite_v6') is None:
        monkeypatch.setenv(SUITE_VARIABLE, 'v5')
    else:
        monkeypatch.delenv(SUITE_VARIABLE, raising=False)


@pytest.fixture(autouse=True)
def _no_check_outlives_its_test(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The API checks the ledger in a thread of its own. If a test ended before it, the thread would
    go on in the paths of the next one, and make half of a key there."""
    yield  # over before monkeypatch puts the paths back
    if (api := sys.modules.get('core.rf_api_v1')) is not None:
        with api.CHECKER._changed:
            assert api.CHECKER._changed.wait_for(lambda: api.CHECKER._running is None, timeout=60)
