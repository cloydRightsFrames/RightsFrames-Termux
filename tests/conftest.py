"""Shared test setup.

A node without post-quantum keys now creates signature suite v6 keys (Ed25519 +
ML-DSA-87 + SLH-DSA-SHA2-256s), and an SLH-DSA signature takes about a second in pure
Python. Most tests were written for suite v5 (Ed25519 + ML-DSA-65) and test behaviour
that does not depend on the suite, so they run with RF_SIGNATURE_SUITE=v5. Tests of
suite v6 mark themselves with @pytest.mark.suite_v6 and run with the default.
"""
from __future__ import annotations

import os

import pytest

SUITE_VARIABLE = 'RF_SIGNATURE_SUITE'


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line('markers', 'suite_v6: run with the default signature suite (v6), '
                                       'not RF_SIGNATURE_SUITE=v5')
    # Module-scoped fixtures are set up before the function-scoped fixture below runs.
    os.environ[SUITE_VARIABLE] = 'v5'


@pytest.fixture(autouse=True)
def _signature_suite(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if request.node.get_closest_marker('suite_v6') is None:
        monkeypatch.setenv(SUITE_VARIABLE, 'v5')
    else:
        monkeypatch.delenv(SUITE_VARIABLE, raising=False)
