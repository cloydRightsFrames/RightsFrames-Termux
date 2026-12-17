"""The tests never run with a live node's own settings or commands (tests/conftest.py)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from conftest import node_free_path, node_settings  # noqa: E402


def test_the_node_passphrase_and_modes_never_reach_a_test():
    for name in ('RF_KEY_PASSPHRASE', 'RF_KEY_PASSPHRASE_FILE', 'RF_REQUIRE_SEALED_KEYS', 'RF_DATA_DIR'):
        assert name not in os.environ, name
    env = {'RF_KEY_PASSPHRASE_FILE': '/x', 'RF_REQUIRE_SEALED_KEYS': '1', 'RF_SLOW_TESTS': '1',
           'RF_SIGNATURE_SUITE': 'v5', 'RF_TEST_SDCARD': '/s', 'HOME': '/h'}
    assert node_settings(env) == ['RF_KEY_PASSPHRASE_FILE', 'RF_REQUIRE_SEALED_KEYS']


def test_a_node_s_own_commands_are_hidden_from_the_tests(tmp_path):
    mine = tmp_path / 'home-bin'
    mine.mkdir()
    for name in ('rf', 'rfn', 'tailscale', 'git-helper'):
        (mine / name).write_text('#!/bin/sh\n')
    plain = tmp_path / 'plain'
    plain.mkdir()
    path = node_free_path(os.pathsep.join([str(mine), str(plain)]))
    first, second = path.split(os.pathsep)
    assert second == str(plain)  # a folder without node commands is kept as it is
    assert sorted(os.listdir(first)) == ['git-helper']
