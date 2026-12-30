"""A pytest plugin: every bundle that a test gives to the verifier is also checked by hand.

    python -m pytest -p by_hand tests/test_key_rotation.py

The tests of the verifier build many bundles, honest ones and forged ones, some of them signed
with keys that a thief really has. With this plugin, tools/check_by_hand.sh gets each of them
too, with the same anchors as pins. It uses only unzip, jq and OpenSSL, and both have to come to
the same verdict. tests/test_outside_by_hand.py runs it.
"""
from __future__ import annotations

import functools
import json
import re
import subprocess
import types
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'tools' / 'check_by_hand.sh'
# The verifier's reasons to refuse a bundle that the script, as it says at its top, does not look
# for: other parts of the bundle, the form of a text beyond its hash, limits, pins of keys. Two
# more come from tests that take something away from the verifier alone: ML-DSA, or its clock.
ONLY_THE_VERIFIER = re.compile(
    r'manifest|bundle schema|archive|member|merkle root|checkpoint|witness|disclosure'
    r'|payload not canonical|payload too large|entry_type'
    r'|pinned key|key pin|--require|after pinned anchor coverage|build lacks|by this computer.s clock')
COUNT = {'accepted': 0, 'refused': 0, 'left to the verifier': 0}


def check(bundle: object, *pins: str) -> subprocess.CompletedProcess:
    return subprocess.run(['bash', str(SCRIPT), str(bundle), *pins], capture_output=True, text=True,
                          timeout=300, check=False)


def newest(bundle: object) -> str | None:
    """The newest anchor of a bundle as SEQ:HASH: what somebody would write down who trusts it."""
    try:
        with zipfile.ZipFile(str(bundle)) as archive:
            anchor = json.loads(archive.read('anchors.jsonl').splitlines()[-1])
        # Ledgers from before the first release had anchors without a key id; the script knows no such.
        pin = f'{anchor["seq"]}:{anchor["anchor_hash"]}' if 'key_id' in anchor else ''
    except (OSError, zipfile.BadZipFile, KeyError, IndexError, TypeError, ValueError):
        return None
    return pin if re.fullmatch(r'[1-9][0-9]*:[0-9a-f]{64}', pin) else None


def by_both(verify_bundle):
    @functools.wraps(verify_bundle)
    def verify(path, *args, **kwargs):
        report = error = None
        try:
            report = verify_bundle(path, *args, **kwargs)
        except Exception as exc:
            error = exc
        pins = [f'{seq}:{pin}' for seq, pin in kwargs.get('pin_anchors') or ()] or [newest(path)]
        if pins[0] is None or ONLY_THE_VERIFIER.search(str(error)):
            COUNT['left to the verifier'] += 1
        else:
            done = check(path, *pins)
            if 'does not lie in the future' in done.stderr and 'now' in kwargs:
                COUNT['left to the verifier'] += 1  # the test moved the verifier's clock on
                return report
            passed = done.stdout.endswith('CHECKED_BY_HAND=PASSED\n')
            COUNT['accepted' if passed else 'refused'] += 1
            assert passed == (done.returncode == 0) == (error is None), \
                f'the verifier: {error or "VERIFIED"}\nby hand: {done.stdout}{done.stderr}'
        if error is not None:
            raise error
        return report
    return verify


def pytest_collection_modifyitems(items) -> None:
    for module in {item.module for item in items}:
        for value in list(vars(module).values()):
            if isinstance(value, types.ModuleType) and hasattr(value, 'verify_bundle') \
                    and not hasattr(value.verify_bundle, '__wrapped__'):
                value.verify_bundle = by_both(value.verify_bundle)


def pytest_terminal_summary(terminalreporter) -> None:
    terminalreporter.write_line('BY_HAND ' + json.dumps(COUNT))
