"""tools/rf_agent_acceptance.py, the agent gate's end-to-end check, as its page says to run it."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools' / 'rf_agent_acceptance.py'


def test_the_gate_holds_over_http_and_its_receipt_verifies(tmp_path):
    env = {name: value for name, value in os.environ.items() if name != 'PYTHONPATH'}
    done = subprocess.run([sys.executable, str(TOOL), '--report', str(tmp_path / 'report')], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=240, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    [path] = (tmp_path / 'report').iterdir()
    report = json.loads(path.read_text(encoding='utf-8'))
    assert report['status'] == 'FULL_HTTP_PASS'
    assert report['tests'] == {
        'http_startup': 'PASS', 'unauthenticated_write': 'DENIED', 'authorized_atomic_ledger_write': 'PASS',
        'nonce_replay': 'DENIED', 'event_substitution': 'DENIED', 'administrative_revocation': 'ENFORCED',
        'multi_request_single_use': 'PASS', 'policy_change': 'DENIED', 'real_ledger_integrity': 'PASS',
        'signed_anchor': 'rf.anchor.v6', 'independent_receipt_verification': 'PASS', 'tampered_receipt': 'DENIED'}
