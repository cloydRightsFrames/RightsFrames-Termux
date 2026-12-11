"""Guards for the reviewed gitleaks allowlist (.gitleaks.toml and .gitleaksignore)."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FINGERPRINT = re.compile(r'[0-9a-f]{40}:[^:\s]+:[a-z0-9-]+:[0-9]+')


def _entries():
    lines = (ROOT / '.gitleaksignore').read_text(encoding='ascii').splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith('#')]


def test_ignore_entries_are_exact_fingerprints():
    entries = _entries()
    assert entries, 'expected reviewed fingerprints'
    bad = [e for e in entries if not FINGERPRINT.fullmatch(e)]
    assert not bad, f'not commit:file:rule:line fingerprints: {bad}'
    assert len(entries) == len(set(entries)), 'duplicate fingerprints'


def test_ignore_file_has_review_header():
    text = (ROOT / '.gitleaksignore').read_text(encoding='ascii')
    assert 'checked by hand' in text
    assert 'must be rotated' in text


def test_config_keeps_default_rules_and_stays_scoped():
    tomllib = pytest.importorskip('tomllib')
    cfg = tomllib.loads((ROOT / '.gitleaks.toml').read_text(encoding='ascii'))
    assert cfg['extend']['useDefault'] is True
    assert 'disabledRules' not in cfg['extend']
    assert 'allowlist' not in cfg, 'a global [allowlist] would apply to every rule'
    assert 'rules' not in cfg
    for allow in cfg.get('allowlists', []):
        assert allow.get('targetRules') == ['generic-api-key']
        assert 'private-key' not in allow['targetRules']
        assert not allow.get('regexes') and not allow.get('commits') and not allow.get('stopwords')
        assert allow['paths'] == [r'^proofs/[0-9]{8}-[0-9]{8}\.json$']
