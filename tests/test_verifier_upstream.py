"""verifier/ is an exact copy of a release of rightsframes-verify, its home.

The independent verifier is developed and released at
https://github.com/cloydRightsFrames/rightsframes-verify; verifier/UPSTREAM.json names the
release copied here and the SHA-256 of each of its files. A change to one of them belongs in
that repository first. Then copy the new release's files from its rightsframes_verify/
directory into verifier/, its version and hashes into UPSTREAM.json, and its version into the
README's install command, in one pull request. verifier/evidence_verifier.py is not part of
the release: it is RightsFrames' own front end to core/evidence.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / 'verifier'
UPSTREAM = json.loads((VERIFIER / 'UPSTREAM.json').read_text(encoding='utf-8'))
RIGHTSFRAMES_ONLY = {'evidence_verifier.py', 'LICENSE', 'UPSTREAM.json'}


def test_every_released_file_is_the_released_bytes():
    for name, digest in UPSTREAM['sha256'].items():
        assert hashlib.sha256((VERIFIER / name).read_bytes()).hexdigest() == digest, (
            f'verifier/{name} differs from rightsframes-verify {UPSTREAM["version"]}: change it in '
            f'{UPSTREAM["repository"]} first, then copy the release here')


def test_nothing_else_in_verifier_escapes_the_record():
    present = {path.name for path in VERIFIER.iterdir() if path.is_file()}
    assert present - RIGHTSFRAMES_ONLY == set(UPSTREAM['sha256']), present ^ set(UPSTREAM['sha256'])


def test_the_readme_installs_the_release_that_is_copied_here():
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    assert re.findall(r'rightsframes-verify@v(\d[\w.]*)', readme) == [UPSTREAM['version']]
