"""The per-file license split stays complete, unambiguous and in agreement everywhere.

REUSE.toml decides each file's license (the last matching table applies). These tests
check that every tracked file is covered, that the MIT tables name only files that
exist, that the license texts are the official ones, and that SPDX headers, LICENSE
and LICENSING.md agree with REUSE.toml.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from importlib import metadata
from pathlib import Path

import pytest

tomllib = pytest.importorskip('tomllib')

ROOT = Path(__file__).resolve().parents[1]
# SHA-256 of the official FSL-1.1-ALv2 template (fsl.software, identical to the SPDX
# license-list text), with its "Copyright ${year} ${licensor name}" notice.
FSL_TEMPLATE_SHA256 = '36b6082235c0a2105174927fc57cc6ae9c41f45a08af2bdcaee18a8dace56177'
FSL_NOTICE = 'Copyright 2026 Charlie Loyd'
MIT_FIRST_LINES = ['MIT License', '', 'Copyright (c) 2026 Charlie Loyd', '']
# REUSE ignores license files and the license directory itself.
IGNORED = re.compile(r'^(LICENSES/|(.*/)?(LICENSE|LICENCE|COPYING)(\..*)?$|REUSE\.toml$)')
SPDX_LINE = re.compile(r'SPDX-License-Identifier:\s*(\S+)')
# MIT files that are copied out and run on their own: each must name its license.
MUST_CARRY_HEADER = ('verifier/rf_verify.py', 'verifier/rf_timestamp.py', 'verifier/rf_witness.py',
                     'verifier/rf_slhdsa.py', 'verifier/evidence_verifier.py', 'tools/rf_buyer_check.py',
                     'tools/rf-buyer-check.ps1', 'tools/verify_release_external.sh', 'tools/check_by_hand.sh')


def _glob(pattern: str) -> re.Pattern[str]:
    """REUSE.toml path globbing: `*` stops at `/`, `**` does not, `\\*` is a literal star."""
    out, i = '', 0
    while i < len(pattern):
        if pattern.startswith('\\*', i):
            out, i = out + re.escape('*'), i + 2
        elif pattern.startswith('**', i):
            out, i = out + '.*', i + 2
        elif pattern[i] == '*':
            out, i = out + '[^/]*', i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out + r'\Z')


def _tables() -> list[dict]:
    data = tomllib.loads((ROOT / 'REUSE.toml').read_text(encoding='utf-8'))
    assert data['version'] == 1
    tables = data['annotations']
    for table in tables:
        paths = table['path']
        table['_paths'] = [paths] if isinstance(paths, str) else list(paths)
        table['_globs'] = [_glob(p) for p in table['_paths']]
    return tables


def _files() -> list[str]:
    try:
        out = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '--cached', '--others',
                              '--exclude-standard', '-z'], capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip('not a git checkout')
    return [f for f in out.decode('utf-8').split('\0')
            if f and not IGNORED.match(f) and (ROOT / f).is_file()]


def _resolve(tables: list[dict], path: str) -> str | None:
    found = None
    for table in tables:
        if any(g.match(path) for g in table['_globs']):
            found = table['SPDX-License-Identifier']
    return found


def _licenses() -> dict[str, str]:
    tables = _tables()
    return {f: _resolve(tables, f) for f in _files()}


def test_the_glob_rules_match_the_reuse_specification():
    assert _glob('verifier/**').match('verifier/sub/x.py')
    assert _glob('tests/*.py').match('tests/a.py')
    assert not _glob('tests/*.py').match('tests/data/a.py')
    assert not _glob('tools/rf_buyer_check.py').match('tools/rf_buyer_check.pyc')
    assert _glob('a\\*b').match('a*b') and not _glob('a\\*b').match('axb')


def test_every_tracked_file_has_exactly_one_known_license():
    licenses = _licenses()
    assert len(licenses) > 100
    missing = sorted(f for f, lic in licenses.items() if lic is None)
    assert not missing, f'not covered by REUSE.toml: {missing}'
    assert set(licenses.values()) == {'MIT', 'FSL-1.1-ALv2'}
    for table in _tables():
        assert table['precedence'] == 'override'
        assert table['SPDX-FileCopyrightText'] == '2026 Charlie Loyd'


def test_the_mit_scope_is_the_verifier_side_and_nothing_stale():
    licenses = _licenses()
    mit = {f for f, lic in licenses.items() if lic == 'MIT'}
    assert {f for f in licenses if f.startswith('verifier/')} <= mit
    assert {'tools/rf_buyer_check.py', 'tools/rf-buyer-check.ps1',
            'tools/verify_release_external.sh', 'docs/EVIDENCE-BUNDLE-SPEC.md'} <= mit
    for prefix in ('core/', 'termux/', 'enterprise/', 'cli/', '.github/'):
        assert not any(f.startswith(prefix) for f in mit), prefix
    for file in ('README.md', 'tools/rf_demo.py', 'tools/rf_pin_anchor.py', 'fuzz/fuzz_merkle.py'):
        assert licenses[file] == 'FSL-1.1-ALv2', file
    files = list(licenses)
    for table in _tables()[1:]:
        for pattern, glob in zip(table['_paths'], table['_globs']):
            assert any(glob.match(f) for f in files), f'REUSE.toml names nothing: {pattern}'


def test_the_license_texts_are_the_official_ones():
    fsl = (ROOT / 'LICENSES' / 'FSL-1.1-ALv2.txt').read_text(encoding='utf-8')
    assert fsl.count(FSL_NOTICE) == 1
    template = fsl.replace(FSL_NOTICE, 'Copyright ${year} ${licensor name}')
    assert hashlib.sha256(template.encode('utf-8')).hexdigest() == FSL_TEMPLATE_SHA256
    assert (ROOT / 'core' / 'LICENSE').read_text(encoding='utf-8') == fsl
    assert (ROOT / 'LICENSE').read_text(encoding='utf-8').endswith('\n\n' + fsl)
    mit = (ROOT / 'LICENSES' / 'MIT.txt').read_text(encoding='utf-8')
    assert mit.splitlines()[:4] == MIT_FIRST_LINES
    assert 'Permission is hereby granted, free of charge' in mit
    assert (ROOT / 'verifier' / 'LICENSE').read_text(encoding='utf-8') == mit
    used = set(_licenses().values())
    assert {p.stem for p in (ROOT / 'LICENSES').iterdir()} == used


def test_spdx_headers_agree_with_reuse_toml():
    licenses = _licenses()
    for file, lic in licenses.items():
        try:
            head = (ROOT / file).read_text(encoding='utf-8').splitlines()[:6]
        except (UnicodeDecodeError, OSError):
            continue
        for line in head:
            match = SPDX_LINE.search(line)
            if match:
                assert match.group(1) == lic, f'{file}: header says {match.group(1)}, REUSE.toml {lic}'
    for file in MUST_CARRY_HEADER:
        head = (ROOT / file).read_text(encoding='utf-8').splitlines()[:4]
        assert '# SPDX-License-Identifier: MIT' in head, file
        assert '# SPDX-FileCopyrightText: 2026 Charlie Loyd' in head, file


def test_license_and_licensing_md_name_the_mit_scope_reuse_toml_defines():
    license_text = (ROOT / 'LICENSE').read_text(encoding='utf-8')
    licensing = (ROOT / 'LICENSING.md').read_text(encoding='utf-8')
    for pattern in _tables()[1]['_paths']:
        if pattern.startswith(('tests/', 'fuzz/')):
            continue
        name = pattern.removesuffix('**')
        assert name in license_text, f'LICENSE does not name {name}'
        assert name in licensing, f'LICENSING.md does not name {name}'
    for text in (license_text, licensing):
        assert 'v0.4.0' in text and 'MIT License' in text


def test_the_notices_list_every_locked_package_with_the_license_it_declares():
    """Whatever a dependency update brings, THIRD-PARTY-NOTICES.md has to say so."""
    def name(text):
        return re.sub(r'[-_.]+', '-', text).lower()

    notices = (ROOT / 'THIRD-PARTY-NOTICES.md').read_text(encoding='utf-8')
    listed = {name(package): license.strip() for package, license in re.findall(
        r'^\| \[([\w.-]+)\]\(https://pypi\.org/project/\1/\) \|[^|]*\|([^|]+)\|$', notices, re.M)}
    locked = {}
    for lock in ('core/requirements.txt', 'core/requirements-test.txt', 'tools/requirements-pkcs11.txt'):
        locked |= {name(package): version for package, version in re.findall(
            r'^([\w.-]+)==([^ ;\\]+)', (ROOT / lock).read_text(encoding='utf-8'), re.M)}
    assert listed.keys() == locked.keys()
    assert [package for package in listed if 'GPL' in listed[package]] == ['pykcs11']
    compared = 0
    for package, version in locked.items():
        try:
            installed = metadata.distribution(package)
        except metadata.PackageNotFoundError:
            continue  # for another system, or not asked for
        declared = installed.metadata.get('License-Expression')
        if installed.version == version and declared:
            assert declared == listed[package], package
            compared += 1
    assert compared > 10
