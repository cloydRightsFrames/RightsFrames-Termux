"""The distribution is what pyproject.toml says it is, and it runs as installed.

The wheel is built from a copy of the sources (so build/ never lands in the checkout),
unpacked outside the checkout, and run there on genuine evidence: the console script's
target, the sibling modules it loads by path and the pinned time-stamp roots must all be
in it, and nothing else.
"""
from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

import rightsframes_verify

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
PROJECT = PYPROJECT['project']
PACKAGE = ROOT / 'rightsframes_verify'


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split('.'))


def test_the_version_is_stated_once_and_agrees():
    assert rightsframes_verify.__version__ == PROJECT['version']
    changelog = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
    assert re.search(rf'^## \[?{re.escape(PROJECT["version"])}\]?', changelog, re.M), \
        'CHANGELOG.md has no section for this version'


def test_every_third_party_import_is_a_declared_dependency():
    imported: set[str] = set()
    for path in PACKAGE.glob('*.py'):
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split('.')[0])
            elif (isinstance(node, ast.Call) and getattr(node.func, 'attr', '') == 'import_module'
                  and node.args and isinstance(node.args[0], ast.Constant)):
                imported.add(str(node.args[0].value).split('.')[0])
    third_party = {name for name in imported
                   if name not in sys.stdlib_module_names and name not in ('__future__', 'rightsframes_verify')}
    declared = {re.split(r'[<>=!~;\[ ]', spec, maxsplit=1)[0].lower() for spec in PROJECT['dependencies']}
    assert third_party <= declared, third_party - declared


def test_the_locked_cryptography_satisfies_the_declared_floor():
    (spec,) = [s for s in PROJECT['dependencies'] if s.startswith('cryptography')]
    lock = (ROOT / 'requirements' / 'runtime.txt').read_text(encoding='utf-8')
    locked = re.search(r'^cryptography==([0-9.]+)', lock, re.M).group(1)
    assert _version(locked) >= _version(spec.split('>=', 1)[1])


def test_the_built_wheel_holds_the_package_and_runs(tmp_path):
    pytest.importorskip('setuptools.build_meta')
    source = tmp_path / 'src'
    source.mkdir()
    for name in ('pyproject.toml', 'README.md', 'LICENSE'):
        shutil.copy2(ROOT / name, source / name)
    shutil.copytree(PACKAGE, source / PACKAGE.name, ignore=shutil.ignore_patterns('__pycache__'))
    out = tmp_path / 'dist'
    out.mkdir()
    build = subprocess.run(
        [sys.executable, '-c', 'import sys, setuptools.build_meta as b; print(b.build_wheel(sys.argv[1]))',
         str(out)], cwd=source, capture_output=True, text=True, timeout=300)
    assert build.returncode == 0, build.stderr[-2000:]
    wheel = out / build.stdout.strip().splitlines()[-1]

    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        dist_info = next(n.split('/')[0] for n in names if n.endswith('.dist-info/METADATA'))
        metadata = archive.read(f'{dist_info}/METADATA').decode('utf-8').splitlines()
        entry_points = archive.read(f'{dist_info}/entry_points.txt').decode('utf-8')
        archive.extractall(tmp_path / 'site')
    shipped = {f'{PACKAGE.name}/{p.name}' for p in PACKAGE.iterdir() if p.is_file()}
    assert {n for n in names if not n.startswith(dist_info)} == shipped
    assert f'{dist_info}/licenses/LICENSE' in names
    assert 'License-Expression: MIT' in metadata
    assert f'Version: {PROJECT["version"]}' in metadata
    assert any(line.startswith('Requires-Dist: cryptography') for line in metadata)
    assert 'rightsframes-verify = rightsframes_verify.rf_verify:main' in entry_points

    # Run the unpacked wheel from outside the checkout on a genuine, pinned bundle.
    fixtures = ROOT / 'tests' / 'fixtures' / 'v6'
    pin = json.loads((fixtures / 'expected.json').read_text(encoding='utf-8'))['pins'][-1]
    run = subprocess.run(
        [sys.executable, '-I', '-c',
         'import sys; sys.path.insert(0, sys.argv[1]); import rightsframes_verify.rf_verify as m; '
         'assert m.__file__.startswith(sys.argv[1]), m.__file__; sys.exit(m.main(sys.argv[2:]))',
         str(tmp_path / 'site'), str(fixtures / 'bundle.zip'), '--pin-anchor', pin, '--require-slh-dsa', '--json'],
        cwd=tmp_path, capture_output=True, text=True, timeout=120)
    report = json.loads(run.stdout)
    assert (run.returncode, report['trust_level']) == (0, 'anchor_pinned'), run.stderr
