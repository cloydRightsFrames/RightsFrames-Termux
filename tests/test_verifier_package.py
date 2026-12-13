"""pyproject.toml packages the independent verifier, and only the verifier.

The distribution `rightsframes-verify` is labelled MIT, so it may hold nothing but the
MIT side of the repository (REUSE.toml): verifier/. It must declare every third-party
module the verifier imports, at a floor the hash-locked dependencies satisfy, and its
console script must run the verifier as installed, sibling modules and the pinned TSA
roots included. The last test builds the wheel with setuptools and runs it.
"""
from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

tomllib = pytest.importorskip('tomllib')

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
PROJECT = PYPROJECT['project']
SETUPTOOLS = PYPROJECT['tool']['setuptools']


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split('.'))


# verifier/evidence_verifier.py is a thin command line over core/evidence (FSL), so it
# runs only inside a checkout; the distribution's command is rf_verify.py, which
# imports nothing from RightsFrames.
CHECKOUT_ONLY = {'evidence_verifier.py'}


def _third_party_imports() -> set[str]:
    """Top-level modules that verifier/*.py import and that are not in the standard library."""
    names: set[str] = set()
    for path in (ROOT / 'verifier').glob('*.py'):
        if path.name in CHECKOUT_ONLY:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            if isinstance(node, ast.Import):
                names.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split('.')[0])
            elif (isinstance(node, ast.Call) and getattr(node.func, 'attr', '') == 'import_module'
                  and node.args and isinstance(node.args[0], ast.Constant)):
                names.add(str(node.args[0].value).split('.')[0])
    return {name for name in names if name not in sys.stdlib_module_names and name != '__future__'}


def test_the_distribution_holds_only_the_mit_verifier():
    assert SETUPTOOLS['packages'] == ['verifier']
    assert PROJECT['license'] == 'MIT'
    reuse = tomllib.loads((ROOT / 'REUSE.toml').read_text(encoding='utf-8'))
    mit = [table for table in reuse['annotations'] if table['SPDX-License-Identifier'] == 'MIT']
    assert any('verifier/**' in table['path'] for table in mit)
    for name in PROJECT['license-files']:
        assert (ROOT / name).read_text(encoding='utf-8').startswith('MIT License\n'), name
    for package, files in PYPROJECT['tool']['setuptools'].get('package-data', {}).items():
        for name in files:
            assert (ROOT / package / name).is_file(), f'{package}/{name}'


def test_every_third_party_import_is_a_declared_dependency():
    declared = {re.split(r'[<>=!~;\[ ]', spec, maxsplit=1)[0].lower() for spec in PROJECT['dependencies']}
    assert _third_party_imports() <= declared, _third_party_imports() - declared


def test_the_locked_cryptography_satisfies_the_declared_floor():
    (spec,) = [s for s in PROJECT['dependencies'] if s.startswith('cryptography')]
    floor = _version(spec.split('>=', 1)[1])
    for lock in ('core/requirements.txt', 'tools/requirements-buyer-check.txt'):
        text = (ROOT / lock).read_text(encoding='utf-8')
        locked = _version(re.search(r'^cryptography==([0-9.]+)', text, re.M).group(1))
        assert locked >= floor, lock


def test_the_console_script_names_the_verifiers_main():
    module, _, function = PROJECT['scripts']['rightsframes-verify'].partition(':')
    assert (module, function) == ('verifier.rf_verify', 'main')
    tree = ast.parse((ROOT / 'verifier' / 'rf_verify.py').read_text(encoding='utf-8'))
    assert any(isinstance(node, ast.FunctionDef) and node.name == 'main' for node in tree.body)


def test_the_built_wheel_holds_the_verifier_and_runs(tmp_path):
    pytest.importorskip('setuptools.build_meta')
    # Build from a copy so that build/ and *.egg-info never land in the checkout.
    source = tmp_path / 'src'
    source.mkdir()
    for name in ('pyproject.toml', 'MANIFEST.in'):
        shutil.copy2(ROOT / name, source / name)
    shutil.copytree(ROOT / 'verifier', source / 'verifier',
                    ignore=shutil.ignore_patterns('__pycache__'))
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
        metadata = archive.read(f'{dist_info}/METADATA').decode('utf-8')
        entry_points = archive.read(f'{dist_info}/entry_points.txt').decode('utf-8')
        archive.extractall(tmp_path / 'site')
    shipped = {f'verifier/{p.name}' for p in (ROOT / 'verifier').iterdir()
               if p.is_file() and p.name != 'LICENSE'}
    assert {n for n in names if not n.startswith(dist_info)} == shipped
    assert f'{dist_info}/licenses/verifier/LICENSE' in names
    assert 'License-Expression: MIT' in metadata.splitlines()
    assert any(line.startswith('Requires-Dist: cryptography') for line in metadata.splitlines())
    assert 'rightsframes-verify = verifier.rf_verify:main' in entry_points

    # Run the console script's target from the unpacked wheel, outside the checkout: a
    # receipt that is not one must fail closed with the documented error, not crash.
    receipt = tmp_path / 'receipt.json'
    receipt.write_text(json.dumps({'schema': 'rf.receipt.v1'}), encoding='utf-8')
    run = subprocess.run(
        [sys.executable, '-I', '-c',
         'import sys; sys.path.insert(0, sys.argv[1]); from verifier.rf_verify import main; '
         'import verifier.rf_verify as m; assert m.__file__.startswith(sys.argv[1]), m.__file__; '
         'sys.exit(main(sys.argv[2:]))',
         str(tmp_path / 'site'), str(receipt), '--receipt', '--json'],
        cwd=tmp_path, capture_output=True, text=True, timeout=120)
    report = json.loads(run.stdout)
    assert run.returncode == 1 and report['status'] == 'FAILED', run.stderr
    assert 'internal verifier error' not in report['error'], report
