"""tools/verify_release_external.sh on an honest release and on forged ones.

GitHub is played by a folder: git reads the repository from it, and a stand-in for gh hands out
the release's files and knows which archives and package lists were attested. That the real
attestations verify is checked on GitHub, by the "Evidence checked on" jobs
(.github/workflows/validation.yml) and every hour (continuous-release-integrity.yml).
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from test_release_sbom import LOCK, _bom

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools' / 'verify_release_external.sh'
REPO, TAG = 'cloydRightsFrames/RightsFrames-Termux', 'v9.9.9'
NAME = f'RightsFrames-Termux-{TAG}'
NEEDED = ('bash', 'git', 'gzip', 'cmp', 'find')
pytestmark = pytest.mark.skipif(os.name == 'nt' or not all(map(shutil.which, NEEDED)), reason='needs a POSIX shell with git')

GH = '''#!{python}
import fnmatch, hashlib, json, os, pathlib, shutil, sys
release, args = pathlib.Path(os.environ['RELEASE']), sys.argv[1:]
option = lambda name: [args[i + 1] for i, arg in enumerate(args) if arg == name]
attested = json.loads((release / 'attested.json').read_text())
if args[:2] == ['release', 'list']:
    print({tag!r})
elif args[:2] == ['release', 'download']:
    assert args[2] == {tag!r}
    folder = pathlib.Path(option('--dir')[0]); folder.mkdir(exist_ok=True)
    for path in (release / 'files').iterdir():
        if any(fnmatch.fnmatch(path.name, pattern) for pattern in option('--pattern')): shutil.copy(path, folder)
elif args[:2] == ['attestation', 'trusted-root']:
    print('{{}}')
else:
    digest = hashlib.sha256(pathlib.Path(args[2]).read_bytes()).hexdigest()
    if digest not in attested['archives']: sys.exit('no attestation of ' + digest)
    if args[1] == 'download': pathlib.Path('sha256:' + digest + '.jsonl').write_text('{{}}')
    if option('--format'):
        kind = option('--predicate-type')[0]
        print(json.dumps([{{'verificationResult': {{'statement': {{'predicateType': kind, 'predicate': attested['sbom']}}}}}}]))
'''
# The gzip of macOS is another program than GNU's: this one is zlib, as there.
OTHER_GZIP = '''#!{python}
import gzip, sys, zlib
data = open(sys.argv[2], 'rb').read()
if sys.argv[1] == '-dc': sys.stdout.buffer.write(gzip.decompress(data))
else:
    assert sys.argv[1] == '-nc'
    packer = zlib.compressobj(9, zlib.DEFLATED, 31); sys.stdout.buffer.write(packer.compress(data) + packer.flush())
'''


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Release:
    """A published release: its files, the tagged source, and what was attested about it."""

    def __init__(self, tmp: Path):
        self.tmp, self.folder, self.bin = tmp, tmp / 'release', tmp / 'bin'
        self.files = self.folder / 'files'
        self.files.mkdir(parents=True)
        self.bin.mkdir()
        self.program('gh', GH.format(python=sys.executable, tag=TAG))
        (tmp / 'home').mkdir()
        self.env = {name: value for name, value in os.environ.items() if not name.startswith(('GIT_', 'GH_'))}
        self.env |= {'HOME': str(tmp / 'home'), 'RELEASE': str(self.folder), 'PATH': f'{self.bin}:{os.environ["PATH"]}',
                     'GIT_CONFIG_NOSYSTEM': '1', 'GIT_AUTHOR_NAME': 'x', 'GIT_AUTHOR_EMAIL': 'x@example.org',
                     'GIT_COMMITTER_NAME': 'x', 'GIT_COMMITTER_EMAIL': 'x@example.org'}
        self.settings(f'[url "file://{tmp}/github/"]\n insteadOf = https://github.com/\n')
        self.source = tmp / 'github' / f'{REPO}.git'
        self.source.mkdir(parents=True)
        for name, text in {'core/requirements.txt': LOCK, 'README.md': 'a release\n', '.gitattributes': '* text=auto eol=lf\n',
                           'tools/rf_release_sbom.py': (ROOT / 'tools' / 'rf_release_sbom.py').read_text(encoding='utf-8')}.items():
            (self.source / name).parent.mkdir(exist_ok=True)
            (self.source / name).write_text(text, encoding='utf-8')
        self.git('init', '-q', '-b', 'main')
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'a release')
        self.git('tag', '-a', TAG, '-m', TAG)
        tar = self.git('archive', '--format=tar', f'--prefix={NAME}/', TAG)
        self.archive = subprocess.run(['gzip', '-nc'], input=tar, capture_output=True, check=True).stdout
        self.sbom = _bom()
        self.sbom['metadata']['component']['version'] = TAG[1:]
        self.manifest = {
            'repository': REPO, 'tag': TAG, 'ref': f'refs/tags/{TAG}', 'commit': self.commit(TAG), 'artifact': f'{NAME}.tar.gz',
            'tree': self.commit(f'{TAG}^{{tree}}'), 'predicateType': 'https://slsa.dev/provenance/v1', 'slsaBuildLevel': 3,
            'signerWorkflow': f'{REPO}/.github/workflows/provenance-gate.yml', 'runner': 'GitHub-hosted', 'reproducible': True,
            'workflowRef': f'{REPO}/.github/workflows/provenance-gate.yml@refs/tags/{TAG}', 'independentBuilds': 2,
            'sbom': f'{NAME}.cdx.json', 'sbomPredicateType': 'https://cyclonedx.org/bom'}
        self.publish()

    def program(self, name: str, text: str) -> None:
        (self.bin / name).write_text(text)
        (self.bin / name).chmod(0o700)

    def settings(self, text: str) -> None:
        with open(self.tmp / 'home' / '.gitconfig', 'a') as handle:
            handle.write(text)

    def git(self, *args: str) -> bytes:
        return subprocess.run(['git', *args], cwd=self.source, env=self.env, capture_output=True, check=True).stdout

    def commit(self, name: str) -> str:
        return self.git('rev-parse', f'{name}^{{commit}}' if '{' not in name else name).decode().strip()

    def publish(self, attested: bool = True) -> None:
        """Files and attestations that fit each other, whatever the archive holds."""
        sbom = json.dumps(self.sbom).encode()
        manifest = self.manifest | {'sha256': sha(self.archive), 'sbomSha256': sha(sbom)}
        for name, data in {f'{NAME}.tar.gz': self.archive, f'{NAME}.cdx.json': sbom, 'release-manifest.json': json.dumps(manifest).encode(),
                           'SHA256SUMS': f'{sha(self.archive)}  {NAME}.tar.gz\n'.encode()}.items():
            (self.files / name).write_bytes(data)
        (self.folder / 'attested.json').write_text(json.dumps({'archives': [sha(self.archive)] if attested else [], 'sbom': self.sbom}))

    def check(self, *args: str, **env: str) -> tuple[int, str]:
        done = subprocess.run(['bash', str(SCRIPT), *args], cwd=self.tmp, env=self.env | env, text=True, timeout=120,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        return done.returncode, done.stdout


@pytest.fixture
def release(tmp_path):
    return Release(tmp_path)


def failed(result: tuple[int, str]) -> str:
    """The step that a failed check names."""
    code, out = result
    assert code != 0 and 'PASSED' not in out, out
    return out.rsplit('INDEPENDENT_EXTERNAL_VERIFICATION=FAILED (', 1)[1].split(')\n')[0]


@pytest.mark.parametrize('tag', [(), (TAG,)])
def test_an_honest_release_passes(release, tag):
    code, out = release.check(*tag)
    assert code == 0 and out.endswith('SBOM=VERIFIED\nINDEPENDENT_EXTERNAL_VERIFICATION=PASSED\n'), out
    assert 'REPRODUCIBLE_FROM_PUBLIC_SOURCE=VERIFIED\n' in out


def test_another_gzip_and_other_git_settings_change_nothing(release):
    """A Mac's gzip writes other bytes for the same archive, and Git for Windows other line ends."""
    release.program('gzip', OTHER_GZIP.format(python=sys.executable))
    release.settings('[core]\n autocrlf = true\n[tar]\n umask = 0077\n')
    code, out = release.check(TAG)
    assert code == 0 and 'VERIFIED (the same archive; the gzip here packs it differently)' in out, out


def test_an_archive_that_is_not_the_source_fails_even_when_everything_else_fits(release):
    """Whoever could change the release and had it attested would still have to change the public source."""
    tar = io.BytesIO(gzip.decompress(release.archive))
    with tarfile.open(fileobj=tar, mode='a') as handle:
        info = tarfile.TarInfo(f'{NAME}/core/extra.py')
        info.size = 5
        handle.addfile(info, io.BytesIO(b'evil\n'))
    release.archive = gzip.compress(tar.getvalue(), mtime=0)
    release.publish()
    assert failed(release.check(TAG)) == 'the rebuild from public source'


def test_every_part_that_does_not_fit_is_named(release):
    archive = release.files / f'{NAME}.tar.gz'
    archive.write_bytes(release.archive[:-1] + bytes([release.archive[-1] ^ 1]))
    assert failed(release.check(TAG)) == 'the checksums in SHA256SUMS'

    release.publish(attested=False)
    assert failed(release.check(TAG)) == 'the provenance attestation'

    release.publish()
    listed = json.loads((release.files / f'{NAME}.cdx.json').read_text())
    listed['components'][0]['description'] = 'something else than was attested'
    changed = json.dumps(listed).encode()
    (release.files / f'{NAME}.cdx.json').write_bytes(changed)
    manifest = json.loads((release.files / 'release-manifest.json').read_text())
    (release.files / 'release-manifest.json').write_text(json.dumps(manifest | {'sbomSha256': sha(changed)}))
    assert failed(release.check(TAG)) == 'the list of packages (SBOM)'

    release.publish()
    release.git('commit', '-q', '--allow-empty', '-m', 'another commit')
    release.git('tag', '-f', '-a', TAG, '-m', 'moved')
    assert failed(release.check(TAG)) == 'the release manifest'


def test_a_missing_program_is_named(release):
    for name in ('bash', 'git', 'gzip'):
        (release.bin / name).symlink_to(shutil.which(name))
    (release.bin / 'gh').unlink()
    code, out = release.check(TAG, PATH=str(release.bin))
    assert code == 1 and out == 'ERROR: gh is not installed\n', out
