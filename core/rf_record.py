"""The published record of a node: what anybody may have to check it, and no entry of the ledger.

It is one branch of a git repository, with the layout that termux/rf-daily.sh writes for a phone and
tools/rf_buyer_check.py checks: node-pins.jsonl, one line for each anchor, only ever added to, and in
proofs/, timestamps/, revocation/ and checkpoints/ files that never change. The node adds one commit
each time and pushes it as a fast-forward, never forced. So whoever cloned the branch sees any attempt
to rewrite it, and a server that refuses forced pushes refuses it. A second node with the same keys, by
mistake or by a thief, cannot publish beside the first.

The repository can be on any git server (https://, ssh) or a bare one in a folder. Copies of the files
can go to folders and rclone remotes too, such as a bucket whose objects are locked for years.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess  # nosec B404 - git, never through a shell
from pathlib import Path

try:  # imported as core.rf_record (package) or as rf_record (core/ on sys.path)
    from . import rf_backup as _targets
    from . import rf_durable as _durable
except ImportError:
    import rf_backup as _targets
    import rf_durable as _durable

PINS, README, BRANCH = 'node-pins.jsonl', 'README.md', 'rf-node-pins'
FOLDERS = ('proofs', 'timestamps', 'revocation', 'checkpoints')
PUBLISHED = 'refs/published/tip'  # the branch as it was seen there last
FILE_NAME = re.compile(rf'(?:{"|".join(FOLDERS)})/[A-Za-z0-9][A-Za-z0-9._-]*')
AT_ONCE = 200  # files that are read or written in one go, so that a long record fits into memory
BRANCH_NAME = re.compile(r'(?!.*(\.\.|//|/\.|\.lock$|/$))[A-Za-z0-9][A-Za-z0-9._/-]*')
ABOUT = """\
# The published record of a RightsFrames node

The node signs an anchor again and again: a statement of everything its ledger holds at that moment. After
each one it adds a commit here. The files show that the record was only ever added to, and since when it
exists. They show no entry of the ledger.

- `node-pins.jsonl`: one line for each anchor (number, hash, size of the ledger, time). Lines are only added.
- `proofs/A-B.json`: that the ledger of anchor B is the ledger of anchor A with entries added (rf.consistency.v1).
- `timestamps/N-HOST.tst`: an RFC 3161 time-stamp of anchor N by the authority HOST, and in `revocation/` the
  evidence that the authority's certificate was good when it signed.
- `checkpoints/N.checkpoint`: a checkpoint of the first N anchors that independent witnesses cosigned, if the
  node has witnesses, and `N.leaves` with the anchors that it adds.

A published file is never changed or removed, and the branch only moves forward.

## Check it

    git clone --branch BRANCH URL-OF-THIS-REPOSITORY record
    git clone https://github.com/cloydRightsFrames/RightsFrames-Termux && cd RightsFrames-Termux
    python3 -m pip install --require-hashes -r tools/requirements-buyer-check.txt
    python3 tools/rf_buyer_check.py --repo ../record --branch BRANCH --skip-github
"""
_TOKEN_HELPER = '!f() { test "$1" = get && echo "password=$(cat "$RF_PUBLISH_TOKEN_FILE")"; }; f'


class Unpublished(Exception):
    """git or the place where the record is published did not do it. The next run tries again."""


class Conflict(Exception):
    """What is published is not the beginning of what this node has: one of them is another history."""


def check_place(url: str, with_token: bool = False) -> None:
    """Refuse a URL that would show a password to everybody who can list processes, read a log or
    listen in."""
    if re.match(r'[a-z+]+://[^/@]*:[^/@]*@', url):
        raise ValueError('RF_PUBLISH_TO holds a password: put it into the file that RF_PUBLISH_TOKEN_FILE names')
    if with_token and not url.startswith('https://'):
        raise ValueError('RF_PUBLISH_TOKEN_FILE is only for a repository with https://')
    if url.startswith('-') or re.search(r'[\x00-\x20]|^\w+::', url):
        raise ValueError('RF_PUBLISH_TO is not a repository that git can push to')


def _is_folder(url: str) -> bool:
    return '://' not in url and not re.match(r'[^/\\]{2,}:', url)  # host:path is ssh, C:\ a drive


def is_new_folder(url: str) -> bool:
    """Whether it is a folder that is not there yet and can be made: fetch() makes a repository of it."""
    return _is_folder(url) and not Path(url).exists() and Path(url).parent.is_dir()


def _said(exc: subprocess.CalledProcessError) -> str:
    """Why git failed, in one line. When ssh did not get through, git itself says nothing of use."""
    lines = [line.strip() for line in exc.stderr.decode('utf-8', 'replace').splitlines() if line.strip()]
    lines = [line for line in lines if line not in (
        'fatal: Could not read from remote repository.', 'and the repository exists.',
        'Please make sure you have the correct access rights')] or lines
    cause = next((line for line in lines if line.startswith(('fatal:', '!', 'remote: error', 'error:'))), None)
    return (cause or (lines or [f'git exit {exc.returncode}'])[-1])[:300]


class Record:
    def __init__(self, repo: Path, url: str = '', branch: str = BRANCH, token_file: str = '',
                 key_file: str = '', known_hosts: str = '') -> None:
        self.repo, self.url, self.branch, self.token_file = repo, url, branch, token_file
        self._ssh = 'ssh -o BatchMode=yes -o ConnectTimeout=30 -o ServerAliveInterval=30'
        if key_file:
            self._ssh += f' -o IdentitiesOnly=yes -i {shlex.quote(key_file)}'
        if known_hosts:
            self._ssh += f' -o StrictHostKeyChecking=yes -o UserKnownHostsFile={shlex.quote(known_hosts)}'
        self._ours = f'refs/heads/{branch}'
        self._saved: dict[str, str] = {}

    # --- git ---

    def _run(self, *args: str, data: bytes | None = None, limit: float = 600) -> bytes:
        env = {name: value for name, value in os.environ.items()
               if name not in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'RF_KEY_PASSPHRASE')}
        env.update({'GIT_TERMINAL_PROMPT': '0', 'LC_ALL': 'C', 'RF_PUBLISH_TOKEN_FILE': self.token_file,
                    'GIT_ALLOW_PROTOCOL': 'file:git:http:https:ssh',
                    'GIT_SSH_COMMAND': env.get('GIT_SSH_COMMAND') or self._ssh})
        for who in ('AUTHOR', 'COMMITTER'):
            env.setdefault(f'GIT_{who}_NAME', 'RightsFrames node')
            env.setdefault(f'GIT_{who}_EMAIL', 'node@rightsframes.invalid')
        try:
            return subprocess.run(['git', *args], input=data, capture_output=True, env=env,  # nosec B603 B607
                                  timeout=limit, check=True).stdout
        except FileNotFoundError:
            raise Unpublished('git is not installed') from None
        except subprocess.TimeoutExpired:
            raise Unpublished(f'git took longer than {limit:.0f} seconds') from None
        except subprocess.CalledProcessError as exc:
            raise Unpublished(_said(exc)) from None

    def _git(self, *args: str, data: bytes | None = None) -> bytes:
        return self._run(*self._own(), *args, data=data)

    def _own(self) -> tuple[str, ...]:
        """For a command in the node's own repository: it may be that of another user (a volume that
        moved), git tidies up before a command ends, not in a process that lives on, and what is in a
        file is on the disk before the file gets its name (_settle() sees to the names)."""
        return (f'--git-dir={self.repo}', '-c', f'safe.directory={self.repo}', '-c', 'core.fsync=all',
                '-c', 'gc.autoDetach=false', '-c', 'maintenance.autoDetach=false')

    def _net(self, *args: str, repo: bool = True) -> bytes:
        options = ['-c', 'http.lowSpeedLimit=1000', '-c', 'http.lowSpeedTime=60', '-c', 'transfer.fsckObjects=true']
        if self.token_file:
            options += ['-c', 'credential.helper=', '-c', f'credential.helper={_TOKEN_HELPER}', '-c', 'credential.username=git']
        return self._run(*(self._own() if repo else ()), *options, *args, limit=3600)

    def _commit(self, ref: str) -> str:
        """The commit that a ref names, '' if there is none."""
        found = self._git('for-each-ref', '--format=%(objectname)', ref)
        return found.decode().strip()

    def _point(self, ref: str, commit: str) -> None:
        """Let a ref name this commit, once all that belongs to it is on the disk."""
        self._settle()
        self._git('update-ref', ref, commit)
        self._settle()

    def _settle(self) -> None:
        """git never asks for the names of its files to be on the disk, only for what is in them."""
        _durable.sync_file_system(self.repo)

    def _start(self, refs: dict[str, str]) -> None:
        """Make the node's own repository, in the hash format of the one it pushes to."""
        if self.ready():
            for left in self.repo.rglob('*.lock'):  # by a git that was killed: only one runs here at a time
                left.unlink(missing_ok=True)
            for name in ('objects', 'refs'):  # git needs them even if they are empty, and a backup has only files
                (self.repo / name).mkdir(exist_ok=True)
            return
        new = self.repo.with_name(self.repo.name + '.new')
        shutil.rmtree(new, ignore_errors=True)
        if self.url and not refs:
            self._net('clone', '--quiet', '--bare', '--template=', self.url, str(new), repo=False)  # it says which it has
        else:
            form = 'sha256' if len(next(iter(refs.values()), '')) == 64 else 'sha1'
            self._run('init', '--quiet', '--bare', '--template=', f'--object-format={form}', str(new))
        _durable.sync_tree(new)
        os.replace(new, self.repo)
        _durable.sync_folder(self.repo.parent)

    def ready(self) -> bool:
        """Whether the node's own repository is there: not before the first fetch that worked."""
        return (self.repo / 'HEAD').is_file()

    def tip(self) -> str:
        return self._commit(self._ours)

    # --- what is published ---

    def fetch(self, make: bool = True) -> bool:
        """Bring here what is published. True if the branch was there before and is gone now.

        A folder that is not there yet becomes a repository, unless `make` is False. What this node
        added and could not push stays in front of what is published, unless something else was
        published meanwhile: then that counts, the pins say whether it is the same history, and the
        next add() brings the files that were not published yet.
        """
        if not self.url:
            self._start({})
            return False
        if make and is_new_folder(self.url):
            self._run('init', '--quiet', '--bare', '--template=', '--object-format=sha1', self.url)
            for option in ('receive.denyNonFastForwards', 'receive.denyDeletes'):
                self._run(f'--git-dir={self.url}', 'config', option, 'true')
        listed = [line.split('\t') for line in self._net('ls-remote', self.url, repo=False).decode().splitlines()]
        refs = {name: commit for commit, name in listed}
        self._start(refs)
        theirs, ours = refs.get(self._ours), self._commit(self._ours)
        if theirs is None:
            return bool(self._commit(PUBLISHED))
        self._net('fetch', '--quiet', '--no-tags', self.url, f'+{self._ours}:{PUBLISHED}')
        theirs = self._commit(PUBLISHED)
        if theirs != ours and (not ours or not self._is_before(theirs, ours)):
            if ours and not self._is_before(ours, theirs):
                self._saved = self.files()
            self._point(self._ours, theirs)
        return False

    def _is_before(self, first: str, second: str) -> bool:
        try:
            self._git('merge-base', '--is-ancestor', first, second)
        except Unpublished:
            return False
        return True

    def published_pins(self) -> bytes:
        """The pins as they were seen there last: b'' if nothing is published."""
        if not self.ready() or not self._commit(PUBLISHED):
            return b''
        if PINS not in self.files(PUBLISHED):
            raise Conflict(f'the branch {self.branch} there has no {PINS}: it holds something else')
        return self._git('cat-file', 'blob', f'{PUBLISHED}:{PINS}')

    def files(self, ref: str = '') -> dict[str, str]:
        """Every file of the record, with its object. Whatever else somebody put there is left alone."""
        commit = self._commit(ref or self._ours)
        if not commit:
            return {}
        lines = self._git('ls-tree', '-r', '-z', commit).decode('utf-8', 'replace').split('\0')
        return {name: meta.split()[2] for meta, _, name in (line.partition('\t') for line in lines)
                if name in (PINS, README) or FILE_NAME.fullmatch(name)}

    def read(self, name: str) -> bytes:
        return self._git('cat-file', 'blob', f'{self._ours}:{name}')

    def names(self, folder: str) -> set[str]:
        return {name.partition('/')[2] for name in self.files() if name.startswith(f'{folder}/')}

    def write_out(self, names: list[str], folder: Path) -> None:
        """Copies of these files of the record in a folder."""
        files = self.files()
        for start in range(0, len(names), AT_ONCE):
            some = names[start:start + AT_ONCE]
            out, pos = self._git('cat-file', '--batch', data=''.join(f'{files[name]}\n' for name in some).encode()), 0
            for name in some:
                end = out.index(b'\n', pos)
                size = int(out[pos:end].split()[2])
                (folder / name).parent.mkdir(parents=True, exist_ok=True)
                (folder / name).write_bytes(out[end + 1:end + 1 + size])
                pos = end + size + 2

    # --- adding to it ---

    def add(self, new: Path, pins: bytes, message: str) -> bool:
        """A commit with these pins and the files in `new`/FOLDER, on top of what there is; False if
        there is nothing new. A file that is there already is never replaced."""
        have = self.files()
        about = ABOUT.replace('BRANCH', self.branch).encode()
        adds = {README: self._blob(about), PINS: self._blob(pins)}
        for name, blob in self._saved.items():
            adds.setdefault(name, blob)
        for folder in FOLDERS:
            for path in sorted((new / folder).glob('*')):
                adds.setdefault(f'{folder}/{path.name}', self._blob(path.read_bytes()))
        lines = [f'100644 {blob}\t{name}' for name, blob in adds.items() if name in (README, PINS) or name not in have]
        parent = self._commit(self._ours)
        self._git('read-tree', *([parent] if parent else ['--empty']))
        self._git('update-index', '--add', '--index-info', data=('\n'.join(lines) + '\n').encode())
        tree = self._git('write-tree').decode().strip()
        if parent and tree == self._git('rev-parse', f'{parent}^{{tree}}').decode().strip():
            return False
        commit = self._git('commit-tree', tree, *(['-p', parent] if parent else []), data=message.encode()).decode().strip()
        self._point(self._ours, commit)
        self._saved = {}
        return True

    def _blob(self, data: bytes) -> str:
        return self._git('hash-object', '-w', '--stdin', data=data).decode().strip()

    def push(self) -> str:
        """Publish what was added. The commit that is there now."""
        ours = self._commit(self._ours)
        if ours and self.url and ours != self._commit(PUBLISHED):
            self._net('push', '--quiet', self.url, f'{self._ours}:{self._ours}')
            self._git('update-ref', PUBLISHED, ours)
        return ours

    # --- copies on other storage ---

    def copy_to(self, target: str, temp: Path) -> int:
        """Bring a folder or an rclone remote up to date; how many files were missing there."""
        there = _listed(target)
        pins = self.read(PINS)
        if PINS in there and not pins.startswith(_read(target, PINS, temp)):
            raise Conflict(f'the copy on {target} has pins that this node does not have')
        missing = [name for name in self.files() if name not in there and name not in (PINS, README)]
        # The pins name what the others hold, so they go last.
        for some in (*(missing[start:start + AT_ONCE] for start in range(0, len(missing), AT_ONCE)), [README, PINS]):
            batch = temp / 'copy'
            self.write_out(some, batch)
            _copy(batch, target)
            shutil.rmtree(batch)
        return len(missing)


def _listed(target: str) -> set[str]:
    if _targets.is_remote(target):
        return set(_targets._rclone('lsf', '--files-only', '--recursive', target, missing=True).splitlines())
    root = _targets._folder(target)
    return {path.relative_to(root).as_posix() for path in root.rglob('*') if path.is_file()} if root.is_dir() else set()


def _read(target: str, name: str, temp: Path) -> bytes:
    if not _targets.is_remote(target):
        return (_targets._folder(target) / name).read_bytes()
    _targets._rclone('cat', _targets._at(target, name), into=temp / 'read')
    return (temp / 'read').read_bytes()


def _copy(folder: Path, target: str) -> None:
    if _targets.is_remote(target):
        _targets._rclone('copy', str(folder), target, limit=86400)
        return
    root, folders = _targets._folder(target), set()
    for path in sorted(folder.rglob('*')):
        if path.is_file():
            place = root / path.relative_to(folder)
            _durable.make_folder(place.parent)
            part = place.with_name(f'.{place.name}.part')
            shutil.copyfile(path, part)
            _durable.sync_file(part)
            os.replace(part, place)
            folders.add(place.parent)
    for changed in folders:
        _durable.sync_folder(changed)
