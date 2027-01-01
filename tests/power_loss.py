"""What a disk can hold after a power loss, made from a recording of what a program did to it.

record() runs a program under strace, which writes down every call that changes a file, with its
data. states() plays that back and stops everywhere. At each place it makes the folders that the
disk can hold if the power fails there. An operating system promises only this:

- What was written to a file is on the disk once fsync() or fdatasync() of that file has returned.
- A name (a new file, a renamed or deleted one) is there once fsync() of its folder has returned.

Everything after that can be there or missing, in any combination, and a write can be there in
part or as rubbish: file systems and disks reorder what nobody told them to keep in order. Not all
of them do all of this, but each does some of it.

So states() makes, from the calls that no fsync has confirmed yet: every prefix of them (which is
also what a killed process leaves), each of them missing, each of them alone, torn ones, and random
combinations. In every one of these folders, what the program had said was done must still be true.
"""
from __future__ import annotations

import collections
import hashlib
import os
import random
import re
import shutil
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

CALLS = ('openat,open,creat,write,pwrite64,writev,pwritev,pwritev2,ftruncate,truncate,fallocate,fsync,fdatasync,sync_file_range,'
         'msync,rename,renameat,renameat2,unlink,unlinkat,rmdir,mkdir,mkdirat,link,linkat,symlink,symlinkat,lseek,'
         'copy_file_range,sendfile,syncfs,sync,chdir,fchdir')
SECTOR = 512
ELSEWHERE = 'elsewhere'  # a folder in the root that is another machine: there, whatever is done is done at once
_CALL = re.compile(r'^(\d+)\s+(?:<\.\.\. )?(\w+)(?:\((.*)| resumed>(.*))$')
_TEXT = re.compile(r'"((?:\\x[0-9a-f]{2})*)"|<((?:\\x[0-9a-f]{2})*)>')


def record(trace: Path, *command: object, kill_at: tuple[str, int] | None = None, **kwargs) -> subprocess.CompletedProcess:
    """Run a program and write down what it does to files. kill_at=(call, n): it is killed when it
    makes the n-th of these calls, before that has any effect."""
    injected = [] if kill_at is None else ['-e', f'inject={kill_at[0]}:signal=KILL:when={kill_at[1]}']
    return subprocess.run(['strace', '-f', '-y', '-xx', '-s', '8000000', '-o', str(trace), '-e', f'trace={CALLS}', *injected,
                           *map(str, command)], capture_output=True, text=True, timeout=120, check=False, **kwargs)


def moments(trace: Path) -> list[tuple[str, int]]:
    """Every place at which kill_at can stop the program that was recorded, after its first word."""
    found, count, begun = [], collections.Counter(), False
    for line in trace.read_text(encoding='ascii').splitlines():
        if match := re.match(r'(\d+)\s+(\w+)\(', line):
            count[match.groups()] += 1  # strace counts for each process and thread
            begun = begun or match[2] == 'write' and re.match(r'1\b', line[match.end():]) is not None
            if begun and match[2] not in ('lseek', 'chdir', 'fchdir'):
                found.append((match[2], count[match.groups()]))
    return found


@dataclass(frozen=True)
class Call:
    """One finished call: its texts (names and data), the files behind its descriptors, its numbers."""
    name: str
    texts: list[bytes]
    files: list[str]
    plain: str       # the arguments with every text taken out
    result: int
    after: int       # how many calls had finished when this one began
    where: str       # the folder in which the program was


def _calls(trace: Path) -> Iterator[Call]:
    begun: dict[str, tuple[str, int]] = {}
    where: dict[str, str] = {}  # of each process; every program shows it when it opens its libraries
    done = 0
    for line in trace.read_text(encoding='ascii').splitlines():
        match = _CALL.match(line)
        if match is None:
            continue  # a signal, or the end of a process
        pid, name, args, rest = match.groups()
        if rest is None and line.endswith('<unfinished ...>'):
            begun[pid] = (args.removesuffix('<unfinished ...>'), done)
            continue
        first, after = begun.pop(pid, ('', done)) if rest is not None else ('', done)
        text, _, result = ((first + rest) if rest is not None else args).rpartition(' = ')
        if not re.match(r'-?\d+', result) or result.startswith('-1 '):
            continue  # it failed and changed nothing, or was killed in the middle
        texts, files = [], []
        for found in _TEXT.finditer(text + ' = ' + result):
            whole = bytes.fromhex((found[1] if found[1] is not None else found[2]).replace('\\x', ''))
            if found[1] is not None:
                texts.append(whole)
            else:
                files.append(whole.decode())
        plain = _TEXT.sub('', text)
        if plain.startswith('AT_FDCWD'):
            assert files, f'strace may not look into the process {pid}: it hides itself, and strace does not run as root'
            where[pid] = files[0]
        elif name in ('chdir', 'fchdir'):
            where[pid] = os.path.join(where.get(pid, '/'), files[0] if files else texts[0].decode())
            continue
        yield Call(name, texts, files, plain, int(re.match(r'\d+', result)[0]), after, where.get(pid, '/'))
        done += 1


@dataclass(eq=False)
class File:
    data: bytes = b''  # what is surely on the disk


@dataclass(eq=False)
class Folder:
    names: dict = field(default_factory=dict)  # what is surely on the disk
    now: dict = field(default_factory=dict)    # what every program sees


@dataclass(frozen=True)
class Link:
    """A symbolic link. In a tree that after() makes, it stands in the place of a content."""
    target: str


@dataclass(frozen=True, eq=False)
class Write:
    at: int
    file: File
    offset: int
    data: bytes


@dataclass(frozen=True, eq=False)
class Cut:
    at: int
    file: File
    size: int


@dataclass(frozen=True, eq=False)
class Names:
    """Names that change together: (folder, name, what it stands for from now on, or None)."""
    at: int
    changes: tuple


class Disk:
    """The tree below `root`, as it surely is on the disk, and what was done since (`open`)."""

    def __init__(self, root: Path, before: Path):
        """`before` is a copy of the tree from before the program ran."""
        self.prefix, self.root, self.open, self.sizes = str(root), Folder(), [], {}
        self.places: dict[tuple[str, str], int] = {}  # where a descriptor writes next
        self.nameless: set[str] = set()  # files that never had a name (O_TMPFILE): nothing is left of them
        for path in sorted(before.rglob('*')):
            folder = self._folder(path.relative_to(before).parts[:-1])
            node = Link(os.readlink(path)) if path.is_symlink() else Folder() if path.is_dir() else File(path.read_bytes())
            folder.names[path.name] = folder.now[path.name] = node
            if isinstance(node, File):
                self.sizes[node] = len(node.data)

    def _folder(self, parts) -> Folder:
        node = self.root
        for part in parts:
            node = node.now[part]
        return node

    def _parts(self, name: str) -> tuple[str, ...] | None:
        name = os.path.normpath(name)
        if name != self.prefix and not name.startswith(self.prefix + '/'):
            return None
        return Path(name).relative_to(self.prefix).parts

    def _named(self, name: str) -> File | Folder | Link | None:
        """What this name stands for; None if it is not in this tree, or was removed and is only open."""
        parts = self._parts(name)
        if parts is None or name.endswith(' (deleted)') or name in self.nameless:
            return None
        try:
            return self._folder(parts)
        except KeyError:
            raise AssertionError(f'the recording writes to {name}, which nobody made') from None

    def _did(self, change, name: str) -> None:
        """Remember what was done. In ELSEWHERE it is done at once: the power fails only here."""
        if (self._parts(name) or ('',))[0] != ELSEWHERE:
            self.open.append(change)
        elif isinstance(change, Names):
            self._name(change, lambda folder: folder.names)
        else:
            change.file.data = _changed(change.file.data, change)

    def _put(self, at: int, *changes: tuple[str, File | Folder | Link | None]) -> None:
        found = []
        for name, node in changes:
            parts = self._parts(name)
            if parts is None:
                raise AssertionError(f'{name} is outside of {self.prefix}')
            folder = self._folder(parts[:-1])
            found.append((folder, parts[-1], node))
            if node is None:
                del folder.now[parts[-1]]
            else:
                folder.now[parts[-1]] = node
        self._did(Names(at, tuple(found)), changes[0][0])

    @staticmethod
    def _path(call: Call, number: int = 0) -> str:
        """The number-th name that a call was given, made absolute."""
        return os.path.join(call.where, *call.files[:1], call.texts[number].decode())

    def play(self, at: int, call: Call) -> None:
        name, plain = call.name, call.plain
        if name in ('open', 'openat', 'creat'):
            real = call.files[-1]  # behind any link
            if 'O_TMPFILE' in plain:
                self.nameless.add(real)
            if self._parts(real) is None or real in self.nameless:
                return
            made = self._parts(real)
            if made and made[-1] not in self._folder(made[:-1]).now:
                assert 'O_CREAT' in plain or name == 'creat', call
                file = File()
                self.sizes[file] = 0
                self._put(at, (real, file))
            node = self._named(real)
            if isinstance(node, File):
                if 'O_TRUNC' in plain and self.sizes[node]:
                    self._cut(at, node, 0, real)
                self.places[real, str(call.result)] = -1 if 'O_APPEND' in plain else 0
        elif name in ('write', 'pwrite64'):
            node = self._named(call.files[0])
            if isinstance(node, File):
                key = (call.files[0], plain.partition('<')[0].partition(',')[0])
                data = call.texts[0][:call.result]
                offset = int(plain.rpartition(',')[2].rstrip(') ')) if name == 'pwrite64' else self.places[key]
                if offset < 0:
                    offset = self.sizes[node]
                elif name == 'write':
                    self.places[key] = offset + len(data)
                self._did(Write(at, node, offset, data), call.files[0])
                self.sizes[node] = max(self.sizes[node], offset + len(data))
        elif name == 'lseek':
            key = (call.files[0], plain.partition(',')[0])
            if self.places.get(key, -1) >= 0:
                self.places[key] = call.result
        elif name == 'ftruncate':
            node = self._named(call.files[0])
            if isinstance(node, File):
                self._cut(at, node, int(plain.rpartition(',')[2].rstrip(') ')), call.files[0])
        elif name in ('fsync', 'fdatasync'):
            node = self._named(call.files[0])
            if node is not None:
                self._sync(node, call.after)
        elif name == 'sync' or name == 'syncfs' and self._parts(call.files[0]) is not None:
            self._sync(None, call.after)
        elif name in ('rename', 'renameat', 'renameat2'):
            old, new = self._path(call), self._path(call, 1)
            if self._parts(old) is not None:
                self._put(at, (new, self._named(old)), (old, None))
        elif name in ('link', 'linkat'):
            if self._parts(self._path(call, 1)) is not None:
                self._put(at, (self._path(call, 1), self._named(self._path(call))))
        elif name in ('symlink', 'symlinkat'):
            if self._parts(self._path(call, 1)) is not None:
                self._put(at, (self._path(call, 1), Link(call.texts[0].decode())))
        elif name in ('unlink', 'unlinkat', 'rmdir'):
            if self._parts(self._path(call)) is not None:
                self._put(at, (self._path(call), None))
        elif name in ('mkdir', 'mkdirat'):
            if self._parts(self._path(call)) is not None:
                self._put(at, (self._path(call), Folder()))
        elif any(self._parts(name) is not None for name in [*call.files, *(text.decode(errors='replace') for text in call.texts[:2])]):
            raise AssertionError(f'{name} is not in this model: {call}')

    def _cut(self, at: int, file: File, size: int, name: str) -> None:
        self._did(Cut(at, file, size), name)
        self.sizes[file] = size

    def _sync(self, node: File | Folder | None, before: int) -> None:
        """What was done to this file, or to the names in this folder (None: to anything), by calls
        that had finished when this one began, is on the disk from now on."""
        kept: list = []
        for change in self.open:
            if change.at >= before:
                kept.append(change)
            elif isinstance(change, Names):
                if node is None or any(folder is node for folder, _, _ in change.changes):
                    self._name(change, lambda folder: folder.names)
                else:
                    kept.append(change)
            elif node is None or change.file is node:
                change.file.data = _changed(change.file.data, change)
            else:
                kept.append(change)
        self.open = kept

    @staticmethod
    def _name(change: Names, names) -> None:
        for folder, name, node in change.changes:
            if node is None:
                names(folder).pop(name, None)
            else:
                names(folder)[name] = node

    def after(self, changes: list) -> dict[str, bytes | Link | None]:
        """The tree with these changes on the disk and no others: name -> content, None for a folder."""
        data: dict[File, bytes] = {}
        names: dict[Folder, dict] = {}
        for change in changes:
            if isinstance(change, Names):
                self._name(change, lambda folder: names.setdefault(folder, dict(folder.names)))
            else:
                data[change.file] = _changed(data.get(change.file, change.file.data), change)
        tree: dict[str, bytes | Link | None] = {}

        def walk(folder: Folder, path: str) -> None:
            for name, node in names.get(folder, folder.names).items():
                if isinstance(node, Folder):
                    tree[path + name] = None
                    walk(node, path + name + '/')
                elif isinstance(node, Link):
                    tree[path + name] = node
                else:
                    tree[path + name] = data.get(node, node.data)
        walk(self.root, '')
        return tree


def _changed(data: bytes, change: Write | Cut) -> bytes:
    if isinstance(change, Cut):
        return data[:change.size].ljust(change.size, b'\0')
    return data[:change.offset].ljust(change.offset, b'\0') + change.data + data[change.offset + len(change.data):]


def _torn(change: Write, rng: random.Random) -> list[Write]:
    """What may be left of a write that the power loss interrupts: some of its sectors, its first
    bytes, or its length without its content."""
    data, how = change.data, rng.randrange(3)
    if how == 0:
        return [Write(change.at, change.file, change.offset, data[:rng.randrange(len(data))])]
    if how == 1:
        return [Write(change.at, change.file, change.offset, rng.choice([bytes(len(data)), rng.randbytes(len(data))]))]
    edges = [0, *range(SECTOR - change.offset % SECTOR, len(data), SECTOR), len(data)]
    return [Write(change.at, change.file, change.offset + begin, data[begin:end])
            for begin, end in zip(edges, edges[1:], strict=False) if rng.random() < 0.5]


def _choices(changes: list, rng: random.Random, more: int) -> Iterator[list]:
    count = len(changes)
    every = range(count) if count <= 60 else sorted(rng.sample(range(count), 60))
    yield []
    yield changes
    for n in every:
        yield changes[:n]                      # the process was killed here, or the disk kept the order
        yield changes[:n] + changes[n + 1:]    # this one was lost
        yield [changes[n]]                     # and here only this one arrived
        if isinstance(changes[n], Write) and changes[n].data:
            yield changes[:n] + _torn(changes[n], rng)
            yield changes[:n] + _torn(changes[n], rng) + changes[n + 1:]
    for _ in range(more if count > 1 else 0):
        share = rng.random()
        yield [change for change in changes if rng.random() < share]


def is_shared_memory(name: str) -> bool:
    """SQLite's index of its log: programs write to it through memory, which strace does not see,
    and SQLite makes it anew after a power loss, whatever is in it."""
    return name.endswith('-shm')


def states(root: Path, before: Path, trace: Path, rng: random.Random, more: int = 20,
           ) -> Iterator[tuple[dict[str, bytes | Link | None], list[str]]]:
    """Each folder that a power loss during this recording can leave (once), with all lines that the
    program had printed by then in some history that leads to it. What it prints first is what
    shows where it prints: the programs that it starts print into pipes of their own."""
    disk, said, changed, out = Disk(root, before), [], 0, None
    found: dict[bytes, tuple[dict[str, bytes | Link | None], int]] = {}

    def collect() -> None:
        nonlocal changed
        changed = 0
        changes = [change for change in disk.open if isinstance(change, Names) or change.file not in shared]
        for chosen in _choices(changes, rng, more):
            tree = disk.after(chosen)
            for name in tree:
                if is_shared_memory(name):
                    tree[name] = rng.choice([b'', bytes(32768), rng.randbytes(32768)])
            digest = hashlib.sha256(repr([(name, hashlib.sha256(data).digest() if isinstance(data, bytes) else data)
                                          for name, data in sorted(tree.items()) if not is_shared_memory(name)]).encode())
            found[digest.digest()] = (tree, len(said))

    shared: set[File] = set()
    for at, call in enumerate(_calls(trace)):
        printed = call.name == 'write' and call.files[0] == (out or call.files[0]) and re.match(r'1\b', call.plain.strip())
        if printed:
            out = call.files[0]
        # Before anything is confirmed, to the disk, to whoever reads this, or to another machine.
        if printed or call.name in ('fsync', 'fdatasync', 'syncfs', 'sync') or changed and any(
                name.startswith(f'{root}/{ELSEWHERE}/') for name in (*call.files, *map(os.fsdecode, call.texts[:2]))):
            collect()
        if printed:
            said += call.texts[0].decode().splitlines()
            collect()
            continue
        before_it = len(disk.open)
        disk.play(at, call)
        changed += len(disk.open) > before_it
        if call.name in ('open', 'openat') and is_shared_memory(call.files[-1]) and disk._parts(call.files[-1]) is not None:
            shared.add(disk._named(call.files[-1]))
    collect()
    for tree, lines in found.values():
        yield tree, said[:lines]


def left_by(root: Path, before: Path, trace: Path) -> list[str]:
    """What is in the folder after a program was killed, and should not be if this model is right about
    what each call does; and what is missing there."""
    disk = Disk(root, before)
    for at, call in enumerate(_calls(trace)):
        disk.play(at, call)
    said = {name: data for name, data in disk.after(disk.open).items() if not is_shared_memory(name)}
    real = {path.relative_to(root).as_posix(): Link(os.readlink(path)) if path.is_symlink() else
            None if path.is_dir() else path.read_bytes() for path in root.rglob('*') if not is_shared_memory(path.name)}
    return sorted(name for name in {*said, *real} if (name in said, said.get(name)) != (name in real, real.get(name)))


def lay_out(tree: dict[str, bytes | Link | None], folder: Path) -> Path:
    """Write such a state into an empty folder."""
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(mode=0o700)
    for name, data in tree.items():
        path = folder / name
        if data is None:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        elif isinstance(data, Link):
            path.symlink_to(data.target)
        else:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'wb') as handle:
                handle.write(data)
    return folder
