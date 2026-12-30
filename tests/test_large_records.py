"""A node keeps to little memory at any size of its record, and every shortcut it takes is checked.

The checks, the anchors, the proofs and the bundle read the ledger as a stream; the anchor log is
never held in memory; and proofs come from subtree roots that a process keeps. None of the three
may change what is accepted, refused or signed.
"""
from __future__ import annotations

import contextlib
import gc
import hashlib
import importlib.util
import json
import os
import random
import sqlite3
import sys
import tracemalloc
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'core'))
import rf_anchorlog  # noqa: E402
import rf_consistency  # noqa: E402
import rf_core  # noqa: E402
import rf_cose  # noqa: E402
import rf_merkle  # noqa: E402
import rf_merkle_tiles  # noqa: E402
import rf_receipt  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


exporter = _load('rf_export_large', 'tools/rf_export_evidence.py')
verifier = _load('rf_verify_large', 'verifier/rf_verify.py')
needs_pq = pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA-65')


@pytest.fixture
def node(tmp_path, monkeypatch):
    base = tmp_path / 'node'
    monkeypatch.setenv('RF_PQ_SIGNING', 'auto')
    for name, value in (('DATA_DIR', base), ('DB_PATH', base / 'ledger.db'),
                        ('PRIVATE_KEY_PATH', base / 'signing_key.pem'),
                        ('PUBLIC_KEY_PATH', base / 'signing_key.pub.pem'),
                        ('KEY_ID_PATH', base / 'signing_key.id'),
                        ('ANCHOR_PATH', base / 'anchors.jsonl'),
                        ('LOCK_PATH', base / 'anchors.lock')):
        monkeypatch.setattr(rf_core, name, value)
    rf_core.init_db()
    return base


def _fill(count):
    """Append `count` entries in one transaction, as append_entry would."""
    with rf_core.write_transaction() as conn:
        for _ in range(count):
            rf_core.append_entry_in(conn, 'evt', {'n': 1})


@contextlib.contextmanager
def _ledger():
    with contextlib.closing(sqlite3.connect(rf_core.DB_PATH)) as conn:
        yield conn
        conn.commit()


def _peak(function, *args):
    gc.collect()
    tracemalloc.start()
    try:
        result = function(*args)
        return tracemalloc.get_traced_memory()[1], result
    finally:
        tracemalloc.stop()


# ---------------------------------------------------------------- memory


@needs_pq
def test_memory_does_not_grow_with_the_ledger(node, tmp_path):
    work = {
        'check': lambda size: rf_core.verify_node(),
        'chain': lambda size: rf_core.verify_chain(),
        'anchors': lambda size: rf_core.verify_anchors(),
        'existing': lambda size: rf_core.verify_existing_ledger(),
        'anchor': lambda size: rf_core.create_anchor(),
        'export': lambda size: exporter.export_bundle(node, tmp_path / f'{size}.zip'),
        'receipt': lambda size: rf_receipt.build_receipt(node, size // 2),
        'consistency': lambda size: rf_consistency.build_consistency_proof(node, 1),
    }
    _fill(1000)
    rf_core.create_anchor()
    peaks = {}
    for size, more in ((2000, 1000), (20000, 18000)):
        _fill(more)
        rf_core.create_anchor()
        for name, function in work.items():
            peaks[name, size] = _peak(function, size)[0]
    for name in work:
        assert peaks[name, 20000] < peaks[name, 2000] + 300_000, (name, peaks)
    assert rf_core.verify_node() == ((True, 'verified 20000 entries'), (True, 'verified 5 anchors'))


def test_memory_does_not_grow_with_the_anchor_log(tmp_path):
    path = tmp_path / 'anchors.jsonl'
    path.write_bytes(b''.join(b'{"seq":%d,"slh_signature":"%s"}\n' % (seq, b'A' * 40000)
                              for seq in range(1, 501)))
    peak, count = _peak(lambda: sum(1 for _ in rf_anchorlog.AnchorLog(path)))
    assert count == 500 and path.stat().st_size > 20_000_000 and peak < 4_000_000


# ----------------------------------------------------- one read, two results


def _spoil(statement, *values):
    with _ledger() as conn:
        conn.execute(statement, values)


SPOILED = {
    'nothing': lambda: None,
    'payload': lambda: _spoil('UPDATE ledger_entries SET payload = \'{"n":2}\' WHERE id = 3'),
    'payload that is no JSON': lambda: _spoil("UPDATE ledger_entries SET payload = '{' WHERE id = 3"),
    'hash': lambda: _spoil('UPDATE ledger_entries SET entry_hash = ? WHERE id = 3', 'f' * 64),
    'hash that is no hash': lambda: _spoil("UPDATE ledger_entries SET entry_hash = 'x' WHERE id = 3"),
    'hash beyond ASCII': lambda: _spoil('UPDATE ledger_entries SET entry_hash = ? WHERE id = 3', 'é' * 64),
    'hash as a blob': lambda: _spoil('UPDATE ledger_entries SET entry_hash = ? WHERE id = 3', b'\xff' * 32),
    'anchored head': lambda: _spoil('UPDATE ledger_entries SET entry_hash = ? WHERE id = 5', 'e' * 64),
    'anchored entry missing': lambda: _spoil('DELETE FROM ledger_entries WHERE id = 5'),
    'entry missing before an anchor': lambda: _spoil('DELETE FROM ledger_entries WHERE id = 2'),
    'tail cut off': lambda: _spoil('DELETE FROM ledger_entries WHERE id > 6'),
    'everything gone': lambda: _spoil('DELETE FROM ledger_entries'),
    'text that is no text': lambda: _spoil("UPDATE ledger_entries SET entry_type = CAST(x'ff' AS TEXT) WHERE id = 3"),
    'no table': lambda: _spoil('ALTER TABLE ledger_entries RENAME TO other'),
}


@pytest.mark.parametrize('how', SPOILED)
@needs_pq
def test_one_read_says_what_two_said(node, how):
    _fill(5)
    rf_core.create_anchor()
    _fill(3)
    rf_core.create_anchor()
    SPOILED[how]()
    chain, anchors = rf_core.verify_node()
    assert (chain, anchors) == (rf_core.verify_chain(), rf_core.verify_anchors())
    assert (chain[0] and anchors[0]) == (how == 'nothing')
    if how != 'nothing':
        with pytest.raises(ValueError, match='ledger'):
            rf_core.create_anchor()
        assert len(rf_core._read_anchors()) == 2


@needs_pq
def test_what_verify_node_says_of_a_changed_ledger(node):
    """The chain names the first entry that is wrong; the anchors are compared with what is stored."""
    _fill(5)
    rf_core.create_anchor()
    _fill(3)
    anchor = rf_core.create_anchor()
    SPOILED['payload']()
    assert rf_core.verify_node() == ((False, 'hash mismatch at 3'), (True, 'verified 2 anchors'))
    SPOILED['hash']()
    assert rf_core.verify_node() == ((False, 'hash mismatch at 3'), (False, 'merkle root mismatch at anchor 1'))
    SPOILED['anchored head']()
    assert rf_core.verify_node()[1] == (False, 'anchor 1 ledger head differs from ledger entry 5')
    SPOILED['tail cut off']()
    assert rf_core.verify_node()[1] == (False, 'anchor 1 ledger head differs from ledger entry 5')
    assert anchor['ledger_count'] == 8


def test_a_node_without_anchors_or_with_a_torn_log(node, monkeypatch):
    monkeypatch.setenv('RF_PQ_SIGNING', 'off')
    assert rf_core.verify_node() == ((True, 'verified 0 entries'), (True, 'no anchors'))
    _fill(2)
    assert rf_core.verify_node() == ((True, 'verified 2 entries'), (True, 'no anchors'))
    rf_core.create_anchor()
    with rf_core.ANCHOR_PATH.open('ab') as log:
        log.write(b'{"seq":2')
    assert rf_core.verify_node() == ((True, 'verified 2 entries'), (False, rf_core.ANCHOR_TORN_MESSAGE))
    assert rf_core.verify_anchor_log() == (False, rf_core.ANCHOR_TORN_MESSAGE)


# ----------------------------------------------------------- the anchor log


def test_the_log_is_a_sequence_of_its_lines(tmp_path):
    path = tmp_path / 'anchors.jsonl'
    assert len(rf_anchorlog.AnchorLog(path)) == 0 and list(rf_anchorlog.AnchorLog(path)) == []
    path.write_bytes(b'\n  \n{"seq":1}\r\n{"seq":2}\n\n{"seq":3}\n{"seq":')
    log = rf_anchorlog.AnchorLog(path)
    assert log.torn and len(log) == 3 and log
    assert list(log) == [{'seq': 1}, {'seq': 2}, {'seq': 3}] == list(reversed(list(reversed(log))))
    assert log[0] == log[-3] == {'seq': 1} and log[2] == log[-1] == {'seq': 3}
    assert log[1:] == [{'seq': 2}, {'seq': 3}] and log[5:9] == [] and log[::2] == [{'seq': 1}, {'seq': 3}]
    assert list(log.span(1, 9)) == [{'seq': 2}, {'seq': 3}] and list(log.span(2, 1)) == []
    for index in (3, -4):
        with pytest.raises(IndexError):
            log[index]


@pytest.mark.parametrize('chunk', [1, 7, 64, 1024 * 1024])
def test_lines_are_found_wherever_a_read_ends(tmp_path, monkeypatch, chunk):
    monkeypatch.setattr(rf_anchorlog, 'CHUNK_BYTES', chunk)
    path = tmp_path / 'anchors.jsonl'
    rnd = random.Random(chunk)
    lines = [rnd.choice([b'', b'   ', b'{"seq":%d}' % n, b' {"pad":"%s"}\t' % (b'x' * rnd.randrange(300))])
             for n in range(200)]
    path.write_bytes(b'\n'.join(lines) + b'\n')
    log = rf_anchorlog.AnchorLog(path)
    assert list(log) == [json.loads(line) for line in lines if line.strip()] and not log.torn
    path.write_bytes(b'\n'.join(lines) + b'\n   ')
    assert rf_anchorlog.AnchorLog(path).torn  # as before: every append ends with a newline
    assert rf_anchorlog.torn_fragment(path) == b'   '


def test_the_limits_of_the_log(tmp_path, monkeypatch):
    path = tmp_path / 'anchors.jsonl'
    full = b'{"pad":"%s"}' % (b'x' * (rf_anchorlog.MAX_LINE_BYTES - 11))
    assert len(full) == rf_anchorlog.MAX_LINE_BYTES - 1
    path.write_bytes(b'{}\n' + full + b'\n')
    assert len(rf_anchorlog.AnchorLog(path)) == 2
    for tail in (b'x' + full + b'\n', b'x' * (rf_anchorlog.MAX_LINE_BYTES + 1), b' ' + full + b'\n'):
        path.write_bytes(b'{}\n' + tail)
        with pytest.raises(rf_anchorlog.AnchorLogError, match='anchor line too large at 2'):
            rf_anchorlog.AnchorLog(path)
    for line, reason in ((b'nothing\n', 'is not JSON at 2'), (b'\xff\xfe\n', 'is not JSON at 2'),
                         (b'[1]\n', 'is not an object at 2'), (b'[' * 200_000 + b'\n', 'is not JSON at 2')):
        path.write_bytes(b'{}\n' + line + b'{}\n')
        log = rf_anchorlog.AnchorLog(path)
        assert log[0] == log[2] == {}
        for look in (lambda: list(log), lambda: log[1]):
            with pytest.raises(rf_anchorlog.AnchorLogError, match=reason):
                look()
    path.write_bytes(b'{}\n' * 3)
    monkeypatch.setattr(rf_anchorlog, 'MAX_ANCHORS', 2)
    with pytest.raises(rf_anchorlog.AnchorLogError, match='exceeds maximum length'):
        rf_anchorlog.AnchorLog(path)
    monkeypatch.setattr(rf_anchorlog, 'MAX_BYTES', 8)
    with pytest.raises(rf_anchorlog.AnchorLogError, match='exceeds maximum size'):
        rf_anchorlog.AnchorLog(path)


def test_a_process_that_shows_the_log_again_reads_only_what_is_new(tmp_path, monkeypatch):
    path = tmp_path / 'anchors.jsonl'
    assert len(rf_anchorlog.shown(path)) == 0
    path.write_bytes(b'{"seq":1}\n')
    first = rf_anchorlog.shown(path)
    assert list(first) == [{'seq': 1}] and rf_anchorlog.shown(path) is first
    indexed = []
    real = rf_anchorlog.AnchorLog._add
    monkeypatch.setattr(rf_anchorlog.AnchorLog, '_add', lambda self, *args: indexed.append(args) or real(self, *args))
    with path.open('ab') as log:
        log.write(b'{"seq":2}\n{"seq"')
    grown = rf_anchorlog.shown(path)
    assert list(grown) == [{'seq': 1}, {'seq': 2}] and grown.torn and len(indexed) == 1
    assert list(first) == [{'seq': 1}]  # what was handed out does not change
    with path.open('r+b') as log:  # repaired in place, then anchored again
        log.truncate(20)
        log.seek(20)
        log.write(b'{"seq":3}\n')
    assert [item['seq'] for item in rf_anchorlog.shown(path)] == [1, 2, 3] and len(indexed) == 2


@pytest.mark.parametrize('in_place', [False, True])
def test_another_log_in_the_same_place_is_read_from_the_start(tmp_path, in_place):
    path = tmp_path / 'anchors.jsonl'
    path.write_bytes(b'{"seq":1}\n{"seq":2}\n')
    assert len(rf_anchorlog.shown(path)) == 2
    other = b'{"a":0}\n{"b":1}\n{"c":22222222}\n'
    if in_place:
        with path.open('r+b') as log:
            log.write(other)
    else:
        path.with_suffix('.new').write_bytes(other)
        os.replace(path.with_suffix('.new'), path)
    assert list(rf_anchorlog.shown(path)) == [{'a': 0}, {'b': 1}, {'c': 22222222}]
    path.unlink()
    assert len(rf_anchorlog.shown(path)) == 0


def test_a_torn_log_is_repaired_where_it_is_torn(node, monkeypatch):
    monkeypatch.setenv('RF_PQ_SIGNING', 'off')
    monkeypatch.setattr(rf_anchorlog, 'CHUNK_BYTES', 50)
    _fill(1)
    rf_core.create_anchor()
    good, before = rf_core.ANCHOR_PATH.read_bytes(), rf_core.ANCHOR_PATH.stat()
    for fragment, action in ((b'{"seq":2,"created' + b'x' * 400, 'truncated'), (good[:-1], 'terminated')):
        with rf_core.ANCHOR_PATH.open('ab') as log:
            log.write(fragment)
        result = rf_core.repair_anchor_log()
        assert result['action'] == action and result['fragment_bytes'] == len(fragment)
        assert Path(result['quarantine']).read_bytes() == fragment
        after = rf_core.ANCHOR_PATH.stat()
        assert after.st_ino == before.st_ino and after.st_mode == before.st_mode
        assert rf_core.ANCHOR_PATH.read_bytes() == (good if action == 'truncated' else good * 2)


def test_nothing_is_written_to_a_log_that_is_full(node, monkeypatch):
    monkeypatch.setenv('RF_PQ_SIGNING', 'off')
    _fill(1)
    rf_core.create_anchor()
    before = rf_core.ANCHOR_PATH.read_bytes()
    for name, value in (('MAX_ANCHORS', 1), ('MAX_ANCHOR_BYTES', len(before) * 2 - 10)):
        with monkeypatch.context() as limits:
            limits.setattr(rf_core, name, value)
            with pytest.raises(ValueError, match='the anchor log is full; nothing was written'):
                rf_core.create_anchor()
    assert rf_core.ANCHOR_PATH.read_bytes() == before
    assert rf_core.create_anchor()['seq'] == 2


# ------------------------------------------------------ proofs from subtrees


HASHES = [hashlib.sha256(str(n).encode()).hexdigest() for n in range(1300)]


@pytest.fixture
def hashes():
    with contextlib.closing(sqlite3.connect(':memory:')) as conn:
        conn.execute('CREATE TABLE ledger_entries (id INTEGER PRIMARY KEY, entry_hash TEXT)')
        conn.executemany('INSERT INTO ledger_entries VALUES (?, ?)', enumerate(HASHES, 1))
        yield conn


def test_subtrees_give_the_paths_that_the_entry_hashes_give(hashes):
    tree, rnd = rf_merkle_tiles.LedgerTree(), random.Random(9)
    for size in [0, 1, 2, 255, 256, 257, 511, 512, 513, 768, 1023, 1024, 1025, 1300] + rnd.sample(range(1300), 12):
        assert tree.root(hashes, size) == rf_merkle.merkle_root(HASHES[:size])
        for index in {0, size // 2, size - 1, rnd.randrange(size)} if size else ():
            assert tree.inclusion_path(hashes, size, index) == rf_merkle.inclusion_path(HASHES[:size], index)
        for first in {0, 1, size // 2, size, 256, 257, rnd.randrange(size + 1)}:
            if first <= size:
                assert tree.consistency_path(hashes, size, first) == rf_merkle.consistency_path(HASHES[:size], first)
    kept = sum(len(level) for level in tree._levels)
    assert kept == 32 * (5 + 2 + 1)  # the complete subtrees of 256, 512 and 1024 entries
    with pytest.raises(rf_merkle_tiles.LedgerTooShort, match='does not hold every entry'):
        tree.root(hashes, 1301)


@needs_pq
def test_proofs_after_the_ledger_was_put_back_or_changed(node):
    """Kept subtrees are thrown away when they no longer lead to a signed root, and what a
    process proves is what the independent verifier accepts."""
    _fill(600)
    first = rf_core.create_anchor()
    assert len(rf_receipt.build_receipt(node, 3)['inclusion_path']) == 10
    before = rf_core.DB_PATH.read_bytes()
    kept = rf_merkle_tiles._TREES[rf_core.DB_PATH]
    assert len(kept._levels[0]) == 2 * 32
    # Another ledger in the same place: other entries, another anchor log.
    _spoil('DELETE FROM ledger_entries')
    rf_core.ANCHOR_PATH.unlink()
    with rf_core.write_transaction() as conn:
        for number in range(700):
            rf_core.append_entry_in(conn, 'other', {'n': number})
    second = rf_core.create_anchor()
    receipt = rf_receipt.build_receipt(node, 3)
    assert receipt['anchor']['anchor_hash'] == second['anchor_hash'] != first['anchor_hash']
    path = node / 'receipt.json'
    path.write_bytes(rf_receipt.canonical_receipt(receipt))
    assert verifier.verify_receipt(str(path), pin_anchors=[(1, second['anchor_hash'])])['trust_level'] == 'anchor_pinned'
    # An entry that no longer is what was signed gets no receipt, kept subtrees or not.
    _spoil('UPDATE ledger_entries SET payload = \'{"n":0}\' WHERE id = 300')
    with pytest.raises(ValueError, match='entry 300 does not match its entry hash'):
        rf_receipt.build_receipt(node, 300)
    _spoil('UPDATE ledger_entries SET entry_hash = ? WHERE id = 300', 'f' * 64)
    for _ in range(2):  # the subtree kept from before would still have led to the signed root
        with pytest.raises(ValueError, match='entry 300 does not match its entry hash'):
            rf_receipt.build_receipt(node, 300)
    path.write_bytes(rf_receipt.canonical_receipt(rf_receipt.build_receipt(node, 4)))
    verifier.verify_receipt(str(path))
    kept.forget()  # as in a new process
    with pytest.raises(ValueError, match='does not match the Merkle root of anchor 1'):
        rf_receipt.build_receipt(node, 4)
    assert len(before) > 0


@needs_pq
def test_a_process_reads_the_ledger_once_for_many_proofs(node, monkeypatch):
    _fill(1100)
    rf_core.create_anchor()
    read = []
    real = rf_merkle_tiles._leaves_root
    monkeypatch.setattr(rf_merkle_tiles, '_leaves_root',
                        lambda ledger, lo, hi: read.append(hi - lo) or real(ledger, lo, hi))
    rf_receipt.build_receipt(node, 1)
    assert sum(read) >= 1024
    read.clear()
    for entry_id in (2, 500, 1000):
        rf_receipt.build_receipt(node, entry_id)
    assert sum(read) < 3 * 2 * 256
    _fill(300)
    rf_core.create_anchor()
    read.clear()
    proof = rf_consistency.build_consistency_proof(node, 1, 2)
    assert read.count(256) == 1 and sum(read) < 256 + 4 * 256  # one tile was new
    path = node / 'proof.json'
    path.write_bytes(rf_consistency.canonical_proof(proof))
    verifier.verify_consistency(str(path))


def test_no_more_than_a_few_ledgers_are_kept(tmp_path):
    for number in range(10):
        rf_merkle_tiles._tree_of(tmp_path / str(number))
        rf_anchorlog.shown(tmp_path / str(number))
    assert len(rf_merkle_tiles._TREES) == rf_merkle_tiles.LEDGERS_KEPT
    assert len(rf_anchorlog._LOGS) == rf_anchorlog.LOGS_KEPT


# --------------------------------------------------- COSE root signatures


@needs_pq
def test_an_interrupted_append_of_root_signatures_is_done_again(node):
    _fill(2)
    rf_core.create_anchor()
    assert rf_cose.sign_roots(rf_core)['signed'] == [1]
    path = node / rf_cose.SIDECAR_NAME
    first = path.read_bytes()
    _fill(2)
    rf_core.create_anchor()
    assert rf_cose.sign_roots(rf_core)['signed'] == [2]
    whole = path.read_bytes()
    assert whole.startswith(first) and whole.count(b'\n') == 2
    path.write_bytes(whole[:-30])
    assert sorted(rf_cose.read_roots(node)) == [1]
    result = rf_cose.sign_roots(rf_core)
    assert result['signed'] == [2] and result['stored'] == 2
    assert path.read_bytes().startswith(first) and sorted(rf_cose.read_roots(node)) == [1, 2]
    assert rf_cose.inclusion_receipts(node, 3)['cose']


# ------------------------------------------------------------- the bundle


@needs_pq
def test_a_bundle_for_a_large_database_has_the_large_form(node, tmp_path, monkeypatch):
    _fill(3)
    anchor = rf_core.create_anchor()
    exporter.export_bundle(node, tmp_path / 'small.zip')
    monkeypatch.setattr(exporter, 'ZIP64_FROM_DATABASE_BYTES', 0)
    manifest = exporter.export_bundle(node, tmp_path / 'large.zip')
    small, large = (zipfile.ZipFile(tmp_path / name).infolist() for name in ('small.zip', 'large.zip'))
    assert {item.create_version for item in small} == {20} and {item.create_version for item in large} == {45}
    assert [item.filename for item in large] == [item.filename for item in small]
    assert large[-1].filename == 'manifest.json' and set(manifest['files']) == {item.filename for item in large[:-1]}
    for item in large:
        assert item.external_attr == 0o600 << 16 and item.date_time == (1980, 1, 1, 0, 0, 0)
    for name in ('small.zip', 'large.zip'):
        report = verifier.verify_bundle(str(tmp_path / name), pin_anchors=[(1, anchor['anchor_hash'])])
        assert report['trust_level'] == 'anchor_pinned' and report['ledger_entries'] == 3


@needs_pq
def test_a_bundle_that_fails_half_way_leaves_nothing(node, tmp_path, monkeypatch):
    _fill(3)
    rf_core.create_anchor()
    out = tmp_path / 'bundle.zip'
    monkeypatch.setattr(exporter, '_canonical', lambda value: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        exporter.export_bundle(node, out)
    assert not out.exists()
    out.write_bytes(b'mine')
    with pytest.raises(FileExistsError):
        exporter.export_bundle(node, out)
    assert out.read_bytes() == b'mine'
