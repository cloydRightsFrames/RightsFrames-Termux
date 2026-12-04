#!/usr/bin/env python3
"""Fuzz target: the reference witness and the witnessed-checkpoint verifier.

    python fuzz/fuzz_witness.py -max_total_time=60

The first byte of each input picks what is attacked; the rest is the attacker's data.

  witness   (first byte % 4 is 0, 1 or 2) an add-checkpoint request body, sent to a
            reference witness (verifier/rf_witness.py) that has cosigned nothing, the
            genuine log's checkpoint of size 3, or of size 8. Fails if add_checkpoint
            raises, or COSIGNS anything but a checkpoint of the genuine log that extends
            what the witness cosigned before: the fuzzer holds no log key.
  verifier  (first byte % 4 == 3) a checkpoint note, checked against the genuine anchors
            with verify_rightsframes_checkpoint, requiring the log's signature and the
            witness's cosignature. Fails if it raises anything but ValueError, or ACCEPTS
            a note whose checkpoint is not one of the genuine log's: the fuzzer holds no
            key at all.

Every key, leaf and clock is fixed, so a failing input reproduces on any machine:

    python fuzz/fuzz_witness.py path/to/crash-file

Notes and requests are lines of text, so `LineMutator` mostly mutates lines (delete,
duplicate, swap, graft one from a genuine document, change a number, flip a bit inside
a base64 signature or proof) and falls back to libFuzzer's byte mutations part of the
time, which keeps the parsers themselves under test.
"""
from __future__ import annotations

import atexit
import base64
import binascii
import hashlib
import os
import random
import re
import shutil
import sys
import tempfile
from pathlib import Path

import atheris

import _harness

sys.path.insert(0, str(_harness.ROOT / 'verifier'))
with atheris.instrument_imports(include=['rf_witness']):
    import rf_witness
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

NOW = 1_800_000_000
LEAVES = [hashlib.sha256(f'rf fuzz anchor {i}'.encode()).hexdigest() for i in range(8)]
ORIGIN = rf_witness.ORIGIN_PREFIX + LEAVES[0]
LOG_KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b'rf fuzz log key').digest())
WITNESS_KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b'rf fuzz witness key').digest())


def _raw(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


LOG_RAW = _raw(LOG_KEY)
LOG_VKEY = rf_witness.vkey(ORIGIN, rf_witness.ALG_ED25519, LOG_RAW)
LOG_HASH = rf_witness.key_hash(ORIGIN, rf_witness.ALG_ED25519, LOG_RAW)


def _text(size: int) -> bytes:
    root = rf_witness.merkle_root([bytes.fromhex(leaf) for leaf in LEAVES[:size]])
    return f'{ORIGIN}\n{size}\n{base64.b64encode(root).decode()}\n'.encode()


GENUINE = {_text(size): size for size in range(1, len(LEAVES) + 1)}


def _note(size: int) -> bytes:
    text = _text(size)
    return text + b'\n' + rf_witness.signature_line(ORIGIN, LOG_HASH, LOG_KEY.sign(text))


# RFC 6962 section 2.1.2 consistency proofs, written here from the RFC (not taken from the
# node), so the witness's verify_consistency is checked against a second implementation.
def _mth(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return hashlib.sha256(b'\x00' + leaves[0]).digest()
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(b'\x01' + _mth(leaves[:split]) + _mth(leaves[split:])).digest()


def _subproof(old: int, leaves: list[bytes], complete: bool) -> list[bytes]:
    if old == len(leaves):
        return [] if complete else [_mth(leaves)]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    if old <= split:
        return _subproof(old, leaves[:split], complete) + [_mth(leaves[split:])]
    return _subproof(old - split, leaves[split:], False) + [_mth(leaves[:split])]


def _request(old: int, size: int) -> bytes:
    leaves = [bytes.fromhex(leaf) for leaf in LEAVES[:size]]
    proof = _subproof(old, leaves, True) if 0 < old <= size else []
    lines = [f'old {old}'] + [base64.b64encode(node).decode() for node in proof]
    return ('\n'.join(lines) + '\n\n').encode() + _note(size)


# A witness that trusts the genuine log, with a fixed key and clock.
WORK = Path(tempfile.mkdtemp(prefix='rf-fuzz-witness-'))
atexit.register(shutil.rmtree, WORK, ignore_errors=True)
WITNESS_DIR = WORK / 'witness'
rf_witness.init_witness(WITNESS_DIR, 'witness.fuzz/w1')
KEY_PATH = WITNESS_DIR / rf_witness.KEY_NAME
KEY_PATH.unlink()
_fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(_fd, 'wb') as _handle:
    _handle.write(WITNESS_KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
rf_witness.add_log(WITNESS_DIR, LOG_VKEY, qpd=1_000_000)  # _reset() clears the day's count too
WITNESS = rf_witness.Witness(WITNESS_DIR, clock=lambda: NOW)
STATE = WITNESS._state_path(ORIGIN)
WITNESS_PUBLIC = rf_witness.parse_vkey(WITNESS.vkey, (rf_witness.ALG_COSIGNATURE_V1,))

# The states each run starts from: nothing cosigned, size 3 cosigned, size 8 cosigned.
STARTS: list[tuple[int, bytes | None]] = [(0, None)]
for _old, _size in ((0, 3), (3, 8)):
    _status, _, _line = WITNESS.add_checkpoint(_request(_old, _size))
    assert _status == 200, (_status, _line)
    STARTS.append((_size, STATE.read_bytes()))
COSIGNED = [start for _, start in STARTS if start]


def _reset(state: bytes | None) -> None:
    if state is None:
        STATE.unlink(missing_ok=True)
    else:
        STATE.write_bytes(state)
    WITNESS._recent.clear()


def _witness(index: int, body: bytes) -> None:
    start_size, start_state = STARTS[index]
    _reset(start_state)
    status, _content_type, answer = WITNESS.add_checkpoint(body)
    if status != 200:
        return
    old, _proof, note = rf_witness.parse_add_checkpoint(body)
    text, _signatures = rf_witness.parse_note(note)
    if text not in GENUINE:
        raise AssertionError(f'the witness cosigned a checkpoint the log never signed: {text!r}')
    if GENUINE[text] < start_size or old != start_size:
        raise AssertionError(f'the witness cosigned size {GENUINE[text]} (old {old}) after size {start_size}')
    [(name, kid, sig)] = rf_witness.parse_signatures(answer)
    if (name, kid) != (WITNESS.name, WITNESS.key_hash) or rf_witness.verify_cosignature(
            text, WITNESS.public, sig) != NOW:
        raise AssertionError(f'the witness answered with a line that is not its cosignature: {answer!r}')


def _verifier(note: bytes) -> None:
    try:
        result = rf_witness.verify_rightsframes_checkpoint(
            note, LEAVES, log_public_raw=LOG_RAW, witnesses=[WITNESS_PUBLIC], quorum=1, now=NOW)
    except ValueError:
        return
    text, _signatures = rf_witness.parse_note(note)
    if text not in GENUINE or result['size'] != GENUINE[text]:
        raise AssertionError(f'a checkpoint the log never signed was accepted: {text!r}')


def test_one_input(data: bytes) -> None:
    if not data:
        return
    mode = data[0] % 4
    if mode == 3:
        _verifier(data[1:])
    else:
        _witness(mode, data[1:])


SEEDS = ([bytes([0]) + _request(0, size) for size in (1, 3, 8)]
         + [bytes([1]) + _request(3, size) for size in (3, 4, 8)] + [bytes([1]) + _request(0, 5)]
         + [bytes([2]) + _request(8, 8), bytes([2]) + _request(3, 8)]
         + [bytes([3]) + state for state in COSIGNED] + [bytes([3]) + _note(5)])
DONOR_LINES = sorted({line for seed in SEEDS for line in seed[1:].split(b'\n')})
NUMBER = re.compile(rb'\d+')
NUMBERS = (b'0', b'1', b'2', b'3', b'7', b'8', b'9', b'63', b'64', b'00', b'-1', b'18446744073709551616')


def _flip_base64(line: bytes, rng: random.Random) -> bytes:
    head, _, token = line.rpartition(b' ')
    try:
        raw = bytearray(base64.b64decode(token, validate=True))
    except (binascii.Error, ValueError):
        return line
    if raw:
        raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
    encoded = base64.b64encode(bytes(raw))
    return head + b' ' + encoded if head else encoded


class LineMutator:
    def __call__(self, data: bytes, max_size: int, seed: int) -> bytes:
        rng = random.Random(seed)
        if len(data) < 2 or rng.random() < 0.25:
            return atheris.Mutate(data, max_size)
        mode, lines = data[:1], data[1:].split(b'\n')
        for _ in range(rng.choice((1, 1, 1, 2, 3))):
            index = rng.randrange(len(lines))
            choice = rng.randrange(8)
            if choice == 0 and len(lines) > 1:
                del lines[index]
            elif choice == 1:
                lines.insert(index, lines[rng.randrange(len(lines))])
            elif choice == 2:
                other = rng.randrange(len(lines))
                lines[index], lines[other] = lines[other], lines[index]
            elif choice == 3:
                lines[index] = rng.choice(DONOR_LINES)
            elif choice == 4:
                matches = list(NUMBER.finditer(lines[index]))
                if matches:
                    match = rng.choice(matches)
                    lines[index] = lines[index][:match.start()] + rng.choice(NUMBERS) + lines[index][match.end():]
            elif choice == 5:
                lines[index] = _flip_base64(lines[index], rng)
            elif choice == 6:
                lines[index] = lines[index][:rng.randrange(len(lines[index]) + 1)]
            else:
                mode = bytes([rng.randrange(4)])
        out = mode + b'\n'.join(lines)
        return out if len(out) <= max_size else atheris.Mutate(data, max_size)


if __name__ == '__main__':
    _harness.run(test_one_input, SEEDS, LineMutator())
