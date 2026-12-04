#!/usr/bin/env python3
"""Fuzz target: RFC 3161 time-stamp tokens through the independent verifier.

    python fuzz/fuzz_timestamp.py -max_total_time=60

Seeds are the real DigiCert, Sectigo, GlobalSign and SSL.com tokens in tests/data/tsa
(and granted responses wrapping them). Fails if `verify_token` or `token_from_response`
raises anything but TimestampError, or if `verify_token` ACCEPTS a token whose signed
content (time, serial, policy, signer certificate) is not exactly that of one of the
genuine tokens: the fuzzer holds no TSA key, so that would be a forgery.

Plain byte flips mostly break the outermost DER length and stop at the first parse, so
`DerMutator` parses the token into its TLV tree and mutates that (delete, duplicate,
swap, retag, graft a subtree from another TSA's token, edit a primitive), re-encoding
every length; part of the time it falls back to libFuzzer's byte mutations, which keeps
the DER reader itself under test.
"""
from __future__ import annotations

import random
import sys
from typing import Any

import atheris

import _harness

sys.path.insert(0, str(_harness.ROOT / 'verifier'))
with atheris.instrument_imports(include=['rf_timestamp']):
    import rf_timestamp

FIXTURES = _harness.ROOT / 'tests' / 'data' / 'tsa'
DIGEST = bytes.fromhex('f8e966b2455a042fa9a8ad0e24791d93834fd84477bf12f1ef1f30090f8f2a8d')
ROOTS = rf_timestamp.load_roots()
TOKENS = [(FIXTURES / f'{name}.tst').read_bytes() for name in ('digicert', 'sectigo', 'globalsign', 'sslcom')]
KEYS = ('gen_time', 'serial', 'policy', 'nonce', 'tsa_certificate_sha256')
GENUINE = {tuple(rf_timestamp.verify_token(token, DIGEST, ROOTS)[k] for k in KEYS) for token in TOKENS}
TAGS = (0x01, 0x02, 0x04, 0x05, 0x06, 0x18, 0x30, 0x31, 0x80, 0xA0, 0xA1, 0xA3)


def _tlv(tag: int, body: bytes) -> bytes:
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(size)]) + size + body


def _response(token: bytes) -> bytes:
    return _tlv(0x30, _tlv(0x30, b'\x02\x01\x00') + token)


# A TLV tree: [tag, children (list) or body (bytes)].
def _tree(node) -> list[Any]:
    if node.tag & 0x20:
        try:
            return [node.tag, [_tree(child) for child in node.children()]]
        except rf_timestamp.TimestampError:
            pass
    return [node.tag, node.body]


def _encode(tree: list[Any]) -> bytes:
    tag, value = tree
    body = b''.join(_encode(child) for child in value) if isinstance(value, list) else value
    return _tlv(tag, body)


def _nodes(tree: list[Any], out: list[list[Any]]) -> list[list[Any]]:
    out.append(tree)
    if isinstance(tree[1], list):
        for child in tree[1]:
            _nodes(child, out)
    return out


DONORS = _nodes(_tree(rf_timestamp._parse(TOKENS[0])), [])
for _token in TOKENS[1:]:
    _nodes(_tree(rf_timestamp._parse(_token)), DONORS)
PRIMITIVES = [node[1] for node in DONORS if isinstance(node[1], bytes)]


class DerMutator:
    def __call__(self, data: bytes, max_size: int, seed: int) -> bytes:
        rng = random.Random(seed)
        if rng.random() < 0.25:
            return atheris.Mutate(data, max_size)
        try:
            root = _tree(rf_timestamp._parse(data))
        except rf_timestamp.TimestampError:
            return atheris.Mutate(data, max_size)
        for _ in range(rng.choice((1, 1, 1, 2, 3))):
            self._mutate(rng.choice(_nodes(root, [])), rng)
        out = _encode(root)
        return out if len(out) <= max_size else atheris.Mutate(data, max_size)

    @staticmethod
    def _mutate(node: list[Any], rng: random.Random) -> None:
        choice = rng.randrange(8)
        if choice == 0:
            node[0] = rng.choice(TAGS)
        elif choice == 1:  # graft: a subtree from any genuine token (another TSA's cert, attrs, ...)
            donor = rng.choice(DONORS)
            node[0], node[1] = donor[0], _tree(rf_timestamp._parse(_encode(donor)))[1]
        elif isinstance(node[1], list) and node[1]:
            children = node[1]
            index = rng.randrange(len(children))
            if choice == 2:
                del children[index]
            elif choice == 3:
                children.insert(index, _tree(rf_timestamp._parse(_encode(children[rng.randrange(len(children))]))))
            elif choice == 4:
                other = rng.randrange(len(children))
                children[index], children[other] = children[other], children[index]
            else:
                children.append(_tree(rf_timestamp._parse(_encode(rng.choice(DONORS)))))
        elif isinstance(node[1], bytes):
            body = bytearray(node[1])
            if choice in (2, 3) and body:
                body[rng.randrange(len(body))] ^= 1 << rng.randrange(8)
            elif choice == 4:
                body = body[:rng.randrange(len(body) + 1)]
            elif choice == 5:
                body += bytes(rng.randrange(256) for _ in range(rng.randint(1, 4)))
            elif choice == 6:
                body = bytearray(rng.choice((b'', b'\x00', b'\xff', b'\x80', b'\x01' * 20)))
            else:
                body = bytearray(rng.choice(PRIMITIVES))
            node[1] = bytes(body)


def _accept(token: bytes) -> None:
    try:
        result = rf_timestamp.verify_token(token, DIGEST, ROOTS)
    except rf_timestamp.TimestampError:
        return
    signed = tuple(result[k] for k in KEYS)
    if signed not in GENUINE:
        raise AssertionError(f'a token with altered signed content was accepted: {result}')


def test_one_input(data: bytes) -> None:
    _accept(data)
    try:
        token = rf_timestamp.token_from_response(data)
    except rf_timestamp.TimestampError:
        return
    _accept(token)


if __name__ == '__main__':
    _harness.run(test_one_input, [*TOKENS, *(_response(t) for t in TOKENS)], DerMutator())
