#!/usr/bin/env python3
"""Fuzz target: RFC 3161 time-stamp tokens through the independent verifier.

    python fuzz/fuzz_timestamp.py -max_total_time=60

Seeds are the real DigiCert, Sectigo, GlobalSign and SSL.com tokens in tests/data/tsa
(and granted responses wrapping them). Fails if `verify_token` or `token_from_response`
raises anything but TimestampError, or if `verify_token` ACCEPTS a token whose signed
content (time, serial, policy, signer certificate) is not exactly that of one of the
genuine tokens: the fuzzer holds no TSA key, so that would be a forgery.

Inputs are mutated by fuzz/_der.py's structure-aware DER mutator, which grafts
subtrees from the four authorities' tokens into one another.
"""
from __future__ import annotations

import sys

import atheris

import _der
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


def _response(token: bytes) -> bytes:
    return _der.tlv(0x30, _der.tlv(0x30, b'\x02\x01\x00') + token)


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
    _harness.run(test_one_input, [*TOKENS, *(_response(t) for t in TOKENS)],
                 _der.DerMutator(rf_timestamp._parse, rf_timestamp.TimestampError, TOKENS))
