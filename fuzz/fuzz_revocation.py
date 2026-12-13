#!/usr/bin/env python3
"""Fuzz target: revocation evidence (OCSP responses and CRLs) through the independent
verifier, verifier/rf_timestamp.py.

    python fuzz/fuzz_revocation.py -max_total_time=60

OCSP responses and CRLs arrive from the network, so they are attacker-controlled input.
The seeds are genuine evidence about one fixed test token (tests/data/revocation, written
by its generate.py): good, delegated-responder and revoked-after OCSP responses, and good
and revoked-after CRLs. Each input is checked both as an OCSP response and as a CRL.
Fails if the verifier raises anything but TimestampError, or ACCEPTS evidence whose
verdict (status, times, reason, responder) is not exactly that of one of the genuine
seeds: the fuzzer holds no CA or responder key, so that would be a forgery.
"""
from __future__ import annotations

import hashlib
import sys

import atheris

import _der
import _harness

sys.path.insert(0, str(_harness.ROOT / 'verifier'))
with atheris.instrument_imports(include=['rf_timestamp']):
    import rf_timestamp

FIXTURES = _harness.ROOT / 'tests' / 'data' / 'revocation'
DIGEST = hashlib.sha256(b'rightsframes revocation evidence seed').digest()
ROOTS = rf_timestamp.load_roots(str(FIXTURES / 'roots.pem'))
TOKEN = (FIXTURES / 'token.tst').read_bytes()
OCSP = [(FIXTURES / f'{name}.ocsp').read_bytes() for name in ('good', 'delegated', 'revoked-after')]
CRL = [(FIXTURES / f'{name}.crl').read_bytes() for name in ('good', 'revoked-after')]


def _verdict(revocation: dict) -> tuple:
    return tuple(sorted(revocation.items()))


GENUINE = {_verdict(rf_timestamp.verify_token(TOKEN, DIGEST, ROOTS, ocsp=data)['revocation']) for data in OCSP}
GENUINE |= {_verdict(rf_timestamp.verify_token(TOKEN, DIGEST, ROOTS, crl=data)['revocation']) for data in CRL}


def check(data: bytes) -> None:
    """The property both this target and tests/test_tsa_revocation.py check."""
    for kind in ('ocsp', 'crl'):
        try:
            result = rf_timestamp.verify_token(TOKEN, DIGEST, ROOTS, **{kind: data})
        except rf_timestamp.TimestampError:
            continue
        if _verdict(result['revocation']) not in GENUINE:
            raise AssertionError(f'{kind} evidence with an altered verdict was accepted: {result["revocation"]}')


if __name__ == '__main__':
    _harness.run(check, [*OCSP, *CRL], _der.DerMutator(rf_timestamp._parse, rf_timestamp.TimestampError,
                                                         [*OCSP, *CRL, TOKEN]))
