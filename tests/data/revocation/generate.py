#!/usr/bin/env python3
"""Write the revocation-evidence fixtures in this directory (run once; output is committed).

A throwaway test PKI from tests/tsa_stub.py: one RFC 3161 token, the root to verify it,
and genuine OCSP responses and CRLs about its TSA certificate. Every check they need
(certificate validity at genTime and producedAt, genTime <= thisUpdate <= genTime + 7
days) is fixed inside the files, so they verify the same way forever and fuzz crashes
reproduce anywhere. No private key is written; regenerating makes a new PKI.

    python3 tests/data/revocation/generate.py
"""
from __future__ import annotations

import datetime as dt
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
import tsa_stub  # noqa: E402
from cryptography import x509  # noqa: E402

DIGEST = hashlib.sha256(b'rightsframes revocation evidence seed').digest()


def main() -> None:
    now = tsa_stub.now()
    gen_time = now - dt.timedelta(hours=2)
    later = now - dt.timedelta(hours=1)
    tsa = tsa_stub.StubTSA(name='Revocation Fixture TSA', leaf={'extra': tsa_stub.revocation_locations(
        'http://ocsp.fixture.invalid', 'http://crl.fixture.invalid/ca.crl')})
    serial = tsa.cert.serial_number
    files = {
        'token.tst': tsa.token(DIGEST, gen_time=gen_time),
        'roots.pem': tsa.roots_pem(),
        'good.ocsp': tsa.ocsp(this_update=now),
        'delegated.ocsp': tsa.ocsp(this_update=now, signer=tsa.responder(), by_key=True),
        'revoked-after.ocsp': tsa.ocsp(this_update=now, status='revoked', revoked_at=later,
                                       reason=x509.ReasonFlags.key_compromise),
        'good.crl': tsa.crl(this_update=now, revoked=[(serial + 1, gen_time, None)]),
        'revoked-after.crl': tsa.crl(this_update=now, revoked=[
            (serial, later, x509.ReasonFlags.superseded)]),
    }
    for name, data in files.items():
        (HERE / name).write_bytes(data)
    print(f'wrote {len(files)} files; digest {DIGEST.hex()}')


if __name__ == '__main__':
    main()
