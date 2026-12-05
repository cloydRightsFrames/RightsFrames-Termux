#!/usr/bin/env python3
"""External signer for keys in a PKCS#11 HSM or token (docs/EXTERNAL-SIGNERS.md).

PKCS#11 is the standard interface of HSMs and tokens: SoftHSM2, YubiHSM 2, Thales Luna,
Entrust nShield, Utimaco, AWS CloudHSM and others ship a PKCS#11 module (a .so/.dll).
This signer speaks the node's rf.sign-request.v1 protocol and signs with the token key
whose public key hashes to the requested key id, so one command serves every key of a
role: the current key and, during a key rotation, the next one.

Supported now: Ed25519 (CKM_EDDSA). ML-DSA-65, ML-DSA-87 and SLH-DSA need a PKCS#11 3.2
module with those mechanisms, which this signer does not drive yet; keep those keys in
sealed files or in another signer meanwhile (a kit can hold each key differently).

Configuration (environment; the PIN is read from a file, never from the command line):
    RF_PKCS11_MODULE     path of the PKCS#11 module, e.g. /usr/lib/softhsm/libsofthsm2.so
    RF_PKCS11_TOKEN      label of the token holding the keys
    RF_PKCS11_PIN_FILE   file holding the token's user PIN (owner-only on POSIX)

Commands:
    rf_pkcs11_signer.py sign                   the signer protocol: one request on stdin,
                                               one response on stdout (the default)
    rf_pkcs11_signer.py generate --label L --out FILE
                                               new Ed25519 key pair inside the token
                                               (private key sensitive, never extractable);
                                               writes its public key PEM to FILE
    rf_pkcs11_signer.py export --key-id ID --out FILE
    rf_pkcs11_signer.py list                   Ed25519 keys on the token, with key ids

Point the node at it:
    RF_ED25519_SIGNER_COMMAND="python3 /opt/rf/tools/rf_pkcs11_signer.py sign"

Needs PyKCS11 (python -m pip install --require-hashes -r tools/requirements-pkcs11.txt).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SIGN_REQUEST_SCHEMA = 'rf.sign-request.v1'
MAX_REQUEST_BYTES = 1 << 20
ED25519_OID_DER = bytes.fromhex('06032b6570')  # 1.3.101.112
KEY_ID_RE = re.compile(r'(ed25519|mldsa65|mldsa87|slhdsa-sha2-256s):[0-9a-f]{64}')
POST_QUANTUM = {'ml-dsa-65': 'ML-DSA-65', 'ml-dsa-87': 'ML-DSA-87', 'slh-dsa-sha2-256s': 'SLH-DSA'}


class SignerError(Exception):
    """A request this signer refuses, or a token that cannot do what is asked."""


def _pkcs11() -> Any:
    try:
        import PyKCS11
    except ImportError as exc:
        raise SignerError('PyKCS11 is not installed: python -m pip install --require-hashes '
                          '-r tools/requirements-pkcs11.txt') from exc
    return PyKCS11


def _setting(name: str) -> str:
    value = os.environ.get(name, '').strip()
    if not value:
        raise SignerError(f'{name} is not set')
    return value


def _read_pin() -> str:
    path = Path(_setting('RF_PKCS11_PIN_FILE'))
    try:
        info = path.stat()
    except OSError as exc:
        raise SignerError(f'RF_PKCS11_PIN_FILE cannot be read: {exc.strerror}') from exc
    if os.name == 'posix' and (info.st_mode & (stat.S_IRWXG | stat.S_IRWXO)):
        raise SignerError('RF_PKCS11_PIN_FILE must be readable by its owner only (chmod 600)')
    pin = path.read_text(encoding='utf-8').strip()
    if not pin:
        raise SignerError('RF_PKCS11_PIN_FILE is empty')
    return pin


class Token:
    """A logged-in session on the configured token."""

    def __init__(self) -> None:
        self.p11 = _pkcs11()
        self.lib = self.p11.PyKCS11Lib()
        module = _setting('RF_PKCS11_MODULE')
        try:
            self.lib.load(module)
        except self.p11.PyKCS11Error as exc:
            raise SignerError(f'cannot load the PKCS#11 module {module}: {exc}') from exc
        label = _setting('RF_PKCS11_TOKEN')
        slots = [slot for slot in self.lib.getSlotList(tokenPresent=True)
                 if self.lib.getTokenInfo(slot).label.strip() == label]
        if len(slots) != 1:
            raise SignerError(f'expected one token labelled {label!r}, found {len(slots)}')
        self.session = self.lib.openSession(slots[0], self.p11.CKF_SERIAL_SESSION | self.p11.CKF_RW_SESSION)
        try:
            self.session.login(_read_pin())
        except self.p11.PyKCS11Error as exc:
            self.session.closeSession()
            raise SignerError(f'token login failed: {exc}') from exc

    def close(self) -> None:
        try:
            self.session.logout()
        finally:
            self.session.closeSession()

    def __enter__(self) -> Token:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- Ed25519 keys -------------------------------------------------------------
    def _raw_ed25519(self, public: Any) -> bytes | None:
        point = bytes(self.session.getAttributeValue(public, [self.p11.CKA_EC_POINT])[0])
        if len(point) == 34 and point[:2] == b'\x04\x20':  # DER OCTET STRING, as PKCS#11 3.0 specifies
            return point[2:]
        if len(point) == 32:  # some modules store the raw key
            return point
        return None

    def ed25519_keys(self) -> list[dict[str, Any]]:
        """Every Ed25519 key pair on the token: key id, label, CKA_ID, public key."""
        p11 = self.p11
        found = []
        for public in self.session.findObjects([(p11.CKA_CLASS, p11.CKO_PUBLIC_KEY),
                                                (p11.CKA_KEY_TYPE, p11.CKK_EC_EDWARDS)]):
            raw = self._raw_ed25519(public)
            if raw is None:
                continue
            label, cka_id = self.session.getAttributeValue(public, [p11.CKA_LABEL, p11.CKA_ID])
            found.append({'key_id': 'ed25519:' + hashlib.sha256(raw).hexdigest(), 'raw': raw,
                          'label': (label or '').strip() if isinstance(label, str) else '',
                          'cka_id': bytes(cka_id or b'')})
        return found

    def ed25519_private(self, key_id: str) -> Any:
        matches = [key for key in self.ed25519_keys() if key['key_id'] == key_id]
        if not matches:
            raise SignerError(f'the token holds no key {key_id}')
        if len(matches) > 1 or not matches[0]['cka_id']:
            raise SignerError(f'{key_id} is ambiguous on the token (give each key pair its own CKA_ID)')
        p11 = self.p11
        privates = self.session.findObjects([(p11.CKA_CLASS, p11.CKO_PRIVATE_KEY),
                                             (p11.CKA_KEY_TYPE, p11.CKK_EC_EDWARDS),
                                             (p11.CKA_ID, matches[0]['cka_id'])])
        if len(privates) != 1:
            raise SignerError(f'expected one private key for {key_id}, found {len(privates)}')
        return privates[0]

    def sign_ed25519(self, key_id: str, message: bytes) -> bytes:
        private = self.ed25519_private(key_id)
        return bytes(self.session.sign(private, message, self.p11.Mechanism(self.p11.CKM_EDDSA, None)))

    def generate_ed25519(self, label: str) -> dict[str, Any]:
        p11 = self.p11
        if any(key['label'] == label for key in self.ed25519_keys()):
            raise SignerError(f'the token already holds a key labelled {label!r}')
        cka_id = os.urandom(16)
        common = [(p11.CKA_KEY_TYPE, p11.CKK_EC_EDWARDS), (p11.CKA_TOKEN, True),
                  (p11.CKA_LABEL, label), (p11.CKA_ID, cka_id)]
        public_template = common + [(p11.CKA_CLASS, p11.CKO_PUBLIC_KEY), (p11.CKA_VERIFY, True),
                                    (p11.CKA_EC_PARAMS, ED25519_OID_DER)]
        private_template = common + [(p11.CKA_CLASS, p11.CKO_PRIVATE_KEY), (p11.CKA_SIGN, True),
                                     (p11.CKA_PRIVATE, True), (p11.CKA_SENSITIVE, True),
                                     (p11.CKA_EXTRACTABLE, False)]
        public, _ = self.session.generateKeyPair(
            public_template, private_template, mecha=p11.Mechanism(p11.CKM_EC_EDWARDS_KEY_PAIR_GEN, None))
        raw = self._raw_ed25519(public)
        if raw is None:
            raise SignerError('the token returned an Ed25519 public key in an unknown encoding')
        return {'key_id': 'ed25519:' + hashlib.sha256(raw).hexdigest(), 'raw': raw, 'label': label}


def public_pem(raw: bytes) -> bytes:
    """SubjectPublicKeyInfo PEM of a raw Ed25519 public key, the form the node reads."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    return Ed25519PublicKey.from_public_bytes(raw).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _decode_b64(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise SignerError(f'{field} must be a string')
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SignerError(f'{field} is not base64') from exc
    if base64.b64encode(decoded).decode('ascii') != value:
        raise SignerError(f'{field} is not canonical base64')
    return decoded


def handle_request(raw_request: bytes) -> dict[str, str]:
    try:
        request = json.loads(raw_request)
    except ValueError as exc:
        raise SignerError('the request is not JSON') from exc
    if not isinstance(request, dict) or request.get('schema') != SIGN_REQUEST_SCHEMA:
        raise SignerError(f'the request is not {SIGN_REQUEST_SCHEMA}')
    algorithm, key_id = request.get('algorithm'), request.get('key_id')
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise SignerError('the request has no valid key_id')
    message = _decode_b64(request.get('message_b64'), 'message_b64')
    if algorithm in POST_QUANTUM:
        name = POST_QUANTUM[algorithm]
        raise SignerError(f'{name} over PKCS#11 is not supported by this signer yet; keep the '
                          f'{name} key in a sealed file or another signer')
    if algorithm != 'ed25519' or not key_id.startswith('ed25519:'):
        raise SignerError('the request names an unknown algorithm or a key of another algorithm')
    with Token() as token:
        signature = token.sign_ed25519(key_id, message)
    return {'signature_b64': base64.b64encode(signature).decode('ascii')}


def _write_new(path: str, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='RightsFrames external signer for PKCS#11 tokens.')
    sub = parser.add_subparsers(dest='command')
    sub.add_parser('sign', help='answer one rf.sign-request.v1 on stdin (default)')
    generate = sub.add_parser('generate', help='generate an Ed25519 key pair inside the token')
    generate.add_argument('--label', required=True)
    generate.add_argument('--out', required=True, help='new file for the public key PEM')
    export = sub.add_parser('export', help='write the public key PEM of a token key')
    export.add_argument('--key-id', required=True)
    export.add_argument('--out', required=True, help='new file for the public key PEM')
    sub.add_parser('list', help='list the Ed25519 keys on the token')
    args = parser.parse_args(argv)
    try:
        if args.command in (None, 'sign'):
            data = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
            if len(data) > MAX_REQUEST_BYTES:
                raise SignerError('the request is too large')
            print(json.dumps(handle_request(data)))
        elif args.command == 'generate':
            with Token() as token:
                key = token.generate_ed25519(args.label)
            _write_new(args.out, public_pem(key['raw']))
            print(json.dumps({'key_id': key['key_id'], 'label': key['label'], 'public_key': args.out}))
        elif args.command == 'export':
            with Token() as token:
                matches = [key for key in token.ed25519_keys() if key['key_id'] == args.key_id]
            if len(matches) != 1:
                raise SignerError(f'expected one key {args.key_id} on the token, found {len(matches)}')
            _write_new(args.out, public_pem(matches[0]['raw']))
            print(json.dumps({'key_id': args.key_id, 'public_key': args.out}))
        else:
            with Token() as token:
                keys = token.ed25519_keys()
            print(json.dumps([{'key_id': key['key_id'], 'label': key['label']} for key in keys], indent=2))
    except (SignerError, OSError) as exc:
        print(f'rf-pkcs11-signer: {exc}', file=sys.stderr)
        return 1
    except Exception as exc:  # a PKCS#11 error from the module; never print secrets
        print(f'rf-pkcs11-signer: the token refused: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
