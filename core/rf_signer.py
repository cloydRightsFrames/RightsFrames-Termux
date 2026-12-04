"""External signers: keep a node's private keys in an HSM, a KMS or another device.

By default the node signs with private key files in its data directory (sealed at rest
when RF_KEY_PASSPHRASE is set). With an external signer, the private key never touches
the node. The node keeps only the PUBLIC key file, exported from the device, and runs a
signer command for each signature:

    RF_ED25519_SIGNER_COMMAND   e.g. "/opt/rf/hsm-sign --key rf-ed25519"
    RF_MLDSA65_SIGNER_COMMAND   e.g. "/opt/rf/kms-sign --key rf-mldsa65"

The command is split like a shell would split it, but run WITHOUT a shell. It receives
one JSON request on stdin and must print one JSON response on stdout:

    request  {"schema": "rf.sign-request.v1", "algorithm": "ed25519" | "ml-dsa-65",
              "key_id": ..., "message_b64": ..., "context_b64": ...,     (ML-DSA only)
              "external_mu_b64": ...}                                     (ML-DSA only)
    response {"signature_b64": ...}

`external_mu_b64` is the FIPS 204 message representative mu for this public key,
message and context:

    mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || M, 64)

A device that signs a precomputed mu (such as a KMS "external mu" mode) signs it
directly. A device that takes the message and a context signs those instead. Either
way the signature is the same standard ML-DSA-65 signature.

The node never trusts the device's output. It verifies every returned signature with
the public key before using it, so a faulty, misconfigured or substituted signer cannot
put a bad signature in the anchor log. Reads public keys only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
import subprocess
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SIGN_REQUEST_SCHEMA = 'rf.sign-request.v1'
COMMAND_VARIABLES = {'ed25519': 'RF_ED25519_SIGNER_COMMAND', 'mldsa65': 'RF_MLDSA65_SIGNER_COMMAND'}
ALGORITHMS = {'ed25519': 'ed25519', 'mldsa65': 'ml-dsa-65'}
SIGNER_TIMEOUT_SECONDS = 60
MAX_RESPONSE_BYTES = 65536


class SignerError(RuntimeError):
    """The external signer failed, timed out, or returned a signature that does not verify."""


def external_mu(public_raw: bytes, message: bytes, context: bytes = b'') -> bytes:
    """FIPS 204 mu for ML-DSA (pure, not pre-hash): Algorithm 2 builds M', Algorithm 7 hashes it."""
    if len(context) > 255:
        raise ValueError('ML-DSA context strings are at most 255 bytes')
    tr = hashlib.shake_256(public_raw).digest(64)
    prefixed = bytes([0, len(context)]) + context + message
    return hashlib.shake_256(tr + prefixed).digest(64)


def configured(role: str) -> bool:
    return bool(os.environ.get(COMMAND_VARIABLES[role], '').strip())


def describe(role: str) -> dict[str, Any] | None:
    """Non-secret custody report for a role whose key lives in an external signer."""
    if not configured(role):
        return None
    program = shlex.split(os.environ[COMMAND_VARIABLES[role]])[0]
    return {'external_signer': os.path.basename(program)}


class ExternalSigner:
    """Signs through the configured command; quacks like the private key objects it replaces."""

    def __init__(self, role: str, public_key: Any):
        if role not in COMMAND_VARIABLES:
            raise ValueError(f'unknown signer role {role!r}')
        command = os.environ.get(COMMAND_VARIABLES[role], '').strip()
        if not command:
            raise SignerError(f'{COMMAND_VARIABLES[role]} is not set')
        self.argv = shlex.split(command)
        self.role = role
        self._public = public_key
        self.public_raw = public_key.public_bytes(serialization.Encoding.Raw,
                                                  serialization.PublicFormat.Raw)
        prefix = 'ed25519:' if role == 'ed25519' else 'mldsa65:'
        self.key_id = prefix + hashlib.sha256(self.public_raw).hexdigest()

    def public_key(self) -> Any:
        return self._public

    def sign(self, message: bytes, context: bytes | None = None) -> bytes:
        request: dict[str, Any] = {'schema': SIGN_REQUEST_SCHEMA, 'algorithm': ALGORITHMS[self.role],
                                   'key_id': self.key_id,
                                   'message_b64': base64.b64encode(message).decode('ascii')}
        if self.role == 'mldsa65':
            ctx = context or b''
            request['context_b64'] = base64.b64encode(ctx).decode('ascii')
            request['external_mu_b64'] = base64.b64encode(
                external_mu(self.public_raw, message, ctx)).decode('ascii')
        elif context is not None:
            raise ValueError('Ed25519 takes no context string')
        try:
            proc = subprocess.run(self.argv, input=json.dumps(request).encode('utf-8'),  # noqa: S603
                                  capture_output=True, timeout=SIGNER_TIMEOUT_SECONDS, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SignerError(f'{self.role} signer could not run: {exc}') from exc
        if proc.returncode != 0:
            detail = proc.stderr.decode('utf-8', 'replace').strip()[-300:]
            raise SignerError(f'{self.role} signer exited with status {proc.returncode}: {detail}')
        if len(proc.stdout) > MAX_RESPONSE_BYTES:
            raise SignerError(f'{self.role} signer response is too large')
        try:
            response = json.loads(proc.stdout)
            text = response['signature_b64']
            signature = base64.b64decode(text, validate=True)
            if base64.b64encode(signature).decode('ascii') != text:
                raise ValueError('not canonical base64')
        except (ValueError, KeyError, TypeError) as exc:
            raise SignerError(f'{self.role} signer returned a malformed response') from exc
        # Never trust the device: the signature must verify with the node's public key.
        try:
            if self.role == 'ed25519':
                self._public.verify(signature, message)
            else:
                self._public.verify(signature, message, context or b'')
        except InvalidSignature as exc:
            raise SignerError(f'{self.role} signer returned a signature that does not verify with '
                              f'{self.key_id}; refusing to use it') from exc
        return signature


def ed25519_signer(public_pem: bytes) -> ExternalSigner:
    public = serialization.load_pem_public_key(public_pem)
    if not isinstance(public, Ed25519PublicKey):
        raise TypeError('the Ed25519 public key file does not hold an Ed25519 key')
    return ExternalSigner('ed25519', public)


def mldsa65_signer(public_pem: bytes) -> ExternalSigner:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    public = serialization.load_pem_public_key(public_pem)
    if not isinstance(public, MLDSA65PublicKey):
        raise TypeError('the ML-DSA-65 public key file does not hold an ML-DSA-65 key')
    return ExternalSigner('mldsa65', public)
