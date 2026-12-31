"""The signature algorithms of RightsFrames anchors and the key suites that combine them.

    suite v5  Ed25519 + ML-DSA-65                        rf.anchor.v3, v4, v5
    suite v6  Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s    rf.anchor.v6

An anchor of suite v6 is valid only if all three signatures verify, so it stays
unforgeable while any one of the three algorithms holds: Ed25519 (elliptic curves),
ML-DSA-87 (module lattices, FIPS 204 at its highest security category, the level the
NSA's CNSA 2.0 requires for national security systems) and SLH-DSA (FIPS 205, which
rests on SHA-2 alone).

A key id names the algorithm and the SHA-256 of the raw public key:
`ed25519:<hex>`, `mldsa65:<hex>`, `mldsa87:<hex>`, `slhdsa-sha2-256s:<hex>`.

SLH-DSA comes from verifier/rf_slhdsa.py (pure Python, checked against NIST's ACVP
vectors), because `cryptography` does not provide it. The node and the independent
verifier share that primitive, as they share `cryptography` for Ed25519 and ML-DSA;
each implements the anchor rules on its own. Reads no private key file.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SLH_MODULE_PATH = Path(__file__).resolve().parents[1] / 'verifier' / 'rf_slhdsa.py'
_HEX = frozenset('0123456789abcdef')


class Algorithm(NamedTuple):
    role: str          # names the key's files, its sealing role and its signer command
    name: str
    prefix: str        # of its key ids
    public_bytes: int  # raw public key length


ED25519 = Algorithm('ed25519', 'Ed25519', 'ed25519:', 32)
MLDSA65 = Algorithm('mldsa65', 'ML-DSA-65', 'mldsa65:', 1952)
MLDSA87 = Algorithm('mldsa87', 'ML-DSA-87', 'mldsa87:', 2592)
SLHDSA = Algorithm('slhdsa', 'SLH-DSA-SHA2-256s', 'slhdsa-sha2-256s:', 64)
ALGORITHMS = {alg.role: alg for alg in (ED25519, MLDSA65, MLDSA87, SLHDSA)}
# Private and public key file names, in the data directory and in rotation kits.
KEY_FILES = {'ed25519': ('signing_key.pem', 'signing_key.pub.pem'),
             'mldsa65': ('signing_key_mldsa65.pem', 'signing_key_mldsa65.pub.pem'),
             'mldsa87': ('signing_key_mldsa87.pem', 'signing_key_mldsa87.pub.pem'),
             'slhdsa': ('signing_key_slhdsa.pem', 'signing_key_slhdsa.pub.pem')}


class Suite(NamedTuple):
    name: str
    schema: str              # the anchor schema of its key periods (and of a rotation into it)
    pq: Algorithm
    slh: Algorithm | None

    @property
    def roles(self) -> tuple[str, ...]:
        return ('ed25519', self.pq.role) + ((self.slh.role,) if self.slh else ())


SUITE_V5 = Suite('v5', 'rf.anchor.v5', MLDSA65, None)
SUITE_V6 = Suite('v6', 'rf.anchor.v6', MLDSA87, SLHDSA)
SUITES = {'v5': SUITE_V5, 'v6': SUITE_V6}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_id(alg: Algorithm, raw: bytes) -> str:
    return alg.prefix + sha256_hex(raw)


def algorithm_of(value: Any) -> Algorithm | None:
    """The algorithm a well-formed key id names, or None."""
    if not isinstance(value, str):
        return None
    for alg in ALGORITHMS.values():
        digest = value[len(alg.prefix):]
        if value.startswith(alg.prefix) and len(digest) == 64 and set(digest) <= _HEX:
            return alg
    return None


def suite_of_pq_key_id(value: Any) -> Suite | None:
    """The suite whose post-quantum (ML-DSA) key a key id names: mldsa65 v5, mldsa87 v6."""
    alg = algorithm_of(value)
    return next((suite for suite in SUITES.values() if suite.pq is alg), None)


def slh() -> Any:
    """verifier/rf_slhdsa.py, loaded once from its path (never from sys.path)."""
    name = 'rf_core_slhdsa'
    module = sys.modules.get(name)
    if module is None:
        if not SLH_MODULE_PATH.is_file():
            raise RuntimeError(f'SLH-DSA needs {SLH_MODULE_PATH} (verifier/rf_slhdsa.py)')
        spec = importlib.util.spec_from_file_location(name, SLH_MODULE_PATH)
        if spec is None or spec.loader is None:
            raise RuntimeError(f'{SLH_MODULE_PATH} is not a Python module')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        sys.modules[name] = module
    return module


def _mldsa() -> Any:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    return mldsa


def public_class(alg: Algorithm) -> Any:
    if alg is ED25519:
        return Ed25519PublicKey
    if alg is SLHDSA:
        return slh().SLHDSAPublicKey
    return getattr(_mldsa(), 'MLDSA65PublicKey' if alg is MLDSA65 else 'MLDSA87PublicKey')


def private_class(alg: Algorithm) -> Any:
    if alg is ED25519:
        return Ed25519PrivateKey
    if alg is SLHDSA:
        return slh().SLHDSAPrivateKey
    return getattr(_mldsa(), 'MLDSA65PrivateKey' if alg is MLDSA65 else 'MLDSA87PrivateKey')


def generate(alg: Algorithm) -> Any:
    return private_class(alg).generate()


def raw_public(public: Any) -> bytes:
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_from_raw(alg: Algorithm, raw: bytes) -> Any:
    if len(raw) != alg.public_bytes:
        raise ValueError(f'{alg.name} public keys are {alg.public_bytes} bytes')
    return public_class(alg).from_public_bytes(raw)


def public_pem(public: Any) -> bytes:
    return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _is_slh_256s(key: Any) -> bool:
    """rf_slhdsa implements every FIPS 205 parameter set; anchors use SLH-DSA-SHA2-256s only."""
    return getattr(key, 'params', None) is slh().SLH_DSA_SHA2_256S


def load_public_pem(alg: Algorithm, pem: bytes) -> Any:
    """A SubjectPublicKeyInfo PEM of `alg`; ValueError for anything else."""
    if alg is SLHDSA:
        public = slh().load_pem_public_key(pem)
        if not _is_slh_256s(public):
            raise ValueError(f'not an {alg.name} public key')
        return public
    try:
        public = serialization.load_pem_public_key(pem)
    except Exception as exc:  # ValueError, UnsupportedAlgorithm (an SLH-DSA key, say), ...
        raise ValueError(f'not an {alg.name} public key') from exc
    if not isinstance(public, public_class(alg)):
        raise ValueError(f'not an {alg.name} public key')
    return public


def load_private_der(der: bytes) -> Any:
    """A PKCS#8 private key of any anchor algorithm (SLH-DSA, which cryptography lacks, by rf_slhdsa)."""
    try:
        return serialization.load_der_private_key(der, password=None)
    except (UnsupportedAlgorithm, ValueError) as exc:
        try:
            return slh().private_key_from_der(der)
        except ValueError:
            raise exc from None


def load_private_pem(pem: bytes) -> Any:
    """A plaintext PKCS#8 PEM private key of any anchor algorithm."""
    try:
        return serialization.load_pem_private_key(pem, password=None)
    except (UnsupportedAlgorithm, ValueError) as exc:
        try:
            return slh().load_pem_private_key(pem)
        except ValueError:
            raise exc from None


def is_private_of(alg: Algorithm, private: Any) -> bool:
    return isinstance(private, private_class(alg)) and (alg is not SLHDSA or _is_slh_256s(private))


def data_dir_suite(data_dir: str | Path) -> Suite:
    """The suite of the public keys in a node's data directory: v6 when its ML-DSA-87
    public key exists, else v5 (whose ML-DSA-65 key may be missing too)."""
    return SUITE_V6 if (Path(data_dir) / KEY_FILES['mldsa87'][1]).is_file() else SUITE_V5


def data_dir_public_keys(data_dir: str | Path) -> tuple[tuple[Any, ...], tuple[Any, ...]]:
    """The node's public keys: PEMs and key ids, (Ed25519, ML-DSA, SLH-DSA or None each).

    FileNotFoundError when a key file of the node's suite is missing; TypeError when a
    file holds another kind of key. Reads public key files only.
    """
    data = Path(data_dir)
    suite = data_dir_suite(data)
    pems: list[Any] = []
    ids: list[Any] = []
    for role in suite.roles:
        alg, path = ALGORITHMS[role], data / KEY_FILES[role][1]
        pem = path.read_bytes()
        try:
            public = load_public_pem(alg, pem)
        except ValueError:
            raise TypeError(f'{path.name}: public key is not {alg.name}') from None
        pems.append(pem)
        ids.append(key_id(alg, raw_public(public)))
    if suite.slh is None:
        pems.append(None)
        ids.append(None)
    return tuple(pems), tuple(ids)


def anchor_key_ids(anchor: dict[str, Any]) -> tuple[Any, Any, Any]:
    """(key_id, pq_key_id, slh_key_id) an anchor names; slh_key_id is None before rf.anchor.v6."""
    return anchor.get('key_id'), anchor.get('pq_key_id'), anchor.get('slh_key_id')


def check_public_pems(anchor: dict[str, Any], pems: tuple[Any, ...]) -> bool:
    """True if the PEMs (Ed25519, ML-DSA, SLH-DSA or None) are the keys an anchor names."""
    suite = SUITE_V6 if anchor.get('schema') == SUITE_V6.schema else SUITE_V5
    ids: list[Any] = []
    for alg, pem in zip((ED25519, suite.pq, suite.slh), tuple(pems) + (None,) * (3 - len(pems))):
        if alg is None and pem is None:
            ids.append(None)
            continue
        if alg is None or pem is None:
            return False
        try:
            ids.append(key_id(alg, raw_public(load_public_pem(alg, pem))))
        except (TypeError, ValueError):
            return False
    return tuple(ids) == anchor_key_ids(anchor)


def sign(alg: Algorithm, signer: Any, message: bytes, context: bytes) -> bytes:
    """Sign with a private key object or an external signer: Ed25519 has no context."""
    return signer.sign(message) if alg is ED25519 else signer.sign(message, context)


def verify(alg: Algorithm, public: Any, signature: bytes, message: bytes, context: bytes) -> None:
    """Raise InvalidSignature (cryptography's) unless the signature verifies."""
    if alg is ED25519:
        public.verify(signature, message)
    else:
        public.verify(signature, message, context)


def next_key_digest(key_id_: str, pq_key_id: str, slh_key_id: str | None = None) -> str:
    """The commitment to the keys the next rotation must install.

    SHA-256 of the canonical JSON of the key ids: {"key_id", "pq_key_id"} for suite v5
    keys, {"key_id", "pq_key_id", "slh_key_id"} for suite v6 keys.
    """
    ids = {'key_id': key_id_, 'pq_key_id': pq_key_id}
    if slh_key_id is not None:
        ids['slh_key_id'] = slh_key_id
    material = json.dumps(ids, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return sha256_hex(material.encode('utf-8'))
