#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
"""SLH-DSA (NIST FIPS 205), the stateless hash-based digital signature standard, in pure Python.

SLH-DSA rests on nothing but the hash functions it is built from (SHA-2 or SHAKE): no
curve, no lattice, no number theory. RightsFrames rf.anchor.v6 anchors carry an
SLH-DSA-SHA2-256s signature next to Ed25519 and ML-DSA-87, so an anchor stays
unforgeable while any one of the three holds.

All twelve FIPS 205 parameter sets are implemented (SHA2 and SHAKE; 128, 192 and 256
bits; s and f), with the pure ("external") and the internal interfaces. The pre-hash
variant (HashSLH-DSA) is not. tests/test_rf_slhdsa.py checks every parameter set
against NIST's ACVP test vectors (keyGen, sigGen deterministic and hedged, sigVer).

Also SubjectPublicKeyInfo and PKCS#8 encodings with the algorithm identifiers of
RFC 9909 (no parameters, raw key octets), and key objects shaped like those of the
`cryptography` package (sign(data, context), verify(signature, data, context)).

Signing is slow in pure Python: SLH-DSA-SHA2-256s computes about 3.3 million hashes per
signature, about a second on a desktop and a few seconds on a phone. Verification
computes a few thousand and takes milliseconds. Python cannot reliably erase secrets from memory; keep private keys in
processes you trust. Imports only the Python standard library (and `cryptography`'s
InvalidSignature exception, when installed), and nothing from RightsFrames.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from typing import Any

try:  # the exception `cryptography` key objects raise, so callers handle both alike
    from cryptography.exceptions import InvalidSignature
except ImportError:  # pragma: no cover - the verifier always has cryptography
    class InvalidSignature(Exception):  # type: ignore[no-redef]
        """The signature does not verify."""

# Address types (FIPS 205, section 4.2).
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)
MAX_CONTEXT_BYTES = 255
_WORD = tuple(i.to_bytes(4, 'big') for i in range(256))
_ZERO4 = bytes(4)
_ZERO8 = bytes(8)


def _word(value: int) -> bytes:
    return _WORD[value] if value < 256 else value.to_bytes(4, 'big')


def _base_2b(data: bytes, b: int, out_len: int) -> list[int]:
    """Algorithm 4: the first out_len b-bit integers of data, most significant bits first."""
    out, total, bits, index, mask = [], 0, 0, 0, (1 << b) - 1
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | data[index]
            index += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(encoded)]) + encoded


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(content)) + content


def _oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split('.')]
    body = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body.extend(reversed(chunk))
    return _der(0x06, bytes(body))


class ParameterSet:
    """One FIPS 205 parameter set (Table 2) and the SLH-DSA algorithms over it."""

    def __init__(self, name: str, n: int, h: int, d: int, hp: int, a: int, k: int, m: int,
                 category: int, oid: str):
        self.name, self.n, self.h, self.d, self.hp, self.a, self.k, self.m = name, n, h, d, hp, a, k, m
        self.category = category
        self.sha2 = '-SHA2-' in name
        self.lg_w, self.w = 4, 16
        self.len1 = 2 * n                      # 8n / lg_w
        self.len2 = 3                          # gen_len2(n, 4) for every n in FIPS 205
        self.len = self.len1 + self.len2
        self.md_bytes = (k * a + 7) // 8
        self.tree_bits = h - hp
        self.tree_bytes = (self.tree_bits + 7) // 8
        self.leaf_bytes = (hp + 7) // 8
        assert m == self.md_bytes + self.tree_bytes + self.leaf_bytes
        self.pk_bytes, self.sk_bytes = 2 * n, 4 * n
        self.sig_bytes = n * (1 + k * (a + 1) + h + d * self.len)
        self.oid = oid
        self.algorithm_identifier = _der(0x30, _oid(oid))  # RFC 9909: parameters absent

    # ------------------------------------------------------------- hashing ---
    def _keyed(self, pk_seed: bytes) -> tuple[Any, Any]:
        """The F/PRF and H/T hash states with PK.seed absorbed (FIPS 205, section 11).

        SHAKE: SHAKE256(PK.seed || ADRS || ...). SHA2: SHA-256 (F, PRF; and H, T at
        category 1) or SHA-512 (H, T at categories 3 and 5) over PK.seed padded with
        zeros to a full block, then the compressed address ADRSc, then the input.
        """
        if not self.sha2:
            state = hashlib.shake_256(pk_seed)
            return state, state
        f = hashlib.sha256(pk_seed + bytes(64 - self.n))
        if self.category == 1:
            return f, f
        return f, hashlib.sha512(pk_seed + bytes(128 - self.n))

    def _digest(self, state: Any, data: bytes) -> bytes:
        h = state.copy()
        h.update(data)
        digest: bytes = h.digest(self.n) if not self.sha2 else h.digest()[:self.n]
        return digest

    def _layer_tree(self, layer: int, tree: int) -> bytes:
        """The layer and tree address fields: 4 + 12 bytes, or ADRSc's 1 + 8 for SHA2."""
        if self.sha2:
            return bytes([layer]) + tree.to_bytes(8, 'big')
        return layer.to_bytes(4, 'big') + tree.to_bytes(12, 'big')

    def _type(self, kind: int) -> bytes:
        return bytes([kind]) if self.sha2 else kind.to_bytes(4, 'big')

    def _h_msg(self, r: bytes, pk_seed: bytes, pk_root: bytes, message: bytes) -> bytes:
        if not self.sha2:
            return hashlib.shake_256(r + pk_seed + pk_root + message).digest(self.m)
        hash_fn = hashlib.sha256 if self.category == 1 else hashlib.sha512
        seed = r + pk_seed + hash_fn(r + pk_seed + pk_root + message).digest()
        out, counter = b'', 0
        while len(out) < self.m:  # MGF1 (RFC 8017, appendix B.2.1)
            out += hash_fn(seed + counter.to_bytes(4, 'big')).digest()
            counter += 1
        return out[:self.m]

    def _prf_msg(self, sk_prf: bytes, opt_rand: bytes, message: bytes) -> bytes:
        if not self.sha2:
            return hashlib.shake_256(sk_prf + opt_rand + message).digest(self.n)
        digest = 'sha256' if self.category == 1 else 'sha512'
        return hmac.new(sk_prf, opt_rand + message, digest).digest()[:self.n]

    # ---------------------------------------------------------------- WOTS+ ---
    def _checksummed(self, message: bytes) -> list[int]:
        """Algorithms 7 and 8: the message's base-w digits followed by its checksum's."""
        digits = _base_2b(message, 4, self.len1)
        checksum = sum(15 - digit for digit in digits) << 4  # (8 - len2*lg_w % 8) % 8 = 4
        return digits + _base_2b(checksum.to_bytes(2, 'big'), 4, self.len2)

    def _wots_leaves(self, keyed: tuple[Any, Any], sk_seed: bytes, layer: int, tree: int,
                     count: int) -> list[bytes]:
        """Algorithm 6 for key pairs 0..count-1 of one XMSS tree: the tree's leaves."""
        f_state, t_state = keyed
        n, sha2, length = self.n, self.sha2, self.len
        lt = self._layer_tree(layer, tree)
        prf_type, hash_type, pk_type = self._type(WOTS_PRF), self._type(WOTS_HASH), self._type(WOTS_PK)
        chains = _WORD[:length]
        steps = _WORD[:15]
        leaves = []
        for pair in range(count):
            kp = _word(pair)
            prf_base = lt + prf_type + kp
            hash_base = lt + hash_type + kp
            tops = []
            for chain in chains:
                h = f_state.copy()
                h.update(prf_base + chain + _ZERO4 + sk_seed)
                tmp = h.digest()[:n] if sha2 else h.digest(n)
                base = hash_base + chain
                if sha2 and n == 32:
                    for step in steps:
                        h = f_state.copy()
                        h.update(base + step + tmp)
                        tmp = h.digest()
                elif sha2:
                    for step in steps:
                        h = f_state.copy()
                        h.update(base + step + tmp)
                        tmp = h.digest()[:n]
                else:
                    for step in steps:
                        h = f_state.copy()
                        h.update(base + step + tmp)
                        tmp = h.digest(n)
                tops.append(tmp)
            h = t_state.copy()
            h.update(lt + pk_type + kp + _ZERO8 + b''.join(tops))
            leaves.append(h.digest()[:n] if sha2 else h.digest(n))
        return leaves

    def _wots_sign(self, keyed: tuple[Any, Any], message: bytes, sk_seed: bytes, layer: int,
                   tree: int, pair: int) -> bytes:
        """Algorithm 7."""
        f_state = keyed[0]
        lt, kp = self._layer_tree(layer, tree), _word(pair)
        prf_base = lt + self._type(WOTS_PRF) + kp
        hash_base = lt + self._type(WOTS_HASH) + kp
        out = []
        for chain, digit in enumerate(self._checksummed(message)):
            tmp = self._digest(f_state, prf_base + _WORD[chain] + _ZERO4 + sk_seed)
            base = hash_base + _WORD[chain]
            for step in range(digit):
                tmp = self._digest(f_state, base + _WORD[step] + tmp)
            out.append(tmp)
        return b''.join(out)

    def _wots_pk_from_sig(self, keyed: tuple[Any, Any], signature: bytes, message: bytes,
                          lt: bytes, kp: bytes) -> bytes:
        """Algorithm 8."""
        f_state, t_state = keyed
        n = self.n
        hash_base = lt + self._type(WOTS_HASH) + kp
        tops = []
        for chain, digit in enumerate(self._checksummed(message)):
            tmp = signature[chain * n:(chain + 1) * n]
            base = hash_base + _WORD[chain]
            for step in range(digit, 15):
                tmp = self._digest(f_state, base + _WORD[step] + tmp)
            tops.append(tmp)
        return self._digest(t_state, lt + self._type(WOTS_PK) + kp + _ZERO8 + b''.join(tops))

    # ----------------------------------------------------------------- trees ---
    def _tree_levels(self, h_state: Any, leaves: list[bytes], node_prefix: bytes,
                     first_index: int = 0) -> list[list[bytes]]:
        """Hash `leaves` up to one root. Level z node i is H(ADRS(height z, index
        first_index/2^z + i), left || right); node_prefix holds the address up to the height."""
        levels = [leaves]
        nodes, index = leaves, first_index
        height = 0
        while len(nodes) > 1:
            height += 1
            index >>= 1
            prefix = node_prefix + _word(height)
            nodes = [self._digest(h_state, prefix + _word(index + i) + nodes[2 * i] + nodes[2 * i + 1])
                     for i in range(len(nodes) // 2)]
            levels.append(nodes)
        return levels

    def _xmss_levels(self, keyed: tuple[Any, Any], sk_seed: bytes, layer: int,
                     tree: int) -> list[list[bytes]]:
        """Every node of one XMSS tree (Algorithm 9 for all nodes at once)."""
        leaves = self._wots_leaves(keyed, sk_seed, layer, tree, 1 << self.hp)
        prefix = self._layer_tree(layer, tree) + self._type(TREE) + _ZERO4
        return self._tree_levels(keyed[1], leaves, prefix)

    def _xmss_pk_from_sig(self, keyed: tuple[Any, Any], index: int, signature: bytes,
                          message: bytes, layer: int, tree: int) -> bytes:
        """Algorithm 11."""
        n, hp = self.n, self.hp
        lt = self._layer_tree(layer, tree)
        wots_bytes = self.len * n
        node = self._wots_pk_from_sig(keyed, signature[:wots_bytes], message, lt, _word(index))
        prefix = lt + self._type(TREE) + _ZERO4
        h_state = keyed[1]
        for z in range(hp):
            auth = signature[wots_bytes + z * n:wots_bytes + (z + 1) * n]
            parent = index >> 1
            address = prefix + _word(z + 1) + _word(parent)
            node = self._digest(h_state, address + (node + auth if index % 2 == 0 else auth + node))
            index = parent
        return node

    def _ht_sign(self, keyed: tuple[Any, Any], message: bytes, sk_seed: bytes, tree: int,
                 leaf: int) -> bytes:
        """Algorithm 12. Each layer's tree is built in full, which also gives its root."""
        parts, root = [], message
        for layer in range(self.d):
            if layer:
                leaf = tree & ((1 << self.hp) - 1)
                tree >>= self.hp
            levels = self._xmss_levels(keyed, sk_seed, layer, tree)
            parts.append(self._wots_sign(keyed, root, sk_seed, layer, tree, leaf))
            parts.extend(levels[z][(leaf >> z) ^ 1] for z in range(self.hp))
            root = levels[self.hp][0]
        return b''.join(parts)

    def _ht_verify(self, keyed: tuple[Any, Any], message: bytes, signature: bytes, tree: int,
                   leaf: int, pk_root: bytes) -> bool:
        """Algorithm 13."""
        xmss_bytes = (self.len + self.hp) * self.n
        node = message
        for layer in range(self.d):
            if layer:
                leaf = tree & ((1 << self.hp) - 1)
                tree >>= self.hp
            part = signature[layer * xmss_bytes:(layer + 1) * xmss_bytes]
            node = self._xmss_pk_from_sig(keyed, leaf, part, node, layer, tree)
        return hmac.compare_digest(node, pk_root)

    # ------------------------------------------------------------------ FORS ---
    def _fors_sign(self, keyed: tuple[Any, Any], md: bytes, sk_seed: bytes, tree: int,
                   pair: int) -> tuple[bytes, list[bytes]]:
        """Algorithm 16, building each FORS tree in full. Returns (SIG_FORS, the k roots)."""
        f_state, h_state = keyed
        n, a, sha2 = self.n, self.a, self.sha2
        lt, kp = self._layer_tree(0, tree), _word(pair)
        prf_base = lt + self._type(FORS_PRF) + kp + _ZERO4
        leaf_base = lt + self._type(FORS_TREE) + kp + _ZERO4
        node_prefix = lt + self._type(FORS_TREE) + kp
        size = 1 << a
        parts, roots = [], []
        for i, index in enumerate(_base_2b(md, a, self.k)):
            first = i * size
            leaves = []
            for j in range(first, first + size):
                word = _word(j)
                h = f_state.copy()
                h.update(prf_base + word + sk_seed)
                secret = h.digest()[:n] if sha2 else h.digest(n)
                h = f_state.copy()
                h.update(leaf_base + word + secret)
                leaves.append(h.digest()[:n] if sha2 else h.digest(n))
            levels = self._tree_levels(h_state, leaves, node_prefix, first)
            parts.append(self._digest(f_state, prf_base + _word(first + index) + sk_seed))
            parts.extend(levels[z][(index >> z) ^ 1] for z in range(a))
            roots.append(levels[a][0])
        return b''.join(parts), roots

    def _fors_pk_from_sig(self, keyed: tuple[Any, Any], signature: bytes, md: bytes,
                          tree: int, pair: int) -> bytes:
        """Algorithm 17."""
        f_state, h_state = keyed
        n, a = self.n, self.a
        lt, kp = self._layer_tree(0, tree), _word(pair)
        prefix = lt + self._type(FORS_TREE) + kp
        roots = []
        for i, index in enumerate(_base_2b(md, a, self.k)):
            offset = i * (a + 1) * n
            node_index = (i << a) + index
            node = self._digest(f_state, prefix + _ZERO4 + _word(node_index) + signature[offset:offset + n])
            for z in range(a):
                auth = signature[offset + (z + 1) * n:offset + (z + 2) * n]
                parent = node_index >> 1
                address = prefix + _word(z + 1) + _word(parent)
                node = self._digest(h_state, address + (node + auth if node_index % 2 == 0 else auth + node))
                node_index = parent
            roots.append(node)
        return self._digest(h_state, lt + self._type(FORS_ROOTS) + kp + _ZERO8 + b''.join(roots))

    # ------------------------------------------------------------ SLH-DSA ---
    def _split_digest(self, digest: bytes) -> tuple[bytes, int, int]:
        md = digest[:self.md_bytes]
        tree_raw = digest[self.md_bytes:self.md_bytes + self.tree_bytes]
        leaf_raw = digest[self.md_bytes + self.tree_bytes:self.m]
        tree = int.from_bytes(tree_raw, 'big') & ((1 << self.tree_bits) - 1)
        leaf = int.from_bytes(leaf_raw, 'big') & ((1 << self.hp) - 1)
        return md, tree, leaf

    def keygen_internal(self, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
        """Algorithm 18. Returns (SK, PK) as raw bytes."""
        n = self.n
        if not len(sk_seed) == len(sk_prf) == len(pk_seed) == n:
            raise ValueError(f'{self.name} key generation takes three {n}-byte seeds')
        keyed = self._keyed(pk_seed)
        pk_root = self._xmss_levels(keyed, sk_seed, self.d - 1, 0)[self.hp][0]
        return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root

    def keygen(self) -> tuple[bytes, bytes]:
        """Algorithm 21, with seeds from the operating system's random source."""
        n = self.n
        return self.keygen_internal(os.urandom(n), os.urandom(n), os.urandom(n))

    def sign_internal(self, message: bytes, sk: bytes, addrnd: bytes | None = None) -> bytes:
        """Algorithm 19. addrnd None: the deterministic variant (opt_rand = PK.seed)."""
        n = self.n
        if len(sk) != self.sk_bytes:
            raise ValueError(f'{self.name} private keys are {self.sk_bytes} bytes')
        if addrnd is not None and len(addrnd) != n:
            raise ValueError(f'{self.name} additional randomness is {n} bytes')
        sk_seed, sk_prf, pk_seed, pk_root = sk[:n], sk[n:2 * n], sk[2 * n:3 * n], sk[3 * n:]
        keyed = self._keyed(pk_seed)
        r = self._prf_msg(sk_prf, pk_seed if addrnd is None else addrnd, message)
        md, tree, leaf = self._split_digest(self._h_msg(r, pk_seed, pk_root, message))
        sig_fors, roots = self._fors_sign(keyed, md, sk_seed, tree, leaf)
        lt, kp = self._layer_tree(0, tree), _word(leaf)
        pk_fors = self._digest(keyed[1], lt + self._type(FORS_ROOTS) + kp + _ZERO8 + b''.join(roots))
        return r + sig_fors + self._ht_sign(keyed, pk_fors, sk_seed, tree, leaf)

    def verify_internal(self, message: bytes, signature: bytes, pk: bytes) -> bool:
        """Algorithm 20."""
        n = self.n
        if len(pk) != self.pk_bytes or len(signature) != self.sig_bytes:
            return False
        pk_seed, pk_root = pk[:n], pk[n:]
        keyed = self._keyed(pk_seed)
        r = signature[:n]
        fors_end = n + self.k * (self.a + 1) * n
        md, tree, leaf = self._split_digest(self._h_msg(r, pk_seed, pk_root, message))
        pk_fors = self._fors_pk_from_sig(keyed, signature[n:fors_end], md, tree, leaf)
        return self._ht_verify(keyed, pk_fors, signature[fors_end:], tree, leaf, pk_root)

    @staticmethod
    def _external(message: bytes, context: bytes) -> bytes:
        """M' of Algorithms 22 and 24 (pure SLH-DSA): 0 || |ctx| || ctx || M."""
        if len(context) > MAX_CONTEXT_BYTES:
            raise ValueError('SLH-DSA context strings are at most 255 bytes')
        return bytes([0, len(context)]) + context + message

    def sign(self, message: bytes, sk: bytes, context: bytes = b'',
             deterministic: bool = False) -> bytes:
        """Algorithm 22. Hedged by default: fresh randomness per signature."""
        addrnd = None if deterministic else os.urandom(self.n)
        return self.sign_internal(self._external(message, context), sk, addrnd)

    def verify(self, message: bytes, signature: bytes, pk: bytes, context: bytes = b'') -> bool:
        """Algorithm 24."""
        if len(context) > MAX_CONTEXT_BYTES:
            return False
        return self.verify_internal(self._external(message, context), signature, pk)


# FIPS 205, Table 2; object identifiers from NIST's CSOR register (RFC 9909).
_SETS = (
    # name                 n   h   d  h'  a   k   m  category OID arc
    ('SLH-DSA-SHA2-128s', 16, 63, 7, 9, 12, 14, 30, 1, 20),
    ('SLH-DSA-SHA2-128f', 16, 66, 22, 3, 6, 33, 34, 1, 21),
    ('SLH-DSA-SHA2-192s', 24, 63, 7, 9, 14, 17, 39, 3, 22),
    ('SLH-DSA-SHA2-192f', 24, 66, 22, 3, 8, 33, 42, 3, 23),
    ('SLH-DSA-SHA2-256s', 32, 64, 8, 8, 14, 22, 47, 5, 24),
    ('SLH-DSA-SHA2-256f', 32, 68, 17, 4, 9, 35, 49, 5, 25),
    ('SLH-DSA-SHAKE-128s', 16, 63, 7, 9, 12, 14, 30, 1, 26),
    ('SLH-DSA-SHAKE-128f', 16, 66, 22, 3, 6, 33, 34, 1, 27),
    ('SLH-DSA-SHAKE-192s', 24, 63, 7, 9, 14, 17, 39, 3, 28),
    ('SLH-DSA-SHAKE-192f', 24, 66, 22, 3, 8, 33, 42, 3, 29),
    ('SLH-DSA-SHAKE-256s', 32, 64, 8, 8, 14, 22, 47, 5, 30),
    ('SLH-DSA-SHAKE-256f', 32, 68, 17, 4, 9, 35, 49, 5, 31),
)
PARAMETER_SETS = {row[0]: ParameterSet(*row[:9], oid=f'2.16.840.1.101.3.4.3.{row[9]}')
                  for row in _SETS}
SLH_DSA_SHA2_256S = PARAMETER_SETS['SLH-DSA-SHA2-256s']
_BY_IDENTIFIER = {ps.algorithm_identifier: ps for ps in PARAMETER_SETS.values()}


# ------------------------------------------------------------- encodings ---
_PEM = re.compile(rb'-----BEGIN ([A-Z ]+)-----\r?\n([A-Za-z0-9+/=\r\n]+?)\r?\n?-----END \1-----\r?\n?\Z')
_MAX_PEM_BYTES = 4096


def _pem_body(data: bytes, label: str) -> bytes:
    if not isinstance(data, (bytes, bytearray)) or len(data) > _MAX_PEM_BYTES:
        raise ValueError('not an SLH-DSA PEM key')
    match = _PEM.match(bytes(data).strip() + b'\n')
    if not match or match.group(1).decode('ascii') != label:
        raise ValueError(f'expected one PEM {label}')
    body = b''.join(match.group(2).split())
    der = base64.b64decode(body, validate=True)
    if base64.b64encode(der) != body:
        raise ValueError('PEM body is not canonical base64')
    return der


def _pem(label: str, der: bytes) -> bytes:
    body = base64.b64encode(der)
    lines = b'\n'.join(body[i:i + 64] for i in range(0, len(body), 64))
    return b'-----BEGIN ' + label.encode() + b'-----\n' + lines + b'\n-----END ' + label.encode() + b'-----\n'


def _read_tlv(data: bytes, offset: int, tag: int) -> tuple[bytes, int]:
    """One DER element of `tag` at `offset` (definite, minimal lengths only)."""
    if offset + 2 > len(data) or data[offset] != tag:
        raise ValueError('malformed DER')
    first = data[offset + 1]
    offset += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if not 1 <= count <= 2 or offset + count > len(data):
            raise ValueError('malformed DER length')
        length = int.from_bytes(data[offset:offset + count], 'big')
        offset += count
        if length < 0x80 or (count == 2 and length < 0x100):
            raise ValueError('DER length is not minimal')
    if offset + length > len(data):
        raise ValueError('truncated DER')
    return data[offset:offset + length], offset + length


def public_key_from_der(der: bytes) -> SLHDSAPublicKey:
    """A SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING raw key }."""
    body, end = _read_tlv(der, 0, 0x30)
    if end != len(der):
        raise ValueError('trailing data after the public key')
    algorithm, offset = _read_tlv(body, 0, 0x30)
    params = _BY_IDENTIFIER.get(_der(0x30, algorithm))
    if params is None:
        raise ValueError('not an SLH-DSA public key')
    bits, offset = _read_tlv(body, offset, 0x03)
    if offset != len(body) or not bits or bits[0] != 0 or len(bits) - 1 != params.pk_bytes:
        raise ValueError(f'malformed {params.name} public key')
    return SLHDSAPublicKey(params, bits[1:])


def private_key_from_der(der: bytes) -> SLHDSAPrivateKey:
    """PKCS#8 OneAsymmetricKey v1: SEQUENCE { INTEGER 0, AlgorithmIdentifier, OCTET STRING raw key }."""
    body, end = _read_tlv(der, 0, 0x30)
    if end != len(der):
        raise ValueError('trailing data after the private key')
    version, offset = _read_tlv(body, 0, 0x02)
    if version != b'\x00':
        raise ValueError('unsupported PKCS#8 version')
    algorithm, offset = _read_tlv(body, offset, 0x30)
    params = _BY_IDENTIFIER.get(_der(0x30, algorithm))
    if params is None:
        raise ValueError('not an SLH-DSA private key')
    raw, offset = _read_tlv(body, offset, 0x04)
    if offset != len(body) or len(raw) != params.sk_bytes:
        raise ValueError(f'malformed {params.name} private key')
    return SLHDSAPrivateKey(params, raw)


def load_pem_public_key(data: bytes) -> SLHDSAPublicKey:
    return public_key_from_der(_pem_body(data, 'PUBLIC KEY'))


def load_pem_private_key(data: bytes) -> SLHDSAPrivateKey:
    return private_key_from_der(_pem_body(data, 'PRIVATE KEY'))


def is_slhdsa_public_pem(data: bytes) -> bool:
    try:
        load_pem_public_key(data)
    except ValueError:
        return False
    return True


# ------------------------------------------------------------ key objects ---
def _format_name(value: Any) -> str:
    """'DER', 'PKCS8', ...: the member name of a `cryptography` serialization enum.

    Older releases use Python enums (`.name`); cryptography 50 uses Rust ones, whose
    str() is 'Encoding.DER'.
    """
    name = getattr(value, 'name', None)
    return (name if isinstance(name, str) else str(value)).rsplit('.', 1)[-1]


class SLHDSAPublicKey:
    """An SLH-DSA public key, used like a `cryptography` public key object."""

    def __init__(self, params: ParameterSet, raw: bytes):
        if len(raw) != params.pk_bytes:
            raise ValueError(f'{params.name} public keys are {params.pk_bytes} bytes')
        self.params, self._raw = params, bytes(raw)

    @classmethod
    def from_public_bytes(cls, raw: bytes, params: ParameterSet = SLH_DSA_SHA2_256S) -> SLHDSAPublicKey:
        return cls(params, raw)

    def public_bytes_raw(self) -> bytes:
        return self._raw

    def public_bytes(self, encoding: Any, format: Any) -> bytes:  # noqa: A002 - cryptography's API
        """Encoding.Raw / PublicFormat.Raw, or DER / PEM SubjectPublicKeyInfo."""
        encoding, form = _format_name(encoding), _format_name(format)
        if encoding == 'Raw' and form == 'Raw':
            return self._raw
        if form != 'SubjectPublicKeyInfo':
            raise ValueError('SLH-DSA public keys encode as Raw or SubjectPublicKeyInfo')
        der = _der(0x30, self.params.algorithm_identifier + _der(0x03, b'\x00' + self._raw))
        if encoding == 'DER':
            return der
        if encoding == 'PEM':
            return _pem('PUBLIC KEY', der)
        raise ValueError(f'unsupported encoding {encoding}')

    def verify(self, signature: bytes, data: bytes, context: bytes = b'') -> None:
        """Raise InvalidSignature unless `signature` is a valid pure SLH-DSA signature."""
        if not self.params.verify(bytes(data), bytes(signature), self._raw, bytes(context)):
            raise InvalidSignature()

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SLHDSAPublicKey) and other.params is self.params \
            and hmac.compare_digest(other._raw, self._raw)

    def __hash__(self) -> int:
        return hash((self.params.name, self._raw))


class SLHDSAPrivateKey:
    """An SLH-DSA private key, used like a `cryptography` private key object."""

    def __init__(self, params: ParameterSet, raw: bytes):
        if len(raw) != params.sk_bytes:
            raise ValueError(f'{params.name} private keys are {params.sk_bytes} bytes')
        n = params.n
        # A private key holds its public key; check it, so a damaged key file never signs.
        expected = params.keygen_internal(raw[:n], raw[n:2 * n], raw[2 * n:3 * n])[0]
        if not hmac.compare_digest(expected, bytes(raw)):
            raise ValueError(f'{params.name} private key does not match the public key it holds')
        self.params, self._raw = params, bytes(raw)

    @classmethod
    def generate(cls, params: ParameterSet = SLH_DSA_SHA2_256S) -> SLHDSAPrivateKey:
        return cls(params, params.keygen()[0])

    def public_key(self) -> SLHDSAPublicKey:
        return SLHDSAPublicKey(self.params, self._raw[2 * self.params.n:])

    def private_bytes_raw(self) -> bytes:
        return self._raw

    def private_bytes(self, encoding: Any, format: Any, encryption_algorithm: Any) -> bytes:  # noqa: A002
        """PKCS#8, unencrypted (seal it with rf_keyseal), as DER or PEM; or Raw."""
        encoding, form = _format_name(encoding), _format_name(format)
        if type(encryption_algorithm).__name__ != 'NoEncryption':
            raise ValueError('SLH-DSA private keys are serialised unencrypted')
        if encoding == 'Raw' and form == 'Raw':
            return self._raw
        if form != 'PKCS8':
            raise ValueError('SLH-DSA private keys encode as Raw or PKCS8')
        der = _der(0x30, _der(0x02, b'\x00') + self.params.algorithm_identifier + _der(0x04, self._raw))
        if encoding == 'DER':
            return der
        if encoding == 'PEM':
            return _pem('PRIVATE KEY', der)
        raise ValueError(f'unsupported encoding {encoding}')

    def sign(self, data: bytes, context: bytes = b'') -> bytes:
        """A hedged pure SLH-DSA signature, verified before it is returned."""
        signature = self.params.sign(bytes(data), self._raw, bytes(context))
        self.public_key().verify(signature, data, context)  # a fault never leaves this process
        return signature
