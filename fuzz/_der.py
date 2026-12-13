"""A structure-aware DER mutator shared by the fuzz targets for DER inputs.

Plain byte flips mostly break the outermost DER length and stop at the first parse, so
`DerMutator` parses the input into its TLV tree and mutates that (retag, graft a subtree
from a donor document, delete, duplicate, swap or append a child, edit a primitive),
re-encoding every length; part of the time it falls back to libFuzzer's byte mutations,
which keeps the DER reader itself under test.
"""
from __future__ import annotations

import random
from typing import Any, Callable

import atheris

TAGS = (0x01, 0x02, 0x04, 0x05, 0x06, 0x0A, 0x18, 0x30, 0x31, 0x80, 0xA0, 0xA1, 0xA2, 0xA3)


def tlv(tag: int, body: bytes) -> bytes:
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(size)]) + size + body


def tree(node, error: type[Exception]) -> list[Any]:
    """[tag, children (list) or body (bytes)] for a parsed node."""
    if node.tag & 0x20:
        try:
            return [node.tag, [tree(child, error) for child in node.children()]]
        except error:
            pass
    return [node.tag, node.body]


def encode(node: list[Any]) -> bytes:
    tag, value = node
    body = b''.join(encode(child) for child in value) if isinstance(value, list) else value
    return tlv(tag, body)


def nodes(node: list[Any], out: list[list[Any]]) -> list[list[Any]]:
    out.append(node)
    if isinstance(node[1], list):
        for child in node[1]:
            nodes(child, out)
    return out


class DerMutator:
    """libFuzzer custom mutator over DER. `parse` turns bytes into a node with .tag, .body
    and .children() and raises `error` on bad input; `donors` are genuine documents whose
    subtrees are grafted in."""

    def __init__(self, parse: Callable[[bytes], Any], error: type[Exception], donors: list[bytes]) -> None:
        self.parse, self.error = parse, error
        self.donors: list[list[Any]] = []
        for document in donors:
            nodes(tree(parse(document), error), self.donors)
        self.primitives = [node[1] for node in self.donors if isinstance(node[1], bytes)]

    def _copy(self, node: list[Any]) -> list[Any]:
        return tree(self.parse(encode(node)), self.error)

    def __call__(self, data: bytes, max_size: int, seed: int) -> bytes:
        rng = random.Random(seed)
        if rng.random() < 0.25:
            return atheris.Mutate(data, max_size)
        try:
            root = tree(self.parse(data), self.error)
        except self.error:
            return atheris.Mutate(data, max_size)
        for _ in range(rng.choice((1, 1, 1, 2, 3))):
            self._mutate(rng.choice(nodes(root, [])), rng)
        out = encode(root)
        return out if len(out) <= max_size else atheris.Mutate(data, max_size)

    def _mutate(self, node: list[Any], rng: random.Random) -> None:
        choice = rng.randrange(8)
        if choice == 0:
            node[0] = rng.choice(TAGS)
        elif choice == 1:  # graft a subtree from any genuine document
            donor = rng.choice(self.donors)
            node[0], node[1] = donor[0], self._copy(donor)[1]
        elif isinstance(node[1], list) and node[1]:
            children = node[1]
            index = rng.randrange(len(children))
            if choice == 2:
                del children[index]
            elif choice == 3:
                children.insert(index, self._copy(children[rng.randrange(len(children))]))
            elif choice == 4:
                other = rng.randrange(len(children))
                children[index], children[other] = children[other], children[index]
            else:
                children.append(self._copy(rng.choice(self.donors)))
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
                body = bytearray(rng.choice(self.primitives))
            node[1] = bytes(body)
