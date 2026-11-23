"""Ethereum-compatible Keccak-256 Merkle tree.

Protocol (this is a custom DOMAIN-SEPARATED tree, not OZ's default tree):
  leaf   = keccak256(0x00 || canonical_json_utf8)
  parent = keccak256(0x01 || min(childA, childB) || max(childA, childB))
An unpaired node is duplicated; each proof is a list of 32-byte siblings.
Sorted pairs mean no left/right direction bytes are needed.
"""
from __future__ import annotations
import json
from typing import Any, Sequence

try:
    from eth_utils import keccak as _fast_keccak
except ImportError:
    _fast_keccak = None

KECCAK_BACKEND = "eth_utils.keccak" if _fast_keccak else "pure_python_keccak256"
_MASK = (1 << 64) - 1
_R = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_RC = (
    0x0000000000000001, 0x0000000000008082,
    0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B,
    0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080,
    0x0000000080000001, 0x8000000080008008,
)


def _rot(value: int, bits: int) -> int:
    if bits == 0:
        return value
    return ((value << bits) | (value >> (64 - bits))) & _MASK


def _keccak_f(state: list[int]) -> None:
    for rc in _RC:
        parity = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20] for x in range(5)]
        delta = [parity[(x-1) % 5] ^ _rot(parity[(x+1) % 5], 1) for x in range(5)]
        for y in range(5):
            for x in range(5):
                state[x + 5*y] ^= delta[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5*((2*x + 3*y) % 5)] = _rot(state[x + 5*y], _R[x][y])
        for y in range(5):
            for x in range(5):
                state[x + 5*y] = (b[x+5*y] ^ ((~b[(x+1) % 5 + 5*y]) & b[(x+2) % 5 + 5*y])) & _MASK
        state[0] ^= rc


def keccak256(message: bytes) -> bytes:
    """Pure Python Keccak-256 fallback when Ethereum packages aren't installed."""
    if _fast_keccak is not None:
        return bytes(_fast_keccak(message))
    rate = 136  # 1088 bits (Keccak-256 rate)
    padding = bytearray(message)
    padding.append(0x01)  # Keccak domain suffix; SHA3 uses 0x06 and is NOT Ethereum-compatible
    while len(padding) % rate:
        padding.append(0)
    padding[-1] ^= 0x80
    s = [0] * 25
    for off in range(0, len(padding), rate):
        block = padding[off:off+rate]
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(block[i*8:i*8+8], "little")
        _keccak_f(s)
    return b"".join(x.to_bytes(8, "little") for x in s)[:32]


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def hash_incident(incident: dict) -> bytes:
    return keccak256(b"\x00" + canonical_json(incident))


def hash_pair(a: bytes, b: bytes) -> bytes:
    assert len(a) == len(b) == 32
    lo, hi = (a, b) if a <= b else (b, a)
    return keccak256(b"\x01" + lo + hi)


class MerkleTree:
    def __init__(self, leaves: Sequence[bytes]):
        if not leaves:
            raise ValueError("Cannot construct a Merkle tree from zero leaves")
        if any(len(leaf) != 32 for leaf in leaves):
            raise ValueError("Every leaf must be bytes32")
        self.levels: list[list[bytes]] = [list(leaves)]
        while len(self.levels[-1]) > 1:
            current = self.levels[-1]
            nxt = [hash_pair(current[i], current[i+1] if i+1 < len(current) else current[i])
                   for i in range(0, len(current), 2)]
            self.levels.append(nxt)

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def proof(self, index: int) -> list[bytes]:
        if not (0 <= index < len(self.levels[0])):
            raise IndexError("Leaf index outside tree")
        out = []
        for layer in self.levels[:-1]:
            sibling = index ^ 1
            out.append(layer[sibling] if sibling < len(layer) else layer[index])
            index //= 2
        return out


def verify_proof(leaf: bytes, proof: Sequence[bytes], root: bytes) -> bool:
    if len(leaf) != 32 or len(root) != 32 or any(len(s) != 32 for s in proof):
        return False
    computed = leaf
    for sibling in proof:
        computed = hash_pair(computed, sibling)
    return computed == root
