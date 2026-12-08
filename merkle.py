
"""Ethereum-compatible Keccak-256 Merkle tree.

Supported commitment protocols:

Legacy:
    leaf = keccak256(0x00 || canonical_json_utf8)

Salted:
    leaf = keccak256(0x00 || canonical_json_utf8 || nonce)

Internal nodes:
    parent = keccak256(
        0x01 || min(childA, childB) || max(childA, childB)
    )

Each salted commitment uses a cryptographically secure
32-byte nonce, which must remain off-chain until disclosure.

An unpaired node is duplicated.
Proofs contain 32-byte sibling hashes.
Sorted pairs remove the need for direction indicators.

This is a custom domain-separated Merkle tree,
not OpenZeppelin's default Merkle tree.
"""

from __future__ import annotations

import json
import secrets
import hmac

from typing import Any, Sequence


try:
    from eth_utils import keccak as _fast_keccak
except ImportError:
    _fast_keccak = None


HASH_SIZE = 32
NONCE_SIZE = 32

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

KECCAK_BACKEND = (
    "eth_utils.keccak"
    if _fast_keccak is not None
    else "pure_python_keccak256"
)


_MASK = (1 << 64) - 1

_R = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)


def _rot(value: int, bits: int) -> int:
    if bits == 0:
        return value

    return (
        (value << bits) |
        (value >> (64 - bits))
    ) & _MASK


def _keccak_f(state: list[int]) -> None:
    for rc in _RC:

        parity = [
            state[x]
            ^ state[x + 5]
            ^ state[x + 10]
            ^ state[x + 15]
            ^ state[x + 20]
            for x in range(5)
        ]

        delta = [
            parity[(x - 1) % 5]
            ^ _rot(parity[(x + 1) % 5], 1)
            for x in range(5)
        ]

        for y in range(5):
            for x in range(5):
                state[x + 5 * y] ^= delta[x]

        b = [0] * 25

        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rot(
                    state[x + 5 * y],
                    _R[x][y],
                )

        for y in range(5):
            for x in range(5):
                state[x + 5 * y] = (
                    b[x + 5 * y]
                    ^ (
                        (~b[(x + 1) % 5 + 5 * y])
                        & b[(x + 2) % 5 + 5 * y]
                    )
                ) & _MASK

        state[0] ^= rc


def keccak256(message: bytes) -> bytes:
    """Return an Ethereum-compatible Keccak-256 digest."""

    if not isinstance(message, bytes):
        raise TypeError("Message must be bytes")

    if _fast_keccak is not None:
        return bytes(_fast_keccak(message))

    rate = 136

    padding = bytearray(message)
    padding.append(0x01)

    while len(padding) % rate:
        padding.append(0)

    padding[-1] ^= 0x80

    state = [0] * 25

    for offset in range(0, len(padding), rate):
        block = padding[offset:offset + rate]

        for i in range(rate // 8):
            state[i] ^= int.from_bytes(
                block[i * 8:i * 8 + 8],
                "little",
            )

        _keccak_f(state)

    return b"".join(
        value.to_bytes(8, "little")
        for value in state
    )[:HASH_SIZE]


def canonical_json(obj: Any) -> bytes:
    """Serialize a JSON-compatible object deterministically."""

    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def generate_nonce() -> bytes:
    """Generate a cryptographically secure 256-bit nonce."""

    return secrets.token_bytes(NONCE_SIZE)


def _validate_nonce(nonce: bytes | str) -> bytes:
    """Normalize and validate a binary or hexadecimal nonce."""

    if isinstance(nonce, str):
        try:
            nonce = bytes.fromhex(nonce)
        except ValueError as exc:
            raise ValueError(
                "Invalid hexadecimal nonce"
            ) from exc

    if not isinstance(nonce, bytes):
        raise TypeError("Nonce must be bytes or hex string")

    if len(nonce) != NONCE_SIZE:
        raise ValueError("Nonce must contain exactly 32 bytes")

    return nonce


def _is_hash(value: Any) -> bool:
    return (
        isinstance(value, bytes)
        and len(value) == HASH_SIZE
    )


def hash_incident(
    incident: dict,
    nonce: bytes | str | None = None,
    *,
    require_nonce: bool = False,
) -> bytes:
    """Compute an incident commitment.

    The nonce may be supplied explicitly or through
    the reserved '_nonce' field.

    Legacy hashing is supported for reproducibility.
    Set require_nonce=True for salted commitments.
    """

    if not isinstance(incident, dict):
        raise TypeError("Incident must be a dictionary")

    record = dict(incident)

    if "_nonce" in record:
        embedded_nonce = _validate_nonce(
            record.pop("_nonce")
        )

        if nonce is not None:
            supplied_nonce = _validate_nonce(nonce)

            if supplied_nonce != embedded_nonce:
                raise ValueError("Conflicting nonces")

        nonce = embedded_nonce

    payload = canonical_json(record)

    if nonce is None:
        if require_nonce:
            raise ValueError(
                "Salted commitments require a nonce"
            )

        return keccak256(
            LEAF_PREFIX + payload
        )

    nonce_bytes = _validate_nonce(nonce)

    return keccak256(
        LEAF_PREFIX
        + payload
        + nonce_bytes
    )


def create_commitment(incident: dict) -> dict:
    """Create a salted commitment and its off-chain record.

    The returned nonce must be stored securely off-chain.
    Only the commitment should be registered on-chain.
    """

    if not isinstance(incident, dict):
        raise TypeError("Incident must be a dictionary")

    if "_nonce" in incident:
        raise ValueError(
            "Incident already contains a nonce"
        )

    nonce = generate_nonce()

    commitment = hash_incident(
        incident,
        nonce,
        require_nonce=True,
    )

    return {
        "incident": json.loads(
            canonical_json(incident).decode("utf-8")
        ),
        "nonce": nonce.hex(),
        "commitment": commitment.hex(),
    }


def verify_commitment(
    incident: dict,
    nonce: bytes | str,
    expected_commitment: bytes,
) -> bool:
    """Verify an incident against a salted commitment."""

    if not _is_hash(expected_commitment):
        return False

    try:
        computed = hash_incident(
            incident,
            nonce,
            require_nonce=True,
        )
    except (TypeError, ValueError):
        return False

    return hmac.compare_digest(
        computed,
        expected_commitment,
    )


def hash_pair(a: bytes, b: bytes) -> bytes:
    """Hash two sorted children using domain separation."""

    if not _is_hash(a) or not _is_hash(b):
        raise ValueError(
            "Both children must be valid bytes32 hashes"
        )

    lo, hi = (a, b) if a <= b else (b, a)

    return keccak256(
        NODE_PREFIX + lo + hi
    )


class MerkleTree:
    """Domain-separated binary Merkle tree."""

    def __init__(self, leaves: Sequence[bytes]):

        leaves = list(leaves)

        if not leaves:
            raise ValueError(
                "Cannot construct a tree from zero leaves"
            )

        if any(not _is_hash(leaf) for leaf in leaves):
            raise ValueError(
                "Every leaf must be a valid bytes32 hash"
            )

        self.levels: list[list[bytes]] = [leaves]

        while len(self.levels[-1]) > 1:

            current = self.levels[-1]

            next_level = [
                hash_pair(
                    current[i],
                    current[i + 1]
                    if i + 1 < len(current)
                    else current[i],
                )
                for i in range(0, len(current), 2)
            ]

            self.levels.append(next_level)

    @property
    def root(self) -> bytes:
        """Return the Merkle root."""

        return self.levels[-1][0]

    @property
    def root_hex(self) -> str:
        """Return the hexadecimal Merkle root."""

        return "0x" + self.root.hex()

    @property
    def leaf_count(self) -> int:
        """Return the number of incident commitments."""

        return len(self.levels[0])

    @property
    def depth(self) -> int:
        """Return the number of levels above the leaves."""

        return len(self.levels) - 1

    def proof(self, index: int) -> list[bytes]:
        """Generate a membership proof for one leaf."""

        if not isinstance(index, int):
            raise TypeError("Index must be an integer")

        if not 0 <= index < self.leaf_count:
            raise IndexError("Leaf index outside tree")

        proof = []

        for layer in self.levels[:-1]:

            sibling = index ^ 1

            proof.append(
                layer[sibling]
                if sibling < len(layer)
                else layer[index]
            )

            index //= 2

        return proof

    def proof_hex(self, index: int) -> list[str]:
        """Return a proof in hexadecimal format."""

        return [
            "0x" + sibling.hex()
            for sibling in self.proof(index)
        ]


def verify_proof(
    leaf: bytes,
    proof: Sequence[bytes],
    root: bytes,
) -> bool:
    """Verify a Merkle membership proof."""

    if not _is_hash(leaf) or not _is_hash(root):
        return False

    if any(not _is_hash(sibling) for sibling in proof):
        return False

    computed = leaf

    for sibling in proof:
        computed = hash_pair(
            computed,
            sibling,
        )

    return hmac.compare_digest(
        computed,
        root,
    )


def verify_incident(
    incident: dict,
    nonce: bytes | str,
    proof: Sequence[bytes],
    root: bytes,
) -> bool:
    """Verify a salted incident against a Merkle root."""

    try:
        leaf = hash_incident(
            incident,
            nonce,
            require_nonce=True,
        )
    except (TypeError, ValueError):
        return False

    return verify_proof(
        leaf,
        proof,
        root,
    )
