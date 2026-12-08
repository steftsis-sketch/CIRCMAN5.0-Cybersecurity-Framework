
"""Tests for Ethereum-compatible Merkle trees and salted commitments."""

import pytest

from merkle import (
    keccak256,
    canonical_json,
    generate_nonce,
    hash_incident,
    hash_pair,
    MerkleTree,
    verify_proof,
    verify_incident,
    create_commitment,
    verify_commitment,
)

from incidents import make_incidents


def test_ethereum_keccak_known_vectors():
    assert keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e"
        "500b653ca82273b7bfad8045d85a470"
    )

    assert keccak256(b"abc").hex() == (
        "4e03657aea45a94fc7d47ba826c8d667"
        "c0d1e6e33a64a036ec44f58fa12d6c45"
    )


@pytest.mark.parametrize(
    "n", [1, 2, 3, 4, 5, 7, 8, 9, 16, 25, 64]
)
def test_proofs_valid_and_tamper_rejected(n):

    items = make_incidents(n)

    leaves = [
        hash_incident(item, require_nonce=True)
        for item in items
    ]

    tree = MerkleTree(leaves)

    for i, leaf in enumerate(leaves):

        assert verify_proof(
            leaf,
            tree.proof(i),
            tree.root,
        )

        mutated = dict(
            items[i],
            risk_level="TAMPERED",
        )

        assert not verify_proof(
            hash_incident(
                mutated,
                require_nonce=True,
            ),
            tree.proof(i),
            tree.root,
        )


def test_swapped_sibling_works():

    a = keccak256(b"a")
    b = keccak256(b"b")

    assert hash_pair(a, b) == hash_pair(b, a)


def test_reject_empty_tree():

    with pytest.raises(ValueError):
        MerkleTree([])


def test_nonce_uniqueness():

    items = make_incidents(100)

    nonces = {
        item["_nonce"]
        for item in items
    }

    assert len(nonces) == 100


def test_nonce_length():

    nonce = generate_nonce()

    assert isinstance(nonce, bytes)
    assert len(nonce) == 32


def test_incident_nonce_length():

    items = make_incidents(20)

    for item in items:

        nonce = bytes.fromhex(item["_nonce"])

        assert len(nonce) == 32


def test_deterministic_commitment():

    item = make_incidents(1)[0]

    first = hash_incident(
        item,
        require_nonce=True,
    )

    second = hash_incident(
        item,
        require_nonce=True,
    )

    assert first == second


def test_same_incident_different_nonces():

    incident = {
        "incident_id": "INC-001",
        "attack_type": "DDoS",
        "risk_level": "High",
    }

    first = hash_incident(
        incident,
        b"\x01" * 32,
        require_nonce=True,
    )

    second = hash_incident(
        incident,
        b"\x02" * 32,
        require_nonce=True,
    )

    assert first != second


def test_tampered_nonce():

    item = make_incidents(1)[0]

    original = hash_incident(
        item,
        require_nonce=True,
    )

    nonce = bytes.fromhex(item["_nonce"])

    modified = dict(item)

    modified["_nonce"] = (
        bytes([nonce[0] ^ 1]) + nonce[1:]
    ).hex()

    assert hash_incident(
        modified,
        require_nonce=True,
    ) != original


def test_missing_nonce():

    item = make_incidents(1)[0]

    del item["_nonce"]

    with pytest.raises(ValueError):

        hash_incident(
            item,
            require_nonce=True,
        )


@pytest.mark.parametrize("length", [0, 1, 16, 31, 33, 64])
def test_invalid_nonce_length(length):

    incident = {
        "incident_id": "INC-001",
        "risk_level": "High",
    }

    with pytest.raises(ValueError):

        hash_incident(
            incident,
            b"\x00" * length,
            require_nonce=True,
        )


@pytest.mark.parametrize(
    "field",
    [
        "incident_id",
        "attack_type",
        "risk_level",
        "detected_at_utc",
        "source",
    ],
)
def test_modified_incident_field(field):

    item = make_incidents(1)[0]

    original = hash_incident(
        item,
        require_nonce=True,
    )

    modified = dict(item)

    modified[field] = "TAMPERED"

    assert hash_incident(
        modified,
        require_nonce=True,
    ) != original


def test_tampered_merkle_proof():

    items = make_incidents(8)

    leaves = [
        hash_incident(item, require_nonce=True)
        for item in items
    ]

    tree = MerkleTree(leaves)

    proof = tree.proof(0)

    proof[0] = keccak256(b"tampered sibling")

    assert not verify_proof(
        leaves[0],
        proof,
        tree.root,
    )


def test_wrong_merkle_root():

    items = make_incidents(8)

    leaves = [
        hash_incident(item, require_nonce=True)
        for item in items
    ]

    tree = MerkleTree(leaves)

    wrong_root = keccak256(b"incorrect root")

    assert not verify_proof(
        leaves[0],
        tree.proof(0),
        wrong_root,
    )


def test_truncated_proof():

    items = make_incidents(8)

    leaves = [
        hash_incident(item, require_nonce=True)
        for item in items
    ]

    tree = MerkleTree(leaves)

    proof = tree.proof(0)[:-1]

    assert not verify_proof(
        leaves[0],
        proof,
        tree.root,
    )


def test_extended_proof():

    items = make_incidents(8)

    leaves = [
        hash_incident(item, require_nonce=True)
        for item in items
    ]

    tree = MerkleTree(leaves)

    proof = tree.proof(0)

    proof.append(keccak256(b"extra sibling"))

    assert not verify_proof(
        leaves[0],
        proof,
        tree.root,
    )


def test_single_leaf_tree():

    item = make_incidents(1)[0]

    leaf = hash_incident(
        item,
        require_nonce=True,
    )

    tree = MerkleTree([leaf])

    assert tree.root == leaf
    assert tree.depth == 0
    assert tree.proof(0) == []

    assert verify_proof(
        leaf,
        [],
        tree.root,
    )


def test_invalid_leaf_size():

    with pytest.raises(ValueError):

        MerkleTree([b"invalid"])


def test_invalid_proof_index():

    item = make_incidents(1)[0]

    tree = MerkleTree([
        hash_incident(item, require_nonce=True)
    ])

    with pytest.raises(IndexError):
        tree.proof(1)

    with pytest.raises(IndexError):
        tree.proof(-1)


def test_canonical_json_order():

    first = {
        "attack": "DDoS",
        "risk": "High",
    }

    second = {
        "risk": "High",
        "attack": "DDoS",
    }

    assert canonical_json(first) == canonical_json(second)


def test_create_and_verify_commitment():

    incident = {
        "incident_id": "INC-001",
        "attack_type": "DDoS",
        "risk_level": "High",
    }

    result = create_commitment(incident)

    commitment = bytes.fromhex(
        result["commitment"]
    )

    assert verify_commitment(
        result["incident"],
        result["nonce"],
        commitment,
    )


def test_verify_salted_incident():

    items = make_incidents(8)

    leaves = [
        hash_incident(item, require_nonce=True)
        for item in items
    ]

    tree = MerkleTree(leaves)

    for i, item in enumerate(items):

        assert verify_incident(
            item,
            item["_nonce"],
            tree.proof(i),
            tree.root,
        )


def test_domain_separation():

    incident = {
        "incident_id": "INC-001",
    }

    nonce = b"\x01" * 32

    leaf = hash_incident(
        incident,
        nonce,
        require_nonce=True,
    )

    expected = keccak256(
        b"\x00"
        + canonical_json(incident)
        + nonce
    )

    assert leaf == expected

    a = keccak256(b"a")
    b = keccak256(b"b")

    expected_parent = keccak256(
        b"\x01" + min(a, b) + max(a, b)
    )

    assert hash_pair(a, b) == expected_parent


def test_legacy_compatibility():

    item = make_incidents(
        1,
        salted=False,
    )[0]

    assert "_nonce" not in item

    expected = keccak256(
        b"\x00" + canonical_json(item)
    )

    assert hash_incident(item) == expected
