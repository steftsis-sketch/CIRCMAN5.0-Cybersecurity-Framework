from src.merkle import keccak256, hash_incident, hash_pair, MerkleTree, verify_proof
from src.incidents import make_incidents
import pytest


def test_ethereum_keccak_known_vectors():
    assert keccak256(b"").hex() == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
    assert keccak256(b"abc").hex() == '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'


@pytest.mark.parametrize('n', [1, 2, 3, 4, 5, 7, 8, 9, 16, 25, 64])
def test_proofs_valid_and_tamper_rejected(n):
    items = make_incidents(n)
    leaves = [hash_incident(item) for item in items]
    tree = MerkleTree(leaves)
    for i, leaf in enumerate(leaves):
        assert verify_proof(leaf, tree.proof(i), tree.root)
        mutated = dict(items[i], risk_level='TAMPERED')
        assert not verify_proof(hash_incident(mutated), tree.proof(i), tree.root)


def test_swapped_sibling_works():
    a = keccak256(b'a')
    b = keccak256(b'b')
    assert hash_pair(a,b) == hash_pair(b,a)


def test_reject_empty_tree():
    with pytest.raises(ValueError):
        MerkleTree([])
