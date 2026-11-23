"""Run only when web3/eth-tester/solcx are installed and solc 0.8.24 exists locally."""
import pytest
from src.incidents import make_incidents
from src.merkle import MerkleTree, hash_incident


def test_evm_proof_odd_and_even_batch():
    pytest.importorskip('web3')
    solcx=pytest.importorskip('solcx')
    pytest.importorskip('eth_tester')
    if '0.8.24' not in [str(v) for v in solcx.get_installed_solc_versions()]:
        pytest.skip('solc 0.8.24 not installed; benchmark script installs it on first run')
    from src.benchmark_ethereum import compiler_artifact, receipt_of
    from web3 import Web3,EthereumTesterProvider
    from eth_tester import EthereumTester, PyEVMBackend
    w3=Web3(EthereumTesterProvider(EthereumTester(backend=PyEVMBackend())))
    acct=w3.eth.accounts[0]
    abi,bytecode=compiler_artifact('0.8.24')
    fac=w3.eth.contract(abi=abi, bytecode=bytecode)
    for n in (3,4):
        leaves=[hash_incident(x) for x in make_incidents(n)]
        tree=MerkleTree(leaves)
        receipt=receipt_of(w3,fac.constructor(),acct)
        contract=w3.eth.contract(address=receipt.contractAddress,abi=abi)
        receipt_of(w3,contract.functions.registerBatch(tree.root,n),acct)
        for i in range(n):
            assert contract.functions.verifyMerkle(leaves[i],tree.proof(i),tree.root).call()
        assert not contract.functions.verifyMerkle(b'\x12'*32,tree.proof(0),tree.root).call()
