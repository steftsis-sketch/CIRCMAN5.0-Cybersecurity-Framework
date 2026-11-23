"""Measured Ethereum gas comparison on local EVM (web3 EthereumTesterProvider + PyEVM).

Run after `pip install -r requirements.txt`. Compiles Solidity 0.8.24 (downloads
compiler on first run). Receipts record true simulated-EVM gasUsed; no ETH is spent.
"""
from __future__ import annotations
import argparse
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import statistics
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from src.incidents import make_incidents
from src.merkle import hash_incident, MerkleTree, KECCAK_BACKEND

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'contracts' / 'IncidentMerkleRegistry.sol'
FIG = ROOT / 'figures'
OUT = ROOT / 'results'


def compiler_artifact(version: str):
    from solcx import compile_source, get_installed_solc_versions, install_solc
    if version not in [str(v) for v in get_installed_solc_versions()]:
        print(f'Installing solc {version} (requires internet the first time)')
        install_solc(version)
    result = compile_source(SOURCE.read_text(encoding='utf8'),
                            output_values=['abi', 'bin'],
                            solc_version=version, optimize=True, optimize_runs=200)
    contract = next(v for k,v in result.items() if k.endswith(':IncidentMerkleRegistry'))
    return contract['abi'], contract['bin']


def receipt_of(w3, action, account):
    tx = action.transact({'from': account, 'gas': 4_000_000})
    receipt = w3.eth.wait_for_transaction_receipt(tx)
    if receipt.status != 1:
        raise RuntimeError('EVM transaction reverted: ' + tx.hex())
    return receipt


def plot_results(rows):
    ns=[r['batch_size'] for r in rows]
    for series,labels,outfile,title in [
        ([('direct_registration_gas','Direct: one tx / incident'),('merkle_registration_gas','Merkle: one tx / batch')],None,'gas_total_registration.png','Ethereum registration gas: direct vs Merkle batch'),
        ([('direct_gas_per_incident','Direct gas / incident'),('merkle_gas_per_incident','Merkle anchor gas / incident')],None,'gas_per_incident.png','Amortized Ethereum anchoring gas per incident'),
        ([('direct_verify_gas','Direct lookup + event'),('merkle_verify_gas','Merkle proof + event')],None,'gas_verification.png','Ethereum on-chain verification gas (one incident)'),
    ]:
        fig,ax=plt.subplots(figsize=(8.4,4.8))
        for key,label in series:
            ax.plot(ns,[r[key] for r in rows],marker='o',linewidth=2,label=label)
        ax.set(xlabel='Batch size (number of incidents)',ylabel='Gas units',title=title)
        ax.grid(True,alpha=.25)
        ax.legend()
        fig.tight_layout()
        fig.savefig(FIG/outfile,dpi=180)
        plt.close(fig)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--sizes',default='8,16,32,64,128')
    ap.add_argument('--solc',default='0.8.24')
    ap.add_argument('--samples',type=int,default=3,help='proof checks per batch, up to batch size')
    ap.add_argument('--csv',default=None,help='user incident CSV (otherwise synthetic)')
    args=ap.parse_args()
    sizes=[int(s) for s in args.sizes.split(',')]
    if min(sizes)<1 or args.samples<1:
        ap.error('positive sizes and sample count required')

    from web3 import Web3, EthereumTesterProvider
    from eth_tester import EthereumTester, PyEVMBackend
    # PyEVMBackend enforces full EVM gas accounting; no MockBackend allowed.
    evm=EthereumTester(backend=PyEVMBackend())
    w3=Web3(EthereumTesterProvider(evm))
    assert w3.is_connected()
    account=w3.eth.accounts[0]
    abi, bytecode=compiler_artifact(args.solc)
    factory=w3.eth.contract(abi=abi,bytecode=bytecode)
    OUT.mkdir(exist_ok=True)
    FIG.mkdir(exist_ok=True)

    rows=[]
    for n in sizes:
        incidents=make_incidents(n,args.csv)
        leaves=[hash_incident(i) for i in incidents]
        tree=MerkleTree(leaves)

        # Fresh deployment each n, avoiding duplicate keys across experiment sizes.
        deployment=receipt_of(w3,factory.constructor(),account)
        contract=w3.eth.contract(address=deployment.contractAddress,abi=abi)
        direct_receipts=[receipt_of(w3,contract.functions.registerIncident(h),account) for h in leaves]
        direct_total=sum(int(r.gasUsed) for r in direct_receipts)
        batch_receipt=receipt_of(w3,contract.functions.registerBatch(tree.root,n),account)
        batch_total=int(batch_receipt.gasUsed)

        positions=sorted(set((i*(n-1)//max(1,min(n,args.samples)-1)) for i in range(min(n,args.samples))))
        direct_validation=[]
        merkle_validation=[]
        for index in positions:
            leaf=leaves[index]
            proof=tree.proof(index)
            # Real on-chain contract execution, including valid proof and rejection of tampering.
            assert contract.functions.verifyDirect(leaf).call() is True
            assert contract.functions.verifyMerkle(leaf,proof,tree.root).call() is True
            bad=hash_incident({**incidents[index],'_tampered':True})
            assert contract.functions.verifyMerkle(bad,proof,tree.root).call() is False
            assert contract.functions.verifyMerkle(leaf,proof,b'\x12'*32).call() is False
            direct_validation.append(receipt_of(w3,contract.functions.checkDirectAndLog(leaf),account).gasUsed)
            merkle_validation.append(receipt_of(w3,contract.functions.checkMerkleAndLog(leaf,proof,tree.root),account).gasUsed)

        row={
            'batch_size':n,
            'deploy_gas_excluded':int(deployment.gasUsed),
            'direct_registration_gas':direct_total,
            'merkle_registration_gas':batch_total,
            'direct_gas_per_incident':round(direct_total/n,2),
            'merkle_gas_per_incident':round(batch_total/n,2),
            'anchoring_gas_saving_pct':round((1-batch_total/direct_total)*100,2),
            'direct_verify_gas':int(statistics.median(direct_validation)),
            'merkle_verify_gas':int(statistics.median(merkle_validation)),
            'proof_depth':len(tree.proof(0)),
            'proof_bytes':len(tree.proof(0))*32,
            'valid_proof_accepted':True,
            'tampered_proof_rejected':True,
            'network':'local_eth_tester_pyevm',
            'data_source':'user_csv' if args.csv else 'synthetic',
        }
        print(f'N={n:4} direct={direct_total:>9,} gas | batch={batch_total:>7,} gas | saving={row["anchoring_gas_saving_pct"]:.1f}%')
        rows.append(row)

    output=OUT/'ethereum_gas_results.csv'
    with output.open('w',newline='',encoding='utf8') as f:
        wr=csv.DictWriter(f, fieldnames=rows[0].keys());wr.writeheader();wr.writerows(rows)
    metadata={
        'experiment':'ethereum_gas_local_evm',
        'timestamp_utc':datetime.now(timezone.utc).isoformat(),
        'web3_version':__import__('importlib.metadata',fromlist=['version']).version('web3'),
        'solc_version':args.solc,
        'compiler_optimization':'enabled, runs=200',
        'hash_backend':KECCAK_BACKEND,
        'chain_id':w3.eth.chain_id,
        'backend':'eth_tester.PyEVMBackend',
        'python':platform.python_version(),
        'batch_sizes':sizes,
        'proof_checks_per_size':args.samples,
        'input_csv':args.csv,
        'scope':'Gas used in receipt of real local EVM transactions. NOT mainnet gas price, latency, or ETH spent.',
        'comparator':'Direct stores n hashes via n separate tx; Merkle stores one root and size via one tx; verification measured separately.',
        'deployment_gas':'Reported but deliberately excluded from the savings comparison; both alternatives use the same deployed contract.'
    }
    (OUT/'ethereum_metadata.json').write_text(json.dumps(metadata,indent=2),encoding='utf8')
    plot_results(rows)
    print('Saved',output)


if __name__=='__main__':
    main()
