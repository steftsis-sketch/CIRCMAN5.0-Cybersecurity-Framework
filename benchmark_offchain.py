"""Run genuine, reproducible off-chain Merkle benchmarks (not EVM gas)."""
from __future__ import annotations
import argparse
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import statistics
import time
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from src.incidents import make_incidents
from src.merkle import hash_incident, MerkleTree, verify_proof, KECCAK_BACKEND

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'results'
FIG=ROOT/'figures'


def timed_avg_ms(fn, n=50):
    t0=time.perf_counter_ns()
    for _ in range(n):
        fn()
    return (time.perf_counter_ns()-t0)/1e6/n


def plot(records):
    xs=[r['batch_size'] for r in records]
    metrics=[
        ('build_ms','Build time (ms)','merkle_build_time.png'),
        ('proof_gen_ms','Proof generation (ms / proof)','merkle_proof_generation.png'),
        ('proof_verify_ms','Proof verification (ms / proof)','merkle_proof_verification.png'),
        ('proof_bytes','Proof size (bytes)','merkle_proof_size.png'),
    ]
    for key,label,filename in metrics:
        fig,ax=plt.subplots(figsize=(7.8,4.5))
        ax.plot(xs,[r[key] for r in records],marker='o',linewidth=2)
        ax.set_xlabel('Number of incidents in batch (N)')
        ax.set_ylabel(label)
        ax.set_title('Merkle Tree: '+label)
        ax.grid(True,alpha=.25)
        fig.tight_layout()
        fig.savefig(FIG/filename,dpi=180)
        plt.close(fig)


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--sizes',default='8,16,32,64,128,256,512,1024',help='comma-separated sizes')
    ap.add_argument('--repeats',type=int,default=5)
    ap.add_argument('--csv',default=None,help='optional real incident CSV, minimum max(sizes) rows')
    args=ap.parse_args()
    sizes=[int(s) for s in args.sizes.split(',')]
    if min(sizes)<1 or args.repeats<1:
        ap.error('sizes and repeats must be positive')
    OUT.mkdir(exist_ok=True)
    FIG.mkdir(exist_ok=True)
    rows=[]
    # Data hashing is separately timed below; tree build covers only internal hashes.
    for n in sizes:
        incidents=make_incidents(n,args.csv)
        leaf_start=time.perf_counter_ns()
        leaves=[hash_incident(obj) for obj in incidents]
        leaf_hash_ms=(time.perf_counter_ns()-leaf_start)/1e6
        measures=[]
        for trial in range(args.repeats):
            t0=time.perf_counter_ns()
            tree=MerkleTree(leaves)
            build_ms=(time.perf_counter_ns()-t0)/1e6
            i=(trial*11+3)%n
            proof=tree.proof(i)
            proof_gen_ms=timed_avg_ms(lambda: tree.proof(i),n=1000)
            proof_verify_ms=timed_avg_ms(lambda: verify_proof(leaves[i],proof,tree.root),n=30)
            modified=dict(incidents[i], _tampered=True)
            tampered_leaf=hash_incident(modified)
            valid=verify_proof(leaves[i],proof,tree.root)
            rejected=not verify_proof(tampered_leaf,proof,tree.root)
            if not valid or not rejected:
                raise AssertionError('Merkle integrity check failed')
            measures.append((build_ms,proof_gen_ms,proof_verify_ms,len(proof)*32,len(proof)))
        row={
            'batch_size':n,
            'leaf_hash_total_ms':round(leaf_hash_ms,6),
            'build_ms':round(statistics.median(x[0] for x in measures),6),
            'preprocess_total_ms':round(leaf_hash_ms+statistics.median(x[0] for x in measures),6),
            'proof_gen_ms':round(statistics.median(x[1] for x in measures),6),
            'proof_verify_ms':round(statistics.median(x[2] for x in measures),6),
            'proof_bytes':measures[0][3],
            'proof_depth':measures[0][4],
            'legitimate_accepted':True,
            'tampered_rejected':True,
            'hash_backend':KECCAK_BACKEND,
            'source':'user_csv' if args.csv else 'synthetic',
        }
        rows.append(row)
        print(f'N={n:5d}  build={row["build_ms"]:9.4f}ms  proof={row["proof_bytes"]:4d}B  verify={row["proof_verify_ms"]:9.4f}ms')
    output=OUT/'offchain_merkle_results.csv'
    with output.open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=rows[0].keys())
        writer.writeheader();writer.writerows(rows)
    metadata={
        'timestamp_utc':datetime.now(timezone.utc).isoformat(),
        'experiment':'offchain_merkle',
        'sizes':sizes,'repeats':args.repeats,'seeded_indices':'(trial*11+3)%n',
        'keccak_engine':KECCAK_BACKEND,
        'python':platform.python_version(),'platform':platform.platform(),
        'data_provenance':'external_csv' if args.csv else 'deterministic_SYNTHETIC_test_incidents',
        'methodology':'Median of repetitions; proof times are mean of 1000/30 calls per trial; build excludes leaf hashing',
        'warning':'Not Ethereum gas or mainnet timing. These are local Python wall-clock measurements.'
    }
    (OUT/'offchain_metadata.json').write_text(json.dumps(metadata,indent=2),encoding='utf8')
    plot(rows)
    print('Saved',output)


if __name__=='__main__':
    main()
