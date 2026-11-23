"""Editable Python recreation of supplied 4-leaf Merkle/Ethereum diagram."""
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'figures'


def block(ax, xy, width, height, title, subtitle='', face='#eaf1f8', edge='#6992b8', size=12):
    x,y = xy
    r = FancyBboxPatch((x,y), width,height,
                       boxstyle='round,pad=0.05,rounding_size=0.11',
                       facecolor=face,edgecolor=edge,linewidth=1.65)
    ax.add_patch(r)
    if subtitle:
        ax.text(x+width/2, y+height*0.62, title, va='center', ha='center', fontsize=size, fontweight='bold', color='#223b53')
        ax.text(x+width/2, y+height*0.30, subtitle, va='center', ha='center', fontsize=9.2, color='#52667a')
    else:
        ax.text(x+width/2,y+height/2,title,va='center',ha='center',fontsize=size, fontweight='bold',color='#223b53')


def arrow(ax, a, b, dash=False, color='#7b8da2', lw=1.5):
    patch = FancyArrowPatch(a, b, arrowstyle='-|>', mutation_scale=12,
                            color=color,linewidth=lw,
                            linestyle='--' if dash else '-')
    ax.add_patch(patch)


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    fig,ax=plt.subplots(figsize=(14,8.4),dpi=160)
    fig.patch.set_facecolor('white')
    ax.set_facecolor('white')
    ax.set_xlim(0,15)
    ax.set_ylim(0,10)
    ax.axis('off')
    ax.text(0.6,9.55,'Incident integrity anchoring with Merkle Trees on Ethereum',
            fontsize=19,fontweight='bold',color='#192d45')
    ax.text(0.6,9.13,'Off-chain hashing and proof construction   |   On-chain root commitment and inclusion checks',
            fontsize=11.3,color='#52667a')
    ax.text(0.9,8.55,'OFF-CHAIN MERKLE PROCESSING',color='#286294',fontsize=11.5,fontweight='bold')
    ax.text(11.8,8.55,'ETHEREUM EVM',color='#8d6920',fontsize=11.5,fontweight='bold')
    leaf_centers=[1.65,4.0,6.35,8.70]
    for i,x in enumerate(leaf_centers):
        block(ax,(x-0.83,0.75),1.66,0.90,f'Incident {i+1}', 'Canonical JSON',face='#e3f0fa',edge='#8ab2d3',size=11.3)
        block(ax,(x-0.75,2.75),1.50,0.75,f'Leaf H{i+1}',face='#ebedf1',edge='#a1aab5',size=11.5)
        arrow(ax,(x,1.69),(x,2.70))
    ax.text(10.98,2.22,'Leaf = keccak256(0x00 || JSON)',fontsize=10,ha='center',color='#667a89')
    for xcenter, pair in [(2.82,leaf_centers[0:2]),(7.52,leaf_centers[2:4])]:
        block(ax,(xcenter-0.9,5.05),1.8,0.82,'Parent Hash',face='#bed8f0',edge='#6d9cbf',size=11.5)
        for x in pair:
            arrow(ax,(x,3.58),(xcenter,5.00))
    block(ax,(4.20,7.14),2.0,0.88,'Merkle Root',face='#bae4cd',edge='#4f9d73',size=13)
    arrow(ax,(2.82,5.95),(5.20,7.09))
    arrow(ax,(7.52,5.95),(5.20,7.09))
    ax.text(5.17,6.50,'keccak256(0x01 || sorted child hashes)',fontsize=9.6,
            ha='center',color='#5b7485',bbox=dict(facecolor='white',edgecolor='none',pad=2.0))
    block(ax,(11.15,6.80),3.14,1.62,'Ethereum contract',
          'root + batchSize stored on-chain',face='#faedc9',edge='#c6a456',size=12.8)
    arrow(ax,(6.24,7.57),(11.07,7.57),dash=True,color='#9c7a34',lw=2)
    ax.text(8.67,7.82,'registerBatch(root, n)', fontsize=11,ha='center',color='#9c7a34')
    block(ax,(11.15,3.87),3.14,1.18,'Proof verification',
          'verifyMerkle(leaf, proof, root)',face='#f3f6fa',edge='#89a1b6',size=12)
    arrow(ax,(12.73,6.75),(12.73,5.10),color='#9c7a34')
    ax.text(10.88,2.6,'Store raw incidents + Merkle proofs OFF-CHAIN',fontsize=10.1,color='#52667a')
    ax.text(0.84,0.27,'Each leaf is 32 B; each proof has ceil(log2 N) sibling hashes (32 B each).',
            fontsize=10.3,color='#607284')
    fig.savefig(OUT / 'merkle_ethereum_architecture.png',bbox_inches='tight',dpi=200)
    fig.savefig(OUT / 'merkle_ethereum_architecture.pdf',bbox_inches='tight')
    fig.savefig(OUT / 'merkle_ethereum_architecture.svg',bbox_inches='tight')
    plt.close(fig)
    print('Created figure in',OUT)


if __name__=='__main__':
    main()
