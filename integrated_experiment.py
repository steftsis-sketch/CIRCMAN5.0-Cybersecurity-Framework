"""CIRCMAN5.0 real captures: reproducible attack classification + *proxy* risk + chaos/bandit demo.
Does NOT assert expert-validated risk labels or observed detector-specific effectiveness.
Requires the 6 CSV files in --data-dir. No blockchain experiments.
"""
import argparse, json, hashlib
from pathlib import Path
import numpy as np, pandas as pd
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.metrics import accuracy_score, balanced_accuracy_score, f1_score, classification_report, confusion_matrix, ConfusionMatrixDisplay

SEED=42
FILES=['Backdoor_attack.csv','DDoS_HTTP_Flood_attack.csv','MITM_attack.csv','Ransomware_attack.csv','SQL_injection_attack.csv','XSS_attack.csv']
FEATURES=['arp.opcode','arp.hw.size','http.content_length','http.request.method','http.response','tcp.connection.fin','tcp.connection.rst','tcp.connection.syn','tcp.connection.synack','tcp.dstport','tcp.flags.ack','tcp.len','udp.port','udp.stream','udp.time_delta','dns.qry.name','dns.qry.name.len','dns.qry.qu','dns.qry.type']
# A DOCUMENTED illustrative severity taxonomy, NOT labels supplied by Edge-IIoTset.
# Low is *relative risk among attacks*, not benign/safe traffic.
PROXY_RISK={'XSS':'Low','MITM':'Medium','SQL_injection':'Medium','DDoS_HTTP':'High','Backdoor':'High','Ransomware':'High'}
METHODS=['Traffic Anomaly Detection','Email Filtering & AI Analysis','Signature & Heuristic Analysis','User Behavior Analytics']
RHO={'Low':0.0,'Medium':0.5,'High':1.0}

def chaotic(h, r=3.9, steps=50):
    # Stable fingerprint of predictor values, independent of true labels.
    # Paper uses deterministic threat identifier; fingerprint is an adaptation to packet records.
    x=((int(h)%998)+1)/1000.
    for _ in range(steps): x=r*x*(1-x)
    return float(x)

def plot_cm(y_true,y_pred,classes,path,title):
    cm=confusion_matrix(y_true,y_pred,labels=classes)
    fig,ax=plt.subplots(figsize=(8,6))
    ConfusionMatrixDisplay(cm,display_labels=classes).plot(ax=ax,cmap='Blues',values_format='d',colorbar=False,xticks_rotation=30)
    ax.set_title(title);fig.tight_layout();fig.savefig(path,dpi=150);plt.close(fig)
    return cm

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--data-dir',default='/mnt/data');ap.add_argument('--output-dir',default=str(Path(__file__).resolve().parent));a=ap.parse_args()
    out=Path(a.output_dir);out.mkdir(parents=True,exist_ok=True); figdir=out/'figures';figdir.mkdir(exist_ok=True)
    raw=pd.concat([pd.read_csv(Path(a.data_dir)/name,low_memory=False) for name in FILES],ignore_index=True)
    raw_rows=len(raw);raw=raw.drop_duplicates(); dedup_rows=len(raw)
    X=raw[FEATURES].copy();X['http.request.method']=X['http.request.method'].astype(str).str.strip().replace({'0':'None','0.0':'None'})
    X=pd.get_dummies(X,columns=['http.request.method'],dtype=np.uint8)
    for c in X.columns:
        if X[c].dtype=='object':X[c]=pd.to_numeric(X[c],errors='coerce')
    X=X.replace([np.inf,-np.inf],np.nan).fillna(0)
    y=raw['Attack_type'].astype(str)
    # Exclude conflicting predictor vectors, then keep only one of each exact vector.
    # Hash-based grouping is efficient for large CSV; hash collisions are exceedingly rare.
    fingerprints=pd.util.hash_pandas_object(X,index=False)
    label_counts=pd.DataFrame({'fingerprint':fingerprints.to_numpy(),'label':y.to_numpy()}).groupby('fingerprint')['label'].nunique()
    consistent=~fingerprints.isin(label_counts[label_counts>1].index)
    X=X.loc[consistent];y=y.loc[consistent]; fingerprints=fingerprints.loc[consistent]
    unique=~X.duplicated();X=X.loc[unique].reset_index(drop=True).astype('float32');y=y.loc[unique].reset_index(drop=True); fingerprints=fingerprints.loc[unique].reset_index(drop=True)
    chaos=pd.Series([chaotic(h) for h in fingerprints],name='chaos_score',dtype=float)
    proxy=y.map(PROXY_RISK);assert proxy.notna().all()
    idx_train,idx_test=train_test_split(np.arange(len(y)),test_size=.25,random_state=SEED,stratify=y)
    base=lambda:RandomForestClassifier(n_estimators=160,min_samples_leaf=2,max_features='sqrt',class_weight='balanced_subsample',random_state=SEED,n_jobs=-1)
    # 1. Actual attack-class evaluation. Use identical split to the previously reported benchmark.
    attack_model=base();attack_model.fit(X.iloc[idx_train],y.iloc[idx_train]);attack_pred=attack_model.predict(X.iloc[idx_test]);
    attack_labels=sorted(y.unique());cm_attack=plot_cm(y.iloc[idx_test],attack_pred,attack_labels,figdir/'attack_confusion_matrix.png','Six attack types - held-out rows')
    pd.DataFrame(cm_attack,index=attack_labels,columns=attack_labels).to_csv(out/'attack_confusion_matrix.csv')
    pd.DataFrame(classification_report(y.iloc[idx_test],attack_pred,output_dict=True,zero_division=0)).T.to_csv(out/'attack_classification_report.csv')
    # Note: risk labels are expert-unvalidated proxy; this classification is not an independent validation.
    riskX=X.copy();riskX['chaos_score']=chaos.to_numpy().astype('float32')
    risk_model=base();risk_model.fit(riskX.iloc[idx_train],proxy.iloc[idx_train]);risk_pred=risk_model.predict(riskX.iloc[idx_test]);risk_labels=['Low','Medium','High'];cm_risk=plot_cm(proxy.iloc[idx_test],risk_pred,risk_labels,figdir/'proxy_risk_confusion_matrix.png','Proxy risk (labels derived from attack types)')
    pd.DataFrame(cm_risk,index=risk_labels,columns=risk_labels).to_csv(out/'proxy_risk_confusion_matrix.csv')
    pd.DataFrame(classification_report(proxy.iloc[idx_test],risk_pred,output_dict=True,zero_division=0)).T.to_csv(out/'proxy_risk_classification_report.csv')
    # Train-only CV; no CV on held-out test.
    cv=StratifiedKFold(n_splits=3,shuffle=True,random_state=SEED)
    risk_cv=cross_val_score(base(),riskX.iloc[idx_train],proxy.iloc[idx_train],cv=cv,scoring='accuracy',n_jobs=-1)
    imp=pd.Series(risk_model.feature_importances_,index=riskX.columns).nlargest(15)
    fig,ax=plt.subplots(figsize=(9,6));ax.barh(imp.index[::-1],imp.values[::-1]);ax.set_xlabel('Impurity-based importance');ax.set_title('Proxy risk RF - feature importance');fig.tight_layout();fig.savefig(figdir/'risk_feature_importance.png',dpi=150);plt.close(fig)
    fig,ax=plt.subplots(figsize=(7,4));proxy.value_counts().reindex(risk_labels).plot(kind='bar',ax=ax);ax.set_ylabel('Unique feature vectors');ax.set_title('Proxy risk-class distribution (no benign)');fig.tight_layout();fig.savefig(figdir/'proxy_risk_distribution.png',dpi=150);plt.close(fig)
    # 2. Bandit simulation: preserve paper Eq(10) reward with alpha=0.3,beta=gamma=0.1.
    # B_def/B_crypto = 0, because CSVs do not contain those descriptors.
    # Same per-scenario predicted risk across all arms, because there are no empirical
    # per-detector observations. NO superiority conclusions are possible from this demo.
    # Use only training-derived validation rows (not the held-out test) to avoid using test to tune policy.
    tr_sim, val_sim=train_test_split(idx_train,test_size=.25,stratify=y.iloc[idx_train],random_state=17)
    bandit_rf=base();bandit_rf.fit(riskX.iloc[tr_sim],proxy.iloc[tr_sim]);
    val_pred=bandit_rf.predict(riskX.iloc[val_sim]);val_chaos=chaos.iloc[val_sim].to_numpy()
    base_rewards=np.array([(1-RHO[p])*(1-0.3*c) for p,c in zip(val_pred,val_chaos)],dtype=float)
    np.save(out/'bandit_validation_rewards.npy',base_rewards)
    runs=100;iterations=300;epsilon=.1;k=len(METHODS)
    q_trace=np.zeros((runs,iterations,k));select_counts=np.zeros((runs,k),dtype=int);observed_reward=np.zeros((runs,k));step_rewards=np.zeros((runs,iterations))
    for run in range(runs):
        rng=np.random.default_rng(5000+run);q=np.zeros(k);counts=np.zeros(k,dtype=int)
        for t in range(iterations):
            arm=int(rng.integers(k)) if rng.random()<epsilon else int(rng.choice(np.flatnonzero(np.isclose(q,q.max()))))
            reward=float(base_rewards[int(rng.integers(len(base_rewards)))])
            counts[arm]+=1;q[arm]+=(reward-q[arm])/counts[arm]
            select_counts[run,arm]+=1;observed_reward[run,arm]+=reward;q_trace[run,t]=q;step_rewards[run,t]=reward
    traj=q_trace.mean(axis=0);frame=pd.DataFrame(traj,columns=METHODS);frame.insert(0,'iteration',range(1,iterations+1));frame.to_csv(out/'q_value_trajectories.csv',index=False)
    selected=select_counts.sum(axis=0)
    summary=pd.DataFrame({'method':METHODS,'average_selected_reward':observed_reward.sum(axis=0)/selected,'average_selections_per_300':select_counts.mean(axis=0),'mean_Q_at_30':traj[29],'mean_Q_at_300':traj[-1]})
    summary.to_csv(out/'bandit_summary.csv',index=False)
    fig,ax=plt.subplots(figsize=(9,5))
    for j,m in enumerate(METHODS):ax.plot(range(1,iterations+1),traj[:,j],label=m)
    ax.set(xlabel='Iteration',ylabel='Mean Q estimate',title='Epsilon-greedy bandit, 100 Monte Carlo runs');ax.legend(fontsize=8);fig.tight_layout();fig.savefig(figdir/'q_value_convergence.png',dpi=150);plt.close(fig)
    fig,ax=plt.subplots(figsize=(8,4));ax.bar(range(k),summary['average_selected_reward']);ax.set_xticks(range(k),[str(i+1) for i in range(k)]);ax.set(xlabel='Detection arm (see CSV)',ylabel='Mean observed reward',title='Average reward per arm: no arm-specific detector measurements');fig.tight_layout();fig.savefig(figdir/'average_reward.png',dpi=150);plt.close(fig)
    fig,ax=plt.subplots(figsize=(8,4));ax.bar(range(k),summary['average_selections_per_300']);ax.set_xticks(range(k),[str(i+1) for i in range(k)]);ax.set(xlabel='Detection arm (see CSV)',ylabel='Mean selections',title='Bandit selections across 100 runs');fig.tight_layout();fig.savefig(figdir/'selection_frequency.png',dpi=150);plt.close(fig)
    fig,ax=plt.subplots(figsize=(8,4));ax.plot(np.arange(1,iterations+1),np.cumsum(step_rewards,axis=1).mean(axis=0)/np.arange(1,iterations+1));ax.set(xlabel='Iteration',ylabel='Cumulative mean reward',title='Monte Carlo cumulative reward');fig.tight_layout();fig.savefig(figdir/'cumulative_reward.png',dpi=150);plt.close(fig)
    metrics={'data':{'original_rows':raw_rows,'after_full_row_dedup':dedup_rows,'unique_nonconflicting_feature_vectors':len(y),'train_rows':len(idx_train),'test_rows':len(idx_test),'class_counts':y.value_counts().to_dict()},'attack_classification':{'test_accuracy':accuracy_score(y.iloc[idx_test],attack_pred),'test_macro_f1':f1_score(y.iloc[idx_test],attack_pred,average='macro'),'test_balanced_accuracy':balanced_accuracy_score(y.iloc[idx_test],attack_pred)},'proxy_risk_classification':{'test_accuracy':accuracy_score(proxy.iloc[idx_test],risk_pred),'test_macro_f1':f1_score(proxy.iloc[idx_test],risk_pred,average='macro'),'test_balanced_accuracy':balanced_accuracy_score(proxy.iloc[idx_test],risk_pred),'training_cv_accuracy_folds':risk_cv.tolist(),'training_cv_mean':float(risk_cv.mean()),'mapping':PROXY_RISK,'warning':'Risk target is derived from attack type; these are NOT independently expert-validated Low/Medium/High risk labels.'},'bandit':{'runs':runs,'iterations':iterations,'epsilon':epsilon,'alpha':.3,'beta':.1,'gamma':.1,'B_def':0,'B_crypto':0,'validation_scenarios':len(val_sim),'warning':'No detector-specific outcomes; arms share same reward distribution. Q-values cannot validate detector superiority.'},'limitations':['No benign samples','All samples are from attack capture files','Random row split within captures may overestimate out-of-session generalization','Proxy severity mapping, not independently assessed risk','Chaos fingerprint replaces threat identifier from original paper','No observed defence/crypto indicators or detector-specific success rates']}
    (out/'metrics.json').write_text(json.dumps(metrics,indent=2,ensure_ascii=False));print(json.dumps(metrics,indent=2),flush=True);print(summary.to_string(index=False),flush=True)
if __name__=='__main__':main()
