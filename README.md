# CIRCMAN5.0-Cybersecurity-Framework

# CIRCMAN5.0 — Task 5.2

## A Hybrid Reinforcement Learning and Chaos-Based Framework for Adaptive Cybersecurity Risk Assessment

### Research Overview

This repository documents the experimental implementation of a hybrid cybersecurity framework developed within CIRCMAN5.0 Task 5.2.

The framework integrates Random Forest classification, Chaos Theory, a K-Armed Bandit algorithm, and Monte Carlo simulations to investigate cybersecurity threat classification and adaptive decision-making in industrial environments.

The experimental evaluation uses six attack datasets from Edge-IIoTset, containing 333,156 original records.

The blockchain-based integrity verification architecture is described as a separate component of the broader research framework.

## Research Objectives

The main research objectives are:

1. Develop a Random Forest model for multiclass cybersecurity attack classification.
2. Investigate Low, Medium, and High risk classification using an explicitly defined preliminary risk taxonomy.
3. Incorporate a Chaos Score based on the logistic map into risk modeling.
4. Implement an epsilon-greedy K-Armed Bandit algorithm for adaptive strategy selection.
5. Evaluate reinforcement learning behavior using Monte Carlo simulations.
6. Analyze Q-value convergence, average reward, and detection method selection frequency.
7. Investigate blockchain-based integrity verification through direct incident registration and Merkle Trees.
8. Establish a reproducible experimental framework for subsequent validation in industrial environments.

## System Architecture

The proposed system consists of the following components:

### 1. Cybersecurity Data Layer

The framework processes cybersecurity events collected from network and industrial communication environments.

The experimental dataset includes:

- Backdoor attacks
- DDoS HTTP Flood attacks
- Man-in-the-Middle attacks
- Ransomware
- SQL Injection
- Cross-Site Scripting

### 2. Data Preprocessing

The preprocessing pipeline includes:

- Removal of exact duplicate records
- Selection of network-related features
- Exclusion of direct identifiers and payload content
- Numerical conversion and missing-value handling
- One-Hot Encoding of categorical features
- Removal of identical feature vectors
- Exclusion of feature vectors associated with conflicting labels
- Stratified training and testing split

### 3. Random Forest Classification

A Random Forest classifier is trained to identify six cybersecurity attack categories.

A second Random Forest model investigates an illustrative three-level risk classification using a derived risk taxonomy.

### 4. Chaos-Based Risk Modeling

A deterministic Chaos Score is generated using the logistic map and included as an auxiliary feature in the proxy-risk classification model.

### 5. Adaptive Strategy Selection

An epsilon-greedy K-Armed Bandit algorithm evaluates four conceptual cybersecurity detection strategies.

### 6. Monte Carlo Evaluation

Repeated simulations analyze estimated Q-values, reward behavior, and strategy selection frequency.

### 7. Blockchain Integrity Layer

The broader architecture includes:

- Cryptographic hashing of incident reports
- Direct incident registration
- Merkle Tree-based batch registration
- On-chain cryptographic commitments
- Off-chain storage of sensitive incident data
- Integrity verification through Merkle proofs

The blockchain layer is described architecturally and is not evaluated in the current experimental results.

## Methodology

### Dataset Description

Six Edge-IIoTset attack CSV files were used.

| Attack Category | Original Samples |
|---|---:|
| DDoS HTTP Flood | 229,022 |
| SQL Injection | 51,203 |
| Backdoor | 24,862 |
| XSS | 15,915 |
| Ransomware | 10,925 |
| MITM | 1,229 |
| **Total** | **333,156** |

After preprocessing:

| Parameter | Value |
|---|---:|
| Original records | 333,156 |
| Records after exact-row deduplication | 332,337 |
| Unique, non-conflicting feature vectors | 30,483 |
| Training samples | 22,862 |
| Testing samples | 7,621 |
| Train/Test ratio | 75% / 25% |
| Random seed | 42 |

The evaluation uses distinct feature vectors across training and testing. However, both subsets originate from the same attack capture files.

### Random Forest Configuration

The experimental classifier uses:

| Hyperparameter | Value |
|---|---|
| Algorithm | Random Forest |
| Number of Trees | 160 |
| Minimum Samples per Leaf | 2 |
| Maximum Features | sqrt |
| Class Weight | balanced_subsample |
| Random State | 42 |
| Parallel Processing | Enabled |

Predictions are generated through majority voting among decision trees.

### Chaos Score

Chaos Theory is incorporated through the logistic map:

$$
x_{n+1} = r x_n(1-x_n)
$$

The experimental parameters are:

- Control parameter: r = 3.9
- Number of iterations: 50
- Initial state: deterministic feature-vector fingerprint

The Chaos Score is calculated independently of the target risk label.

It is used as an additional feature for the proxy-risk Random Forest model.

### Low, Medium, and High Risk Classification

The original CSV files contain attack-type labels but do not provide independently assessed Low/Medium/High severity labels.

An illustrative classification taxonomy is used solely to test the integration of the risk classification pipeline.

| Risk Level | Attack Categories |
|---|---|
| Low | XSS |
| Medium | MITM, SQL Injection |
| High | DDoS HTTP Flood, Backdoor, Ransomware |

Low represents a relative category within this experimental taxonomy and does not indicate benign traffic.

This mapping is an experimental assumption and must not be interpreted as independently validated ground truth.

### K-Armed Bandit Algorithm

Four conceptual detection strategies are considered:

1. Traffic Anomaly Detection
2. Email Filtering and AI Analysis
3. Signature and Heuristic Analysis
4. User Behavior Analytics

An epsilon-greedy policy is used:

$$
a_t =
\begin{cases}
\operatorname*{arg\,max}_a Q_t(a), & 1-\epsilon \\
\operatorname{Uniform}(A), & \epsilon
\end{cases}
$$

The exploration parameter is:

$$
\epsilon = 0.1
$$

Estimated Q-values are updated using:

$$
Q_{t+1}(a) =
Q_t(a) +
\frac{1}{N_t(a)}
\left[R_t-Q_t(a)\right]
$$

### Reward Function

The reward follows the mathematical formulation presented in the research paper:

$$
R_t =
(1-\rho_t)(1-\alpha C_t)
+\beta B_{def}
+\gamma B_{crypto}
$$

where:

- rho represents the predicted risk level.
- C represents the Chaos Score.
- B_def represents the defense indicator.
- B_crypto represents the cryptographic security indicator.

Parameters:

| Parameter | Value |
|---|---:|
| alpha | 0.3 |
| beta | 0.1 |
| gamma | 0.1 |
| Low risk encoding | 0 |
| Medium risk encoding | 0.5 |
| High risk encoding | 1 |

Because the uploaded datasets do not contain defense or cryptographic indicator measurements, B_def and B_crypto are set to zero.

Detector-specific effectiveness is not available in the original CSV files. Consequently, all four bandit arms use the same underlying simulated reward distribution.

### Monte Carlo Simulation

The simulation configuration is:

| Parameter | Value |
|---|---:|
| Monte Carlo Runs | 100 |
| Bandit Iterations per Run | 300 |
| Number of Arms | 4 |
| Exploration Rate | 0.1 |
| Q-value Initialization | 0 |
| Q-value Update | Sample Average |

Monte Carlo simulations evaluate:

- Q-value convergence
- Average observed reward
- Selection frequency
- Cumulative mean reward
- Exploration and exploitation behavior

## Experimental Results

### 1. Attack Classification Performance

The Random Forest classifier was evaluated on 7,621 held-out samples.

| Metric | Result |
|---|---:|
| Accuracy | **99.5407%** |
| Macro Precision | 99.4728% |
| Macro Recall | 99.2325% |
| Macro F1-Score | 99.3498% |
| Balanced Accuracy | 99.2325% |

This is an attack-type classification benchmark using six known attack categories.

#### Classification Report

| Attack Type | Precision | Recall | F1-Score |
|---|---:|---:|---:|
| Backdoor | 99.57% | 99.15% | 99.36% |
| DDoS HTTP | 99.62% | 99.21% | 99.42% |
| MITM | 100.00% | 100.00% | 100.00% |
| Ransomware | 100.00% | 97.92% | 98.95% |
| SQL Injection | 99.94% | 99.97% | 99.96% |
| XSS | 97.70% | 99.15% | 98.42% |

#### Attack Confusion Matrix

![Attack Classification Confusion Matrix](figures/attack_confusion_matrix.png)

### 2. Proxy Risk Classification

The Random Forest model was also evaluated using the illustrative Low/Medium/High taxonomy.

| Metric | Result |
|---|---:|
| Accuracy | **99.4226%** |
| Macro F1-Score | 99.0160% |
| Balanced Accuracy | 99.3462% |
| Training 3-Fold CV Accuracy | 99.3658% |

These results measure the ability to predict the derived proxy labels. They do not establish validated real-world incident severity prediction.

#### Risk Confusion Matrix

![Proxy Risk Confusion Matrix](figures/proxy_risk_confusion_matrix.png)

#### Feature Importance

![Feature Importance](figures/risk_feature_importance.png)

#### Risk Class Distribution

![Risk Distribution](figures/proxy_risk_distribution.png)

### 3. K-Armed Bandit and Monte Carlo Results

The simulation consists of 100 Monte Carlo runs with 300 iterations per run.

| Detection Strategy | Q at 30 | Q at 300 | Mean Observed Reward |
|---|---:|---:|---:|
| Traffic Anomaly Detection | 0.1556 | 0.2698 | 0.3042 |
| Email Filtering and AI Analysis | 0.1406 | 0.2634 | 0.3038 |
| Signature and Heuristic Analysis | 0.1992 | 0.2696 | 0.3074 |
| User Behavior Analytics | 0.1512 | 0.2586 | 0.3078 |

The Q-values are mean estimates across simulation runs. Their magnitude depends on the reward function, sampling and number of selections.

These results do not demonstrate that one real-world detection method outperforms another, because empirical detector-specific outcomes were unavailable.

#### Q-Value Convergence

![Q-Value Convergence](figures/q_value_convergence.png)

#### Average Reward Comparison

![Average Reward](figures/average_reward.png)

#### Detection Strategy Selection Frequency

![Selection Frequency](figures/selection_frequency.png)

#### Cumulative Mean Reward

![Cumulative Reward](figures/cumulative_reward.png)

## Reproducibility

The complete Python implementation is provided in:

`code/integrated_experiment.py`

The experimental dataset is stored in:

`data/`

The generated figures are available in:

`figures/`

The numerical outputs are stored in:

`results/`

### Python Dependencies

- NumPy
- Pandas
- Scikit-learn
- Matplotlib

### Running the Experiment

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Execute the complete experimental pipeline:

```bash
python code/integrated_experiment.py --data-dir ./data --output-dir ./reproduced
```

The script reproduces:

- Dataset preprocessing
- Random Forest attack classification
- Proxy-risk classification with Chaos Score
- Classification reports and confusion matrices
- Feature importance analysis
- K-Armed Bandit optimization simulation
- Monte Carlo experiments
- Q-value convergence
- Reward and selection-frequency visualizations

## Experimental Limitations

The current research prototype has the following limitations:

1. The supplied captures contain attacks only, without benign traffic.
2. The evaluation uses a random row split within the source captures and may overestimate performance on independent sessions.
3. The Low/Medium/High labels are illustrative proxy labels derived from attack types.
4. No independent expert severity assessments are available.
5. Detector-specific outcomes are not available for empirical comparison of the four detection strategies.
6. The Chaos Score uses a deterministic feature fingerprint rather than the original threat identifier.
7. Blockchain registration performance has not been experimentally evaluated.

## Future Research

Future research will focus on:

- Integration of benign industrial network traffic
- Independent capture-session evaluation
- Expert-validated cybersecurity risk labels
- Comparison of additional Machine Learning models
- Empirical evaluation of defense strategy effectiveness
- Contextual and adaptive bandit algorithms
- Smart contract implementation and blockchain integrity auditing
- Evaluation of direct and Merkle-based incident registration

## Conclusion

The experimental framework demonstrates strong within-capture performance for classification of six known cybersecurity attack categories.

The system also integrates Chaos Theory, an illustrative risk classification model, and Monte Carlo-based K-Armed Bandit simulation.

The results establish a reproducible research prototype. Additional independent validation is required before claiming reliable risk assessment or adaptive defense optimization in operational industrial environments.
