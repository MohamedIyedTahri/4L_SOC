# AutoSOC: An AI-Powered Security Operation Center Framework
## Scientific and Mathematical Foundation

**Event:** Cybersecurity & AI (CyberAI) Hackathon - ESPRIT School of Engineering  
**Methodology:** CRISP-DM (Cross-Industry Standard Process for Data Mining)  

---

## Abstract
This paper details the mathematical and architectural foundations of **AutoSOC**, a proactive threat hunting and intelligence-driven security framework. Designed to address the limitations of reactive Security Operation Centers (SOCs) during simulated national crisis scenarios, AutoSOC leverages a dual-engine Artificial Intelligence pipeline. By synthesizing structural feature extraction, ensemble Machine Learning (XGBoost), Deep Learning (AutoEncoders), and topological risk propagation on directed acyclic graphs, the system automates threat detection and calculates blast-radius trajectories.

---

## 1. Introduction and Scenario Context
Modern SOCs face overwhelming alert volumes and fragmented intelligence. Attack vectors such as advanced persistent threats (APTs), polymorphic malware, and zero-day payload delivery servers necessitate predictive models rather than signature-based reactive tools. AutoSOC acts as a real-time intelligence hub, continuously ingesting OSINT and applying mathematical models to forecast anomalies and quantify their potential multi-hop impact across an enterprise architecture.

---

## 2. Methodology: CRISP-DM
The development of AutoSOC followed the CRISP-DM framework:
1. **Business Understanding:** Formulating the requirement for automated, real-time threat hunting with predictive risk quantification.
2. **Data Understanding:** Aggregation of high-fidelity threat indicators from `ThreatFox`, `URLhaus`, and `CISA KEV`.
3. **Data Preparation:** Lexical vectorization and semantic feature extraction.
4. **Modeling:** Supervised learning (XGBoost) for pattern recognition and Unsupervised learning (AutoEncoders) for anomaly detection.
5. **Evaluation:** Dual-threshold decision bounding and real-time inference optimization.
6. **Deployment:** Streamlit-based operations dashboard with continuous polling.

---

## 3. Mathematical Foundations of the Feature Space
Indicators of Compromise (IOCs) such as URLs and domains must be projected into a dense $N$-dimensional vector space ($X \in \mathbb{R}^{16}$) to serve as inputs for the AI models.

### 3.1 Lexical and Structural Metrics
To capture the obfuscation techniques commonly used in payload delivery, several mathematical metrics are computed for each string $S$ of length $L$:

1. **Shannon Entropy ($H$):** Measures the randomness or unpredictability of the string, effectively identifying Algorithmically Generated Domains (DGAs).
   $$H(S) = - \sum_{i=1}^{k} P(x_i) \log_2 P(x_i)$$
   Where $x_i$ represents unique characters in $S$, and $P(x_i)$ is the empirical probability of character $x_i$.

2. **Density Ratios:** Computed to detect abnormal clustering of specific character classes.
   $$\text{Digit Ratio} = \frac{1}{L} \sum_{c \in S} \mathbb{I}(c \in \text{Digits})$$
   $$\text{Non-Alpha Ratio} = \frac{1}{L} \sum_{c \in S} \mathbb{I}(c \notin \text{Alphanumeric})$$
   *(Where $\mathbb{I}$ is the indicator function).*

### 3.2 Contextual Embeddings (TF-IDF & Truncated SVD)
To capture semantic patterns beyond basic string properties, a continuous vector representation is generated:
1. **Term Frequency-Inverse Document Frequency (TF-IDF):** Applied over character n-grams ($N \in \{2, 3\}$).
2. **Singular Value Decomposition (SVD):** Reduces the sparse TF-IDF matrix into a dense 3-dimensional latent space.
   $$A = U \Sigma V^T$$
   Where $A$ is the TF-IDF matrix, $\Sigma$ represents the singular values, and the top 3 components are retained to form the features `tfidf_1`, `tfidf_2`, and `tfidf_3`.

---

## 4. Predictive and Generative Threat Modeling
AutoSOC relies on a dual-engine architecture to minimize false negatives, pairing a discriminative model with a generative one.

### 4.1 Supervised Anomaly Classification (XGBoost)
The XGBoost (eXtreme Gradient Boosting) classifier acts as a high-precision engine for known extreme anomalies. 
- **Objective Function:** Logistic loss for binary classification.
- **Formulation:** The model minimizes the objective function over an ensemble of regression trees $f_k$:
  $$\mathcal{L}(\phi) = \sum_{i} l(\hat{y}_i, y_i) + \sum_{k} \Omega(f_k)$$
  Where $l$ is a differentiable convex loss function, and $\Omega(f_k) = \gamma T + \frac{1}{2} \lambda \|w\|^2$ penalizes tree complexity.
- **Thresholding:** An indicator is flagged if the predicted probability $P(Y=1 | X) \geq 0.8$.

### 4.2 Unsupervised Latent Representation (Deep AutoEncoder)
To detect zero-day or structurally novel threats that evade the XGBoost model, AutoSOC utilizes a Deep AutoEncoder ($AE$).
- **Architecture:** The $AE$ maps the $16$-dimensional feature vector into a highly compressed $4$-dimensional bottleneck via a function $E(x)$, and attempts to reconstruct the original vector via $D(z)$.
- **Loss Function:** The model minimizes the Mean Squared Error (MSE) during training:
  $$L_{MSE} = \frac{1}{N} \sum_{i=1}^{N} \| x_i - D(E(x_i)) \|_2^2$$
- **Anomaly Scoring:** During inference, novel inputs yield high reconstruction errors because the network has not learned their underlying manifold. A threshold of $MSE \geq 0.1$ is used to classify the input as a structural `ANOMALY`.

---

## 5. Topological Risk Propagation (Blast Radius Calculation)
Beyond localized threat scoring, AutoSOC models the enterprise architecture as a Directed Graph $G = (V, E)$, where $V$ represents systems (nodes) and $E$ represents communication/dependency paths (edges). 

### 5.1 Initialization
Each node $n \in V$ is assigned an initial base risk $R_0(n)$:
$$R_0(n) = \text{Risk Score}(n) \times \text{Exposure Multiplier}(n)$$

### 5.2 Markov-style Iterative Propagation
The risk propagates through the network over $T$ predefined steps. At each step $t$, the risk at a destination node $d$ accumulates the propagated risk from all parent nodes $s$:
$$R_t(d) = R_0(d) + \sum_{s \in Parents(d)} \Big( R_{t-1}(s) \times \text{Trust Factor}(s) \times W(s, d) \Big)$$
Where $W(s, d)$ is the dependency weight of the edge from $s$ to $d$. 

### 5.3 Final Impact Score
The final topological impact score of an exploited node converges after $T$ propagation steps (default $T=3$):
$$\text{Impact Score}(n) = R_0(n) + \text{Blast Radius}_T(n)$$
This mathematical approach allows the SOC to prioritize threats based on their true capacity for multi-hop lateral movement rather than their isolated CVSS score.

---

## 6. Integration and Deployment
The theoretical models are deployed into a high-performance Streamlit dashboard. 
- **Real-Time Streaming:** The UI continuously polls intelligence feeds, passing raw strings through the $O(1)$ feature extraction pipeline.
- **Inference Latency:** Scaled array transformations allow the XGBoost and AutoEncoder networks to run simultaneously, assessing threats in near real-time.
- **LLM Assessment:** A Large Language Model (LLM) is layered on top of the mathematical outputs to synthesize the calculated $R_T(n)$ scores into plain-text, actionable incident response playbooks for human operators.

---

## 7. Conclusion
The AutoSOC platform successfully bridges the gap between raw cyber threat intelligence and automated incident response. By translating syntactic text features into mathematical spaces, and coupling generative deep learning with rigorous topological risk propagation, the system meets the CyberAI ToR requirements for a predictive, AI-driven SOC architecture.
