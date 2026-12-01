# Results

Two sets of results live in the model registry:

- **v2** (active): the 10 models plus the ensemble, on the 28-feature canonical
  schema, produced by `python -m ddos.model_trainer` (`make train-all`).
- **v1** (historical): the original Random Forest / XGBoost / Isolation Forest on
  the 14-feature schema, the numbers in the first presentation deck. Only the v1
  Threshold baseline is still in the registry; the v1 ML models are no longer
  offered (`make train && make evaluate` reproduces the numbers). See the end of
  this file.

All numbers are measured, not assumed. Re-running shifts them slightly with
the seed. `make benchmark` prints the current table.

## Data

- **CIC-DDoS2019**, the 70,000-row stratified sample in `data/raw/cicddos2019_sample.csv`.
- Flows with fewer than 2 packets are dropped (the same rule as live extraction).
  Then **6,211 duplicate rows** are dropped *before* splitting, so no flow can
  be in both train and test. With 28 features more rows become identical than
  with the 78 raw columns.
- **63,789 flows** remain: 14,276 benign, 49,513 DDoS (77.6 % attack).
- **Final test set:** a 20 % stratified hold-out, **12,758 flows**, split off
  first and used once.
- The sample has no IP, port or timestamp columns, so grouped, time-based and
  cross-dataset splits wait for CICIDS2017.

## Final test (hold-out, 12,758 flows)

| Model | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | ms/flow | flows/s |
|---|---|---|---|---|---|---|---|---|
| Ensemble (XGB + RF + LGBM) | 0.9990 | 0.9998 | 0.9989 | 0.9993 | 0.0007 | 1.0000 | 0.0048 | 208,594 |
| LightGBM | 0.9987 | 0.9993 | 0.9991 | 0.9992 | 0.0025 | 1.0000 | 0.0022 | 465,452 |
| Random Forest | 0.9986 | 0.9999 | 0.9983 | 0.9991 | 0.0004 | 1.0000 | 0.0021 | 484,018 |
| KNN | 0.9987 | 0.9993 | 0.9990 | 0.9991 | 0.0025 | 0.9993 | 0.0167 | 59,732 |
| XGBoost | 0.9985 | 0.9996 | 0.9985 | 0.9990 | 0.0014 | 1.0000 | 0.0004 | 2,323,561 |
| Decision Tree | 0.9985 | 0.9996 | 0.9985 | 0.9990 | 0.0014 | 0.9988 | 0.0001 | 9,176,219 |
| CatBoost | 0.9980 | 0.9999 | 0.9976 | 0.9987 | 0.0004 | 1.0000 | 0.0002 | 5,167,186 |
| SVM (RBF) | 0.9958 | 0.9991 | 0.9955 | 0.9973 | 0.0032 | 0.9992 | 0.0065 | 153,787 |
| Logistic Regression | 0.9954 | 0.9991 | 0.9950 | 0.9970 | 0.0032 | 0.9980 | 0.0002 | 4,591,962 |
| Isolation Forest | 0.9522 | 0.9843 | 0.9537 | 0.9687 | 0.0529 | 0.9846 | 0.0043 | 234,899 |
| Gaussian Naive Bayes | 0.8816 | 0.9955 | 0.8513 | 0.9178 | 0.0133 | 0.9577 | 0.0003 | 3,623,660 |
| *Threshold rules* | 0.5088 | 0.9069 | 0.4092 | 0.5639 | 0.1457 | 0.6549 | 0.00001 | 92,925,971 |

FPR = false-positive rate (benign flows flagged as attack). Latency and
throughput are measured on batched scoring on a laptop. XGBoost's confusion
matrix, for example: 2,851 benign correct, **4 false alarms**, **15 missed
attacks**, 9,888 attacks caught.

## Validation (5-fold CV, model selection only)

From the `cv5` run (`make train-cv`). The folds come from the **training part
only**. They choose each model's hyper-parameters, then the model is refit on
the whole training part and tested once on the same hold-out as above. CV
numbers are *not* the generalisation result.

| Model | CV F1 (mean ± std) | CV FPR (mean ± std) | Chosen setting | Final test F1 |
|---|---|---|---|---|
| Ensemble | 0.9985 ± 0.0003 | 0.0024 ± 0.0008 | XGB + RF + LGBM | 0.9993 |
| XGBoost | 0.9984 ± 0.0003 | 0.0016 ± 0.0009 | 300 trees, depth 6 | 0.9990 |
| Random Forest | 0.9984 ± 0.0002 | 0.0009 ± 0.0008 | unlimited depth | 0.9991 |
| LightGBM | 0.9983 ± 0.0003 | 0.0043 ± 0.0015 | 31 leaves | 0.9992 |
| KNN | 0.9983 ± 0.0002 | 0.0049 ± 0.0013 | k = 5 | 0.9991 |
| CatBoost | 0.9981 ± 0.0003 | 0.0011 ± 0.0005 | depth 6 | 0.9987 |
| Decision Tree | 0.9981 ± 0.0002 | 0.0020 ± 0.0016 | depth 12 | 0.9988 |
| SVM (RBF) | 0.9974 ± 0.0002 | 0.0020 ± 0.0013 | C = 10 | 0.9973 |
| Logistic Regression | 0.9968 ± 0.0002 | 0.0027 ± 0.0013 | C = 1 | 0.9970 |
| Isolation Forest | 0.9661 ± 0.0027 | 0.0480 ± 0.0051 | 95th benign percentile | 0.9687 |
| Gaussian Naive Bayes | 0.9217 ± 0.0040 | 0.0146 ± 0.0022 | var_smoothing 1e-9 | 0.9178 |

The small standard deviations and the close match between CV and final test
mean the models are stable on this data. The `v3` (CV) versions are kept in
the registry but not activated: their final-test F1 is within 0.0002 of `v2`'s.

## Recall by attack family (final test)

| Family | n | Rules | XGB | RF | LGBM | CatB | DT | SVM | KNN | LR | NB | IF | Ens |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SYN flood | 1,620 | **0.148** | 0.999 | 0.998 | 0.999 | 0.999 | 0.998 | 0.994 | 0.999 | 0.994 | 0.245 | 0.801 | 0.999 |
| UDP flood | 859 | **0.051** | 0.999 | 0.999 | 0.999 | 0.999 | 0.999 | 0.999 | 0.999 | 0.999 | 1.000 | 1.000 | 0.999 |
| UDP-lag | 307 | **0.104** | 0.993 | 0.993 | 0.997 | 0.964 | 0.993 | 0.967 | 0.997 | 0.958 | 0.261 | 0.625 | 0.993 |
| Reflection: TFTP | 2,840 | **0.003** | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.999 | 1.000 | 0.999 | 0.998 | 0.998 | 1.000 |
| Reflection: NTP | 3,907 | 0.861 | 0.998 | 0.998 | 0.999 | 0.998 | 0.998 | 0.996 | 0.998 | 0.996 | 0.997 | 0.997 | 0.998 |
| Reflection: DNS | 73 | 0.959 | 0.986 | 1.000 | 1.000 | 0.973 | 1.000 | 0.932 | 1.000 | 0.932 | 0.986 | 0.986 | 1.000 |
| Reflection: MSSQL | 198 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| Reflection: SNMP | 45 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| Reflection: LDAP | 30 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| Reflection: Portmap | 15 | 0.933 | 1.000 | 0.933 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.800 | 0.800 | 1.000 |
| Reflection: NetBIOS | 6 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| HTTP flood | 3 | 0.667 | 0.333 | 0.333 | 0.667 | 0.333 | 0.333 | 0.333 | 0.667 | 0.333 | 0.000 | 0.333 | 0.667 |

Rows with very small `n` (HTTP flood 3, NetBIOS 6, Portmap 15) are noise, not
findings. The **attack-type model** (multi-class Random Forest on flagged flows)
names the family with 96.9 % accuracy, macro F1 0.675 over 12 families. Large
families (NTP, TFTP, SYN) are near-perfect, while small reflection families are
often confused with each other.

## Live Detection scenarios (measured through the API)

One run of the dashboard's `/api/step` endpoint, Banking environment, with a
temporary audit log. "DDoS" is the share of injected attack flows classified
DDoS. "Flagged" adds the ones classified SUSPICIOUS. Values are summed over
three windows at full attack level (300 injected flows). Benign false alarms
over the same windows were 0–7 flows (out of 101–125) for every model.

**Attack ramp** (XGBoost, SYN flood, attack off ×3 → on ×4 → off ×2):

| Window | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
|---|---|---|---|---|---|---|---|---|---|
| Attack button | off | off | off | on | on | on | on | off | off |
| Attack level | 0 | 0 | 0 | 1 | 2 | 3 | 4 | 2 | 0 |
| Injected flows | 0 | 0 | 0 | 15 | 40 | 70 | 100 | 40 | 0 |
| Classified DDoS | 0 | 0 | 1 | 15 | 40 | 70 | 100 | 40 | 0 |
| Banner | green | green | amber | red | red | red | red | red | green |

Window 3 shows the banner rule working: one benign flow was misclassified, and
the banner went amber, not red.

**Every scenario × model** (share of injected flows classified DDoS; flagged in brackets when different):

| Model | SYN flood | UDP flood | ICMP flood (unseen) | HTTP flood (unseen) |
|---|---|---|---|---|
| XGBoost | 99.7 % | 100 % | 59.7 % (61.3 %) | 0 % (7.3 %) |
| Random Forest | 98.7 % (100 %) | 99.7 % | 0 % (44.7 %) | 0 % |
| LightGBM | 100 % | 100 % | 57.0 % (60.7 %) | 9.0 % (15.0 %) |
| CatBoost | 99.7 % (100 %) | 99.7 % | 47.3 % (48.0 %) | 0 % |
| Decision Tree | 100 % | 100 % | 0 % | 0 % |
| SVM | 99.3 % | 99.7 % | 42.0 % (42.3 %) | 0 % |
| KNN | 99.7 % (100 %) | 99.7 % | 57.0 % | 0 % |
| Logistic Regression | 99.7 % | 100 % | 95.3 % (99.0 %) | 0 % |
| Naive Bayes | 18.0 % (28.3 %) | 100 % | 72.0 % | 0 % |
| Isolation Forest | 0 % (**78.0 %**) | 2.3 % (**100 %**) | 11.3 % (**91.0 %**) | 0 % (**84.0 %**) |
| Ensemble | 99.7 % (100 %) | 100 % | 37.7 % (56.7 %) | 0 % (4.3 %) |

## Reading the results

1. **The threshold rules miss most attacks (recall 0.41) and raise 14.6 %
   false alarms.** SYN, UDP, UDP-lag and TFTP flows almost never cross a fixed
   per-flow rate. Every tree model, KNN, SVM and LR catch over 95 % of every
   large family.
2. **Supervised models are excellent on attacks they have seen and unreliable on
   the ones they have not.** On the ICMP flood they range from 0 % to 95 %, on
   the HTTP flood from 0 % to 9 %.
3. **The anomaly detector behaves differently.** Isolation Forest, trained on
   benign traffic only, has the lowest test score among the strong models
   (F1 0.969, 5 % false alarms). But it flags 78–100 % of every flood, *including
   the unseen ones*, mostly as SUSPICIOUS rather than DDoS. A practical system
   would pair a supervised model (precise, known attacks) with an anomaly
   detector (catches the unknown).
4. **Naive Bayes** is the weakest model (SYN flood recall 0.245). Its
   feature-independence assumption does not hold for flow features, which are
   strongly correlated (packets, bytes and rates).
5. **Efficiency.** Every model scores a flow in well under 0.02 ms. Even the
   slowest (KNN) handles about 60,000 flows per second on a laptop.

## Caveats

- The results are from a 70k sample of one lab dataset. CIC-DDoS2019 floods are
  very regular, which makes them easy for tree models. The relative story (ML ≫
  fixed thresholds; supervised vs anomaly detection on unseen attacks) is what
  transfers.
- The scenario table is one run with random sampling. Percentages move by a
  few points between runs.
- The threshold rules were not tuned to this dataset. Tuning would raise them
  somewhat but would not close the gap.

---

## v1 results (historical, the first presentation deck)

Produced by `python -m ddos.evaluate` on the 14-feature schema (9 features kept
after feature selection), with a train / validation / test split of
44,800 / 11,200 / 14,000 flows (22.7 % benign).

| Model | Accuracy | Precision | Recall | F1 | False-positive rate | Latency (ms/flow) |
|---|---|---|---|---|---|---|
| Random Forest | 0.998 | 1.000 | 0.998 | 0.999 | 0.001 | 0.0018 |
| XGBoost | 0.998 | 1.000 | 0.998 | 0.999 | 0.001 | 0.0004 |
| Isolation Forest | 0.842 | 0.962 | 0.828 | 0.890 | 0.110 | 0.0036 |
| Threshold baseline | 0.504 | 0.864 | 0.426 | 0.570 | 0.229 | 0.0000 |

Feature selection kept 9 of 14 features. It dropped `conn_frequency`,
`unique_dst_ports` and `is_icmp` (zero variance in this export), plus
`syn_count` and `syn_ack_ratio` (low importance).

Per-attack recall, XGBoost vs baseline: SYN 0.997 vs 0.169 · UDP 1.000 vs
0.083 · TFTP 0.999 vs 0.006 · DrDoS_UDP 1.000 vs 0.062 · UDP-Lag 0.970 vs 0.100 ·
DrDoS_NTP 0.999 vs 0.855 · LDAP / SNMP / MSSQL 1.000 vs 1.000.

**v1 → v2:** the same story with more evidence. v2 uses 28 features instead of
9, 11 models instead of 3, drops duplicates before splitting, keeps an
independent test set with optional 5-fold CV, and adds the unseen-attack
scenarios. Isolation Forest improved from F1 0.890 to 0.969, with more
features and a threshold calibrated on benign validation scores.
