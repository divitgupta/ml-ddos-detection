# Results

All numbers are produced by `python -m ddos.evaluate` on the held-out test set
(20% of the data, never seen during training). Regenerate anytime; they shift
slightly with the random seed and are measured, not assumed.

## Dataset

- Source: synthetic flow generator (stand-in for CIC-DDoS2019), 18,000 flows.
- Class balance: 12,000 benign (66.7%) / 6,000 attack (33.3%) — deliberately
  imbalanced, as reported by `preprocess.imbalance_report`.
- Split: train 11,520 · validation 2,880 · test 3,600.
- Benign traffic includes a 25% share of **legitimate spikes** (flash crowds);
  attack traffic is 55% volumetric floods and 45% low-and-slow attacks.

## Headline metrics (test set)

| Model | Accuracy | Precision | Recall | F1 | False-positive rate | Latency (ms/flow) |
|---|---|---|---|---|---|---|
| Random Forest | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 0.0035 |
| XGBoost | 0.999 | 0.999 | 0.998 | 0.999 | 0.000 | 0.0003 |
| Isolation Forest | 0.925 | 0.830 | 0.974 | 0.896 | 0.100 | 0.0056 |
| Threshold baseline | 0.741 | 0.591 | 0.720 | 0.649 | 0.249 | 0.0001 |

## Per-attack recall

| Attack type | Random Forest | XGBoost | Isolation Forest | Threshold baseline |
|---|---|---|---|---|
| SYN flood | 1.000 | 1.000 | ~1.000 | 1.000 |
| UDP flood | ~1.000 | 0.996 | ~1.000 | 1.000 |
| ICMP flood | 1.000 | 1.000 | ~1.000 | 1.000 |
| HTTP flood (low-and-slow) | ~1.000 | 0.996 | high | **0.043** |
| Slow-rate (low-and-slow) | ~1.000 | 1.000 | high | **0.654** |

## Reading the results

1. **The baseline's false-positive rate is 24.9%.** One in four benign flows is
   wrongly flagged — these are the legitimate spikes that exceed a fixed
   packet/byte-rate threshold. The ML models drive this to ~0 because they also
   read SYN/ACK balance, packet size and connection frequency, which stay normal
   during a real spike. This is the project's central claim, and it is measured.

2. **The baseline is blind to low-and-slow attacks.** It catches **4.3%** of HTTP
   floods and **65.4%** of slow-rate attacks, because those are engineered to stay
   under its thresholds. The supervised models catch ~100% using connection
   frequency, flow duration and SYN/ACK patterns.

3. **Supervised vs anomaly detection.** Random Forest and XGBoost (supervised)
   are near-perfect here. The Isolation Forest (unsupervised, benign-only
   training) is weaker (F1 0.896, FPR 0.10) but needs no attack labels — useful
   for novel attacks the labelled data doesn't cover.

4. **Latency.** Per-flow scoring is well under a hundredth of a millisecond for
   every model, so detection is not the bottleneck; capture and aggregation are.

## Caveats

- These are results on a **synthetic** dataset tuned to be realistic but
  separable; absolute numbers on CIC-DDoS2019 or live capture will be lower and
  noisier. The *relative* story (ML ≫ threshold on spikes and low-and-slow) is the
  transferable finding. Swap in the real dataset (`dataset_source: cicddos2019`)
  to validate.
- Random Forest reaching 1.000 reflects strongly informative features plus model
  capacity on this data; report it alongside XGBoost (0.999) rather than as a
  standalone claim.
