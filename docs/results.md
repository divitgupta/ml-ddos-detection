# Results

Produced by `python -m ddos.evaluate` on the held-out test set (20% of the data,
never seen in training). Regenerate anytime; numbers shift slightly with the seed
and are measured, not assumed.

## Dataset

- Source: **CIC-DDoS2019** (CICFlowMeter export), a 150,000-row stratified sample.
- Class balance: 22.7% benign / 77.3% attack — real, imbalanced.
- Split: train 96,000 · validation 24,000 · test 30,000.
- Attack types present: Syn, UDP, TFTP, MSSQL, NetBIOS, Portmap, UDP-Lag, LDAP and
  the DrDoS reflection variants (NTP, DNS, SNMP, LDAP, MSSQL, NetBIOS, UDP).
- A synthetic generator is used automatically when the CSV isn't present.

## Feature selection (efficiency)

Training keeps **9 of 14 features** and drops 5:

- Dropped as zero-variance: `conn_frequency`, `unique_dst_ports`, `is_icmp`
  (not populated by this export).
- Dropped as low-importance: `syn_count`, `syn_ack_ratio`.
- Kept: `flow_duration`, `packet_rate`, `byte_rate`, `mean_packet_size`,
  `packet_count`, `byte_count`, `ack_count`, `is_tcp`, `is_udp`.

The supervised and anomaly models run on this smaller set (faster inference, less
overfit); the threshold baseline still sees all features.

## Headline metrics (test set, 30,000 flows)

| Model | Accuracy | Precision | Recall | F1 | False-positive rate | Latency (ms/flow) |
|---|---|---|---|---|---|---|
| Random Forest | 0.998 | 1.000 | 0.998 | 0.999 | 0.001 | 0.0012 |
| XGBoost | 0.998 | 1.000 | 0.997 | 0.999 | 0.001 | 0.0003 |
| Isolation Forest | 0.844 | 0.966 | 0.828 | 0.892 | 0.101 | 0.0033 |
| Threshold baseline | 0.505 | 0.864 | 0.428 | 0.572 | 0.229 | 0.0000 |

## Per-attack recall (XGBoost vs baseline)

| Attack type | XGBoost | Baseline |  | Attack type | XGBoost | Baseline |
|---|---|---|---|---|---|---|
| SYN | 0.996 | 0.155 |  | DrDoS_NTP | 0.998 | 0.865 |
| UDP | 1.000 | 0.070 |  | DrDoS_DNS | 0.961 | 0.986 |
| TFTP | 0.999 | 0.006 |  | DrDoS_LDAP | 1.000 | 1.000 |
| DrDoS_UDP | 1.000 | 0.079 |  | DrDoS_SNMP | 1.000 | 1.000 |
| UDP-Lag | 0.983 | 0.119 |  | LDAP / MSSQL | 1.000 | ~1.000 |

## Reading the results

1. **The baseline misses most attacks (recall 0.43).** Many real attack *flows*
   don't individually exceed a fixed per-flow packet/byte-rate threshold —
   especially SYN (0.155), UDP (0.070) and TFTP (0.006). The ML models catch
   ~100% by combining flow features.
2. **The baseline's false-positive rate is 22.9%.** Nearly a quarter of benign
   flows are wrongly flagged; the ML models sit at 0.1%.
3. **Supervised vs anomaly.** Random Forest and XGBoost reach ~0.999 F1. The
   Isolation Forest (unsupervised, benign-only training) is weaker (0.892 F1,
   0.10 FPR) but needs no attack labels.
4. **Efficiency.** Feature selection cuts the input from 14 to 9 features, and
   per-flow scoring stays well under a hundredth of a millisecond.

## Caveats

- Results are on a 150k sample of CIC-DDoS2019; the full dataset or different
  samples will vary. The relative story (ML ≫ threshold) is the transferable
  finding.
- WebDDoS is a very rare class (~0.01%); its per-type recall is noisy and not
  meaningful on this sample.
- The fixed thresholds in `config.yaml` were not tuned to this dataset — tuning
  them would raise the baseline somewhat but not close the gap.
