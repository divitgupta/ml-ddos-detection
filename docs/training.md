# Models, training and datasets

## Models

| Model | Type | Notes |
|---|---|---|
| XGBoost, LightGBM, CatBoost | Gradient-boosted trees | |
| Random Forest, Decision Tree | Trees | |
| SVM (RBF) | Kernel | Trained on a stratified 20,000-row subsample (RBF SVM training time grows quadratically), probabilities calibrated with a sigmoid |
| KNN, Logistic Regression, Gaussian Naive Bayes | Classic | |
| Isolation Forest | Unsupervised anomaly detector | Fit on **benign training flows only**. The alert threshold is the 95th percentile of benign *validation* scores, never chosen on the test set |
| Ensemble | Soft vote of XGBoost + Random Forest + LightGBM | |
| Attack-type model | Random Forest, multi-class | Names the family (SYN flood, UDP flood, Reflection: NTP, …) of flows already flagged |
| Threshold rules | Fixed limits on packet rate, byte rate and SYN/ACK ratio | The reference the ML models are measured against |

Each model is saved as one scikit-learn `Pipeline`: a median imputer, then
(for SVM, KNN, LR, NB and Isolation Forest only) `log1p` and a standard scaler,
then the model. The preprocessing is fit on training rows only and travels with
the model, so inference applies exactly the same steps.

## Methodology

```
datasets ─▶ map each one to the 28-feature schema ─▶ combine ─▶ drop duplicates
        ─▶ split off the FINAL TEST SET (hold-out) ─────────────────────────────┐
        ─▶ training part: [optional 5-fold CV → choose hyper-parameters]        │
        ─▶ refit on the whole training part ─▶ evaluate ONCE on the test set ◀──┘
        ─▶ model registry (new version, optionally activated)
```

- **The independent test set always comes first.** It is a stratified 20 %,
  25 % or 30 % hold-out or, when the data allows, grouped by IP, split by time,
  or another dataset (*cross-dataset*). Nothing touches it until the final
  evaluation.
- **5-fold CV is for model selection only.** It is reported as *Validation
  (5-fold CV) mean ± std*. The *Final test* numbers always come from the hold-out.
  The two are kept apart in the UI, the reports and `metrics.json`.
- Duplicates are dropped **before** splitting, and a test checks that no row is
  in both train and test. The seed is fixed (`random_state: 42`). With *enforce
  identical settings* on, every model gets the same hold-out rows and the same folds.
- Settings live in `config/training.yaml` and can be edited on the Model
  Training page.

```bash
make train-all     # hold-out 80:20, all models, activates the new versions
make train-cv      # 5-fold CV for selection + final test (keeps the active versions)
make benchmark     # print the active models' final-test table
make train         # legacy v1 models (the presentation deck's numbers)
make evaluate      # legacy v1 metrics -> artifacts/metrics.json
```

## Model registry

`artifacts/models/<model>/<version>/` holds `pipeline.joblib`, `schema.json`,
`config.json` and `metrics.json`, with one active version per model in
`registry.json`. From the first (14-feature) pipeline only the rule-based
Threshold baseline is kept, as version `v1-legacy`; the v1 Random Forest,
XGBoost and Isolation Forest are not registered.

## Datasets

| Dataset | Status | Where |
|---|---|---|
| CIC-DDoS2019 (70k-row sample) | Included, in the default mix | `data/raw/cicddos2019_sample.csv` |
| Lab DDoS captures, train recording | Included, in the default mix (`lab-ddos-captures-train`) | `data/raw/lab-ddos-captures/train.csv` |
| CICIDS2017 (5-day sample) | Included, in the default mix | `data/raw/cicids2017/` |
| Lab DDoS captures, test recording | Included; kept out of training for the real-capture check | `data/raw/lab-ddos-captures/test.csv`, `data/pcaps/lab/test_*.pcap` |
| CSE-CIC-IDS2018 | Optional | `data/raw/<any folder>/` |
| UNSW-NB15 | Optional (training/testing-set CSVs or the raw 4-file set) | `data/raw/<any folder>/` |

- Every dataset is mapped into the canonical 28-feature schema **before** it is
  combined. The adapters, availability levels and protocol checks are described
  in [features.md](features.md).
- Labels are normalised to BENIGN / DDoS / DoS / Other Attack / Unknown
  ([labels.md](labels.md)). Unknown labels are reported, never merged silently.
- The CIC-DDoS2019 sample has **no IP, port or timestamp columns**, so grouped
  and time-based splits are disabled for it. CIC-IDS2017 and the lab captures
  have them.
- After training, `make train-all` runs the **real-capture check**
  (`make field-check`, `field_check: true`): it scores the new models on
  the bundled PCAPs through the live packet-to-flow extractor and saves the
  result in `benchmark.json` for the Model Comparison page. Run it on its own to
  refresh the active models' numbers.
- Downloaded datasets are gitignored. Files over 500 MB are copied into
  `data/raw/` by hand instead of uploaded.

```bash
make datasets      # profile everything in data/raw/
```
