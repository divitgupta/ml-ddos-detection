"""Dataset loading.

Two sources:
  - "synthetic": generate labelled flows on the fly (always works).
  - "cicddos2019": read the CIC-DDoS2019 CSV(s) exported by CICFlowMeter from
    data/raw/ and map their columns onto our FEATURE_COLUMNS.

If dataset_source is "cicddos2019" but no CSV is present (e.g. on a fresh
Codespace where the data was not downloaded), we fall back to synthetic data with
a notice, so training never hard-fails.

The CIC loader maps columns BY NAME (normalised), so it tolerates the small
naming differences between CICFlowMeter releases. The common Kaggle export has a
binary `Class` (Attack/Benign) and a fine-grained `Label` (Syn, UDP, DrDoS_NTP…).
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from . import synthetic
from .config import Config
from .features import (
    ATTACK_TYPE_COLUMN,
    BENIGN,
    FEATURE_COLUMNS,
    LABEL_COLUMN,
)


def _norm(col: str) -> str:
    return str(col).strip().lower().replace("_", " ").replace("/", " ").replace("  ", " ").strip()


def _pick(cols: dict[str, str], *candidates: str):
    """Return the real column name for the first candidate present (normalised)."""
    for c in candidates:
        if c in cols:
            return cols[c]
    return None


def _read_cic(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, low_memory=False)
    # normalised-name -> real-name lookup
    cols = {_norm(c): c for c in df.columns}

    def col(*cands):
        return _pick(cols, *cands)

    duration = col("flow duration")
    pkts_s = col("flow packets s", "flow packets/s")
    bytes_s = col("flow bytes s", "flow bytes/s")
    avg_size = col("average packet size", "avg packet size")
    fwd_pkts = col("total fwd packets", "subflow fwd packets")
    bwd_pkts = col("total backward packets", "subflow bwd packets")
    fwd_bytes = col("fwd packets length total", "total length of fwd packets", "subflow fwd bytes")
    bwd_bytes = col("bwd packets length total", "total length of bwd packets", "subflow bwd bytes")
    syn = col("syn flag count")
    ack = col("ack flag count")
    proto = col("protocol")
    cls = col("class")
    lab = col("label")

    out = pd.DataFrame()
    num = lambda c: pd.to_numeric(df[c], errors="coerce") if c else 0.0  # noqa: E731

    # Flow duration in CIC is microseconds -> seconds.
    out["flow_duration"] = num(duration) / 1e6 if duration else 0.0
    out["packet_rate"] = num(pkts_s)
    out["byte_rate"] = num(bytes_s)
    out["mean_packet_size"] = num(avg_size)
    out["packet_count"] = num(fwd_pkts) + num(bwd_pkts)
    out["byte_count"] = num(fwd_bytes) + num(bwd_bytes)
    # Not present per-flow in this export -> neutral fills (feature selection
    # will drop these as zero-variance).
    out["conn_frequency"] = 0.0
    out["syn_count"] = num(syn)
    out["ack_count"] = num(ack)
    out["syn_ack_ratio"] = out["syn_count"] / (out["ack_count"] + 1.0)
    out["unique_dst_ports"] = 1.0

    p = pd.to_numeric(df[proto], errors="coerce").fillna(0) if proto else pd.Series(0, index=df.index)
    out["is_tcp"] = (p == 6).astype(int)
    out["is_udp"] = (p == 17).astype(int)
    out["is_icmp"] = (p == 1).astype(int)

    # Labels. Prefer the binary Class column; else derive from the string Label.
    if cls:
        c = df[cls].astype(str).str.strip().str.upper()
        out[LABEL_COLUMN] = (~c.str.contains("BENIGN")).astype(int)
    elif lab:
        l = df[lab].astype(str).str.strip().str.upper()
        out[LABEL_COLUMN] = (~l.str.contains("BENIGN")).astype(int)
    else:
        raise ValueError(f"{path.name}: no Class/Label column found")

    if lab:
        atype = df[lab].astype(str).str.strip().str.upper()
        out[ATTACK_TYPE_COLUMN] = np.where(out[LABEL_COLUMN] == 1, atype, BENIGN)
    else:
        out[ATTACK_TYPE_COLUMN] = np.where(out[LABEL_COLUMN] == 1, "ATTACK", BENIGN)

    return out


def load_cicddos2019(
    raw_dir: Path, max_rows: int | None = None, random_state: int = 42
) -> pd.DataFrame:
    csvs = sorted(Path(raw_dir).glob("*.csv"))
    if not csvs:
        raise FileNotFoundError(f"No CIC-DDoS2019 CSVs in {raw_dir}")

    df = pd.concat([_read_cic(p) for p in csvs], ignore_index=True)

    # Clean: inf/NaN in features -> drop.
    df[FEATURE_COLUMNS] = df[FEATURE_COLUMNS].replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=FEATURE_COLUMNS + [LABEL_COLUMN]).reset_index(drop=True)
    for c in FEATURE_COLUMNS:
        if c not in ("is_tcp", "is_udp", "is_icmp"):
            df[c] = df[c].clip(lower=0.0)

    # Optional stratified down-sample for faster training (keeps class balance).
    if max_rows and len(df) > max_rows:
        frac = max_rows / len(df)
        parts = [
            g.sample(frac=frac, random_state=random_state)
            for _, g in df.groupby(LABEL_COLUMN)
        ]
        df = pd.concat(parts, ignore_index=True)

    df = df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)
    return df[FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_TYPE_COLUMN]]


def load_dataset(cfg: Config) -> pd.DataFrame:
    """Return a flow dataset per cfg.dataset_source, with a synthetic fallback."""
    if cfg.dataset_source == "cicddos2019":
        try:
            max_rows = getattr(cfg.synthetic, "max_rows", None)
            df = load_cicddos2019(
                cfg.paths.data_raw,
                max_rows=getattr(cfg, "cic_max_rows", 150000),
                random_state=cfg.synthetic.random_state,
            )
            print(f"[dataset] loaded CIC-DDoS2019: {len(df)} flows from {cfg.paths.data_raw}")
            return df
        except FileNotFoundError:
            print("[dataset] cicddos2019 selected but no CSV found -> "
                  "falling back to synthetic data.")

    return synthetic.generate(
        n_benign=cfg.synthetic.n_benign,
        n_attack=cfg.synthetic.n_attack,
        random_state=cfg.synthetic.random_state,
    )
