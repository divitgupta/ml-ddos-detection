"""Dataset loading.

Two sources:
  - "synthetic": generate labelled flows on the fly (default; always works).
  - "cicddos2019": read CSVs exported from the CIC-DDoS2019 dataset and map the
    CICFlowMeter columns onto our FEATURE_COLUMNS.

The mapping for CIC-DDoS2019 is best-effort: the public CSVs use CICFlowMeter
column names. We select and rename the columns we can, derive the rest, and drop
rows we cannot build. This keeps a single schema for the models regardless of
source.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from .config import Config
from .features import (
    ATTACK_TYPE_COLUMN,
    BENIGN,
    FEATURE_COLUMNS,
    LABEL_COLUMN,
)
from . import synthetic

# CICFlowMeter column name -> our feature name. Names vary slightly between
# releases, so we strip/normalise before matching (see _norm).
CIC_MAP = {
    "flow duration": "flow_duration",
    "flow packets/s": "packet_rate",
    "flow bytes/s": "byte_rate",
    "average packet size": "mean_packet_size",
    "total fwd packets": "packet_count",       # approximation (fwd side)
    "total length of fwd packets": "byte_count",
    "syn flag count": "syn_count",
    "ack flag count": "ack_count",
    "destination port": "_dst_port",
    "protocol": "_protocol",
}


def _norm(col: str) -> str:
    return col.strip().lower().replace("_", " ")


def _load_cic_csv(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, low_memory=False)
    df.columns = [_norm(c) for c in df.columns]

    # Label column is usually "label".
    label_col = "label" if "label" in df.columns else df.columns[-1]
    rename = {src: dst for src, dst in CIC_MAP.items() if src in df.columns}
    sub = df[list(rename.keys()) + [label_col]].rename(columns=rename)

    # flow_duration in CIC is microseconds -> seconds.
    if "flow_duration" in sub:
        sub["flow_duration"] = pd.to_numeric(sub["flow_duration"], errors="coerce") / 1e6

    for c in sub.columns:
        if c not in ("_protocol",):
            sub[c] = pd.to_numeric(sub[c], errors="coerce")

    # Derive the features CIC doesn't give us directly.
    sub["mean_packet_size"] = sub.get("mean_packet_size", np.nan)
    sub["packet_count"] = sub.get("packet_count", np.nan)
    sub["byte_count"] = sub.get("byte_count", np.nan)
    sub["byte_rate"] = sub.get("byte_rate", np.nan)
    sub["packet_rate"] = sub.get("packet_rate", np.nan)
    sub["syn_count"] = sub.get("syn_count", 0.0)
    sub["ack_count"] = sub.get("ack_count", 0.0)
    sub["syn_ack_ratio"] = sub["syn_count"] / (sub["ack_count"] + 1.0)
    # conn_frequency and unique_dst_ports aren't per-flow in CIC; fill neutral.
    sub["conn_frequency"] = 0.0
    sub["unique_dst_ports"] = 1.0

    # Protocol numbers: 6 = TCP, 17 = UDP, 1 = ICMP.
    proto = pd.to_numeric(sub.get("_protocol", 0), errors="coerce").fillna(0)
    sub["is_tcp"] = (proto == 6).astype(int)
    sub["is_udp"] = (proto == 17).astype(int)
    sub["is_icmp"] = (proto == 1).astype(int)

    # Labels: anything not BENIGN is an attack.
    lab = sub[label_col].astype(str).str.strip().str.upper()
    sub[LABEL_COLUMN] = (~lab.str.contains("BENIGN")).astype(int)
    sub[ATTACK_TYPE_COLUMN] = np.where(sub[LABEL_COLUMN] == 1, lab, BENIGN)

    for c in FEATURE_COLUMNS:
        if c not in sub:
            sub[c] = 0.0
    ordered = FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_TYPE_COLUMN]
    return sub[ordered]


def load_cicddos2019(raw_dir: Path) -> pd.DataFrame:
    csvs = sorted(Path(raw_dir).glob("*.csv"))
    if not csvs:
        raise FileNotFoundError(
            f"No CIC-DDoS2019 CSVs found in {raw_dir}. "
            "Download them there, or set dataset_source: synthetic."
        )
    frames = [_load_cic_csv(p) for p in csvs]
    df = pd.concat(frames, ignore_index=True)
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURE_COLUMNS)
    return df.reset_index(drop=True)


def load_dataset(cfg: Config) -> pd.DataFrame:
    """Return a flow dataset according to cfg.dataset_source."""
    if cfg.dataset_source == "cicddos2019":
        return load_cicddos2019(cfg.paths.data_raw)
    return synthetic.generate(
        n_benign=cfg.synthetic.n_benign,
        n_attack=cfg.synthetic.n_attack,
        random_state=cfg.synthetic.random_state,
    )
