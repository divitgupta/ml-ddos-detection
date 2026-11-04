"""Preprocessing: clean, report imbalance, split, then scale.

Leakage-safety is the headline requirement from the synopsis: the train/val/test
split happens *before* the scaler is fit, and the scaler is fit on the training
split only. Validation and test are transformed with that fitted scaler, never
re-fit.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from .config import SplitConfig
from .features import ATTACK_TYPE_COLUMN, FEATURE_COLUMNS, LABEL_COLUMN


@dataclass
class SplitData:
    X_train: pd.DataFrame
    X_val: pd.DataFrame
    X_test: pd.DataFrame
    y_train: pd.Series
    y_val: pd.Series
    y_test: pd.Series
    # Raw (unscaled) training matrix is kept for tree models that don't need scaling.
    X_train_raw: pd.DataFrame
    X_val_raw: pd.DataFrame
    X_test_raw: pd.DataFrame
    attack_type_test: pd.Series
    scaler: StandardScaler


def clean(df: pd.DataFrame) -> pd.DataFrame:
    """Drop infs/NaNs in feature columns and clip impossible negatives."""
    df = df.copy()
    df[FEATURE_COLUMNS] = df[FEATURE_COLUMNS].replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=FEATURE_COLUMNS + [LABEL_COLUMN]).reset_index(drop=True)
    # Rates and counts can't be negative.
    for c in FEATURE_COLUMNS:
        if c not in ("is_tcp", "is_udp", "is_icmp"):
            df[c] = df[c].clip(lower=0.0)
    return df


def imbalance_report(df: pd.DataFrame) -> dict[str, float]:
    """Return class counts and the minority fraction, for the report/dashboard."""
    counts = df[LABEL_COLUMN].value_counts().to_dict()
    n = len(df)
    benign = int(counts.get(0, 0))
    attack = int(counts.get(1, 0))
    minority = min(benign, attack)
    return {
        "total": n,
        "benign": benign,
        "attack": attack,
        "benign_pct": 100.0 * benign / n if n else 0.0,
        "attack_pct": 100.0 * attack / n if n else 0.0,
        "minority_fraction": minority / n if n else 0.0,
    }


def split_and_scale(df: pd.DataFrame, cfg: SplitConfig) -> SplitData:
    """Split into train/val/test, then fit the scaler on train only."""
    X = df[FEATURE_COLUMNS].copy()
    y = df[LABEL_COLUMN].astype(int).copy()
    atype = df[ATTACK_TYPE_COLUMN].copy() if ATTACK_TYPE_COLUMN in df else None

    strat = y if cfg.stratify else None
    # First carve out the test set.
    idx = np.arange(len(df))
    idx_trainval, idx_test = train_test_split(
        idx,
        test_size=cfg.test_size,
        random_state=cfg.random_state,
        stratify=strat,
    )
    strat2 = y.iloc[idx_trainval] if cfg.stratify else None
    idx_train, idx_val = train_test_split(
        idx_trainval,
        test_size=cfg.val_size,
        random_state=cfg.random_state,
        stratify=strat2,
    )

    X_train_raw = X.iloc[idx_train].reset_index(drop=True)
    X_val_raw = X.iloc[idx_val].reset_index(drop=True)
    X_test_raw = X.iloc[idx_test].reset_index(drop=True)
    y_train = y.iloc[idx_train].reset_index(drop=True)
    y_val = y.iloc[idx_val].reset_index(drop=True)
    y_test = y.iloc[idx_test].reset_index(drop=True)
    atype_test = (
        atype.iloc[idx_test].reset_index(drop=True)
        if atype is not None
        else pd.Series(["UNKNOWN"] * len(idx_test))
    )

    # Fit scaler on TRAIN ONLY -> no leakage.
    scaler = StandardScaler()
    X_train = pd.DataFrame(
        scaler.fit_transform(X_train_raw), columns=FEATURE_COLUMNS
    )
    X_val = pd.DataFrame(scaler.transform(X_val_raw), columns=FEATURE_COLUMNS)
    X_test = pd.DataFrame(scaler.transform(X_test_raw), columns=FEATURE_COLUMNS)

    return SplitData(
        X_train=X_train,
        X_val=X_val,
        X_test=X_test,
        y_train=y_train,
        y_val=y_val,
        y_test=y_test,
        X_train_raw=X_train_raw,
        X_val_raw=X_val_raw,
        X_test_raw=X_test_raw,
        attack_type_test=atype_test,
        scaler=scaler,
    )
