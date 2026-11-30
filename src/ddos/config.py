"""Project configuration loaded from config/config.yaml with sane defaults."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import yaml

# Project root = two levels up from this file (src/ddos/config.py -> project).
PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class Paths:
    data_raw: Path = PROJECT_ROOT / "data" / "raw"
    data_processed: Path = PROJECT_ROOT / "data" / "processed"
    artifacts: Path = PROJECT_ROOT / "artifacts"

    def ensure(self) -> None:
        for p in (self.data_raw, self.data_processed, self.artifacts):
            p.mkdir(parents=True, exist_ok=True)


@dataclass
class SplitConfig:
    test_size: float = 0.20
    val_size: float = 0.20     # fraction of the *training* remainder
    random_state: int = 42
    stratify: bool = True


@dataclass
class ThresholdBaseline:
    """Simple fixed-threshold detector used as the comparison baseline."""

    packet_rate: float = 5000.0     # pkt/s
    byte_rate: float = 4_000_000.0  # B/s
    conn_frequency: float = 200.0   # conn/s
    syn_ack_ratio: float = 3.0


@dataclass
class RiskConfig:
    """How a model probability maps to a risk score and a mitigation band."""

    suspicious_threshold: float = 0.50   # >= this -> SUSPICIOUS
    attack_threshold: float = 0.80       # >= this -> DDoS
    mitigate_threshold: float = 0.90     # >= this -> mitigation recommended


@dataclass
class SyntheticConfig:
    n_benign: int = 12000
    n_attack: int = 6000
    random_state: int = 42


@dataclass
class Config:
    paths: Paths = field(default_factory=Paths)
    split: SplitConfig = field(default_factory=SplitConfig)
    threshold: ThresholdBaseline = field(default_factory=ThresholdBaseline)
    risk: RiskConfig = field(default_factory=RiskConfig)
    synthetic: SyntheticConfig = field(default_factory=SyntheticConfig)
    dataset_source: str = "synthetic"   # "synthetic" or "cicddos2019"
    cic_max_rows: int = 150000          # stratified sample cap for the real dataset

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # Paths are not YAML-friendly; stringify.
        d["paths"] = {k: str(v) for k, v in d["paths"].items()}
        return d


def load_config(path: str | Path | None = None) -> Config:
    """Load config/config.yaml if present, else return defaults.

    Only the keys present in the file override defaults, so a partial file works.
    """
    cfg = Config()
    if path is None:
        path = PROJECT_ROOT / "config" / "config.yaml"
    path = Path(path)
    if not path.exists():
        return cfg

    with open(path) as f:
        raw = yaml.safe_load(f) or {}

    if "dataset_source" in raw:
        cfg.dataset_source = raw["dataset_source"]
    if "cic_max_rows" in raw:
        cfg.cic_max_rows = int(raw["cic_max_rows"])
    for section, klass in (
        ("split", SplitConfig),
        ("threshold", ThresholdBaseline),
        ("risk", RiskConfig),
        ("synthetic", SyntheticConfig),
    ):
        if section in raw and isinstance(raw[section], dict):
            current = getattr(cfg, section)
            for k, v in raw[section].items():
                if hasattr(current, k):
                    setattr(current, k, v)
    if "paths" in raw and isinstance(raw["paths"], dict):
        for k, v in raw["paths"].items():
            if hasattr(cfg.paths, k):
                setattr(cfg.paths, k, Path(v))
    return cfg
