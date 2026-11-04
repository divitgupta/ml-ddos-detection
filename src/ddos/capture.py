"""Traffic capture: turn live packets (via TShark) into flow-level features.

On the EC2 host, TShark sniffs the interface and emits per-packet fields. We
aggregate packets into flows keyed by (src_ip, dst_ip, dst_port, protocol) over a
fixed time window, then compute the FEATURE_COLUMNS for each flow.

This produces exactly the same schema as the offline dataset, so the detector
treats live flows and dataset flows identically.

If TShark is unavailable (e.g. on a dev laptop without capture rights), use
`simulate_window()` to emit synthetic flows for the demo instead.
"""

from __future__ import annotations

import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from dataclasses import dataclass, field

import pandas as pd

from .features import FEATURE_COLUMNS, LABEL_COLUMN

# TShark fields we pull per packet. -T fields keeps it parse-friendly.
TSHARK_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "frame.len",
    "tcp.dstport",
    "udp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
]


_MAC_TSHARK = "/Applications/Wireshark.app/Contents/MacOS/tshark"


def tshark_available() -> bool:
    import os

    return shutil.which("tshark") is not None or os.path.exists(_MAC_TSHARK)


@dataclass
class _FlowAgg:
    first_ts: float
    last_ts: float
    packets: int = 0
    bytes: int = 0
    syn: int = 0
    ack: int = 0
    dst_ports: set = field(default_factory=set)
    proto: int = 0
    src_ip: str = ""


def _finalize(agg: _FlowAgg, window_seconds: float, conns_from_src: int) -> dict:
    duration = max(agg.last_ts - agg.first_ts, 1e-3)
    packet_rate = agg.packets / duration
    byte_rate = agg.bytes / duration
    mean_pkt = agg.bytes / max(agg.packets, 1)
    return {
        "src_ip": agg.src_ip,
        "flow_duration": duration,
        "packet_rate": packet_rate,
        "byte_rate": byte_rate,
        "mean_packet_size": mean_pkt,
        "packet_count": float(agg.packets),
        "byte_count": float(agg.bytes),
        "conn_frequency": conns_from_src / max(window_seconds, 1e-3),
        "syn_count": float(agg.syn),
        "ack_count": float(agg.ack),
        "syn_ack_ratio": agg.syn / (agg.ack + 1.0),
        "unique_dst_ports": float(len(agg.dst_ports)),
        "is_tcp": int(agg.proto == 6),
        "is_udp": int(agg.proto == 17),
        "is_icmp": int(agg.proto == 1),
    }


def aggregate_packets(rows: list[dict], window_seconds: float) -> pd.DataFrame:
    """Aggregate parsed packet rows into a flow-feature dataframe."""
    flows: dict[tuple, _FlowAgg] = {}
    conns_per_src: dict[str, set] = defaultdict(set)

    for r in rows:
        src = r.get("ip.src") or ""
        dst = r.get("ip.dst") or ""
        if not src or not dst:
            continue
        try:
            ts = float(r.get("frame.time_epoch") or 0.0)
            proto = int(r.get("ip.proto") or 0)
            length = int(float(r.get("frame.len") or 0))
        except ValueError:
            continue
        dport = r.get("tcp.dstport") or r.get("udp.dstport") or "0"
        syn = 1 if str(r.get("tcp.flags.syn") or "0") in ("1", "True") else 0
        ack = 1 if str(r.get("tcp.flags.ack") or "0") in ("1", "True") else 0

        key = (src, dst, dport, proto)
        conns_per_src[src].add(key)
        if key not in flows:
            flows[key] = _FlowAgg(first_ts=ts, last_ts=ts, proto=proto, src_ip=src)
        agg = flows[key]
        agg.last_ts = max(agg.last_ts, ts)
        agg.first_ts = min(agg.first_ts, ts)
        agg.packets += 1
        agg.bytes += length
        agg.syn += syn
        agg.ack += ack
        agg.dst_ports.add(dport)

    records = [
        _finalize(agg, window_seconds, len(conns_per_src[agg.src_ip]))
        for agg in flows.values()
    ]
    if not records:
        return pd.DataFrame(columns=["src_ip"] + FEATURE_COLUMNS)
    df = pd.DataFrame(records)
    return df[["src_ip"] + FEATURE_COLUMNS]


def capture_window(
    interface: str = "eth0",
    window_seconds: float = 5.0,
    bpf_filter: str = "ip",
) -> pd.DataFrame:
    """Capture one window of traffic with TShark and return flow features.

    Requires TShark and capture privileges. Raises RuntimeError if unavailable.
    """
    tshark = shutil.which("tshark") or _MAC_TSHARK
    cmd = [
        tshark,
        "-i", interface,
        "-a", f"duration:{window_seconds}",
        "-f", bpf_filter,
        "-T", "fields",
        "-E", "separator=,",
        "-E", "header=n",
    ]
    for fld in TSHARK_FIELDS:
        cmd += ["-e", fld]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=window_seconds + 15)
    except FileNotFoundError as e:
        raise RuntimeError("TShark not found; install Wireshark/tshark.") from e

    rows = []
    for line in proc.stdout.strip().splitlines():
        parts = line.split(",")
        if len(parts) != len(TSHARK_FIELDS):
            continue
        rows.append(dict(zip(TSHARK_FIELDS, parts)))
    return aggregate_packets(rows, window_seconds)


def simulate_window(
    n_flows: int = 40,
    attack_fraction: float = 0.0,
    random_state: int | None = None,
) -> pd.DataFrame:
    """Emit a window of synthetic flows (for demos without live capture).

    attack_fraction controls how much of the window is attack traffic, so a demo
    can switch from 'normal' to 'surge' by raising it.
    """
    import numpy as np

    from . import synthetic

    rng = np.random.default_rng(random_state)
    n_attack = int(round(n_flows * attack_fraction))
    n_benign = n_flows - n_attack
    df = synthetic.generate(
        n_benign=max(n_benign, 0),
        n_attack=max(n_attack, 0),
        random_state=int(rng.integers(0, 10_000)),
    )
    df = df.head(n_flows).copy()
    # Fake a source IP so mitigation has something to act on.
    df.insert(0, "src_ip", [f"10.0.0.{int(rng.integers(2, 250))}" for _ in range(len(df))])
    return df[["src_ip"] + FEATURE_COLUMNS]


_LIVE_SAMPLE = None


def real_window(
    n_flows: int = 40,
    attack_fraction: float = 0.0,
    random_state: int | None = None,
    processed_dir=None,
):
    """Sample a window of REAL flows from data/processed/live_sample.csv.

    Returns None if the sample file isn't present (so callers fall back to
    simulation). The sample is written by train.py from the training dataset, so
    the flows match the distribution the models were trained on.
    """
    import numpy as np

    from .config import load_config

    global _LIVE_SAMPLE
    if processed_dir is None:
        processed_dir = load_config().paths.data_processed
    path = Path(processed_dir) / "live_sample.csv"
    if not path.exists():
        return None
    if _LIVE_SAMPLE is None:
        _LIVE_SAMPLE = pd.read_csv(path)
    df = _LIVE_SAMPLE
    rng = np.random.default_rng(random_state)

    n_attack = int(round(n_flows * attack_fraction))
    n_benign = n_flows - n_attack
    benign = df[df[LABEL_COLUMN] == 0]
    attack = df[df[LABEL_COLUMN] == 1]
    picks = []
    if n_benign > 0 and len(benign):
        picks.append(benign.sample(n=n_benign, replace=len(benign) < n_benign,
                                   random_state=int(rng.integers(0, 1_000_000))))
    if n_attack > 0 and len(attack):
        picks.append(attack.sample(n=n_attack, replace=len(attack) < n_attack,
                                   random_state=int(rng.integers(0, 1_000_000))))
    if not picks:
        return None
    out = pd.concat(picks, ignore_index=True).sample(frac=1.0).reset_index(drop=True)
    out.insert(0, "src_ip", [f"10.0.0.{int(rng.integers(2, 250))}" for _ in range(len(out))])
    return out[["src_ip"] + FEATURE_COLUMNS]


def next_window(n_flows: int = 40, attack_fraction: float = 0.0, random_state: int | None = None):
    """Real flows if a live sample exists, otherwise synthetic — same schema."""
    w = real_window(n_flows, attack_fraction, random_state)
    if w is not None and len(w):
        return w
    return simulate_window(n_flows, attack_fraction, random_state)
