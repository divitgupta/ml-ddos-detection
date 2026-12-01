"""Synthetic flow-feature generator.

CIC-DDoS2019 is several GB, so this module generates labelled flows with the
same schema (`FEATURE_COLUMNS`) to let the whole pipeline train, evaluate and
demo offline.

The distributions are designed to reproduce the two failure modes of a
fixed-threshold detector, because demonstrating that ML beats the baseline on
exactly these cases is the point of the project:

  1. Legitimate traffic SPIKES (flash crowds): high packet/byte rate but normal
     SYN/ACK balance, large packets, moderate new-connection rate. A fixed
     volume threshold flags these as attacks (false positives); the ML models
     should keep them benign by reading several features together.

  2. LOW-AND-SLOW attacks (HTTP flood / slow-rate): packet and byte rates kept
     deliberately under the threshold, so a fixed threshold misses them (false
     negatives); the ML models should still catch them via connection frequency,
     flow duration and port-spread patterns.

So the data is separable but with genuine overlap, which keeps the ML metrics
strong-but-not-perfect and gives the baseline a real handicap. This is a stand-in
for the real dataset, not a replacement for it in a report.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from .features import (
    ATTACK_TYPE_COLUMN,
    BENIGN,
    FEATURE_COLUMNS,
    LABEL_COLUMN,
)


def _nn(arr: np.ndarray) -> np.ndarray:
    return np.clip(arr, 0.0, None)


def _assemble(d: dict, label: int, atype: str) -> pd.DataFrame:
    df = pd.DataFrame(d)
    df[LABEL_COLUMN] = label
    df[ATTACK_TYPE_COLUMN] = atype
    return df


def _benign_normal(n: int, rng: np.random.Generator) -> pd.DataFrame:
    """Everyday web traffic: modest rates, balanced SYN/ACK."""
    duration = _nn(rng.gamma(2.0, 6.0, n))
    packet_rate = _nn(rng.gamma(2.0, 70.0, n))                 # ~0-600 pkt/s
    mean_pkt = _nn(rng.normal(640, 170, n)) + 60
    packet_count = _nn(packet_rate * duration + rng.normal(0, 20, n))
    byte_count = packet_count * mean_pkt
    byte_rate = byte_count / np.maximum(duration, 0.1)
    conn_freq = _nn(rng.gamma(1.6, 7.0, n))                    # ~0-45 conn/s
    ack_count = _nn(packet_count * rng.uniform(0.40, 0.60, n))
    syn_count = _nn(ack_count * rng.uniform(0.02, 0.10, n))
    syn_ack_ratio = syn_count / (ack_count + 1.0)
    unique_dst_ports = _nn(rng.poisson(2.0, n) + 1)
    proto = rng.choice(["tcp", "udp", "icmp"], n, p=[0.80, 0.18, 0.02])
    return _assemble(
        {
            "flow_duration": duration, "packet_rate": packet_rate, "byte_rate": byte_rate,
            "mean_packet_size": mean_pkt, "packet_count": packet_count, "byte_count": byte_count,
            "conn_frequency": conn_freq, "syn_count": syn_count, "ack_count": ack_count,
            "syn_ack_ratio": syn_ack_ratio, "unique_dst_ports": unique_dst_ports,
            "is_tcp": (proto == "tcp").astype(int), "is_udp": (proto == "udp").astype(int),
            "is_icmp": (proto == "icmp").astype(int),
        },
        0, BENIGN,
    )


def _benign_spike(n: int, rng: np.random.Generator) -> pd.DataFrame:
    """Legitimate flash crowd: high volume, but NORMAL behaviour otherwise.

    Trips a fixed packet-rate / byte-rate threshold -> baseline false positives.
    """
    duration = _nn(rng.gamma(3.0, 7.0, n)) + 2.0               # longer sessions
    packet_rate = _nn(rng.normal(7200, 1600, n)) + 1000        # high, > threshold
    mean_pkt = _nn(rng.normal(1050, 220, n)) + 200             # large real payloads
    packet_count = _nn(packet_rate * duration + rng.normal(0, 60, n))
    byte_count = packet_count * mean_pkt
    byte_rate = byte_count / np.maximum(duration, 0.1)         # high, > threshold
    conn_freq = _nn(rng.normal(55, 20, n))                     # real users, < threshold
    ack_count = _nn(packet_count * rng.uniform(0.42, 0.58, n))  # lots of ACKs (established)
    syn_count = _nn(ack_count * rng.uniform(0.03, 0.12, n))    # low SYN share
    syn_ack_ratio = syn_count / (ack_count + 1.0)
    unique_dst_ports = _nn(rng.poisson(2.0, n) + 1)
    proto = rng.choice(["tcp", "udp"], n, p=[0.9, 0.1])
    return _assemble(
        {
            "flow_duration": duration, "packet_rate": packet_rate, "byte_rate": byte_rate,
            "mean_packet_size": mean_pkt, "packet_count": packet_count, "byte_count": byte_count,
            "conn_frequency": conn_freq, "syn_count": syn_count, "ack_count": ack_count,
            "syn_ack_ratio": syn_ack_ratio, "unique_dst_ports": unique_dst_ports,
            "is_tcp": (proto == "tcp").astype(int), "is_udp": (proto == "udp").astype(int),
            "is_icmp": np.zeros(n, int),
        },
        0, BENIGN,
    )


def _volumetric(atype: str, n: int, rng: np.random.Generator) -> pd.DataFrame:
    """High-rate floods: SYN / UDP / ICMP. Caught by both baseline and ML."""
    duration = _nn(rng.gamma(1.2, 3.0, n)) + 0.3
    if atype == "SYN_FLOOD":
        packet_rate = _nn(rng.normal(8500, 2600, n)) + 500
        mean_pkt = _nn(rng.normal(64, 12, n)) + 20
        proto = np.array(["tcp"] * n)
        ack_frac = rng.uniform(0.0, 0.05, n)
        syn_frac = rng.uniform(0.80, 0.98, n)
        uports = _nn(rng.poisson(1.0, n) + 1)
        conn = _nn(rng.normal(1400, 500, n))
    elif atype == "UDP_FLOOD":
        packet_rate = _nn(rng.normal(10500, 3000, n)) + 500
        mean_pkt = _nn(rng.normal(900, 260, n)) + 100
        proto = np.array(["udp"] * n)
        ack_frac = np.zeros(n)
        syn_frac = np.zeros(n)
        uports = _nn(rng.poisson(22.0, n) + 1)                 # sprays ports
        conn = _nn(rng.normal(1500, 500, n))
    else:  # ICMP_FLOOD
        packet_rate = _nn(rng.normal(7800, 2200, n)) + 400
        mean_pkt = _nn(rng.normal(120, 40, n)) + 28
        proto = np.array(["icmp"] * n)
        ack_frac = np.zeros(n)
        syn_frac = np.zeros(n)
        uports = np.ones(n)
        conn = _nn(rng.normal(1300, 450, n))

    packet_count = _nn(packet_rate * duration + rng.normal(0, 50, n))
    byte_count = packet_count * mean_pkt
    byte_rate = byte_count / np.maximum(duration, 0.1)
    ack_count = _nn(packet_count * ack_frac)
    syn_count = _nn(packet_count * syn_frac)
    syn_ack_ratio = syn_count / (ack_count + 1.0)
    return _assemble(
        {
            "flow_duration": duration, "packet_rate": packet_rate, "byte_rate": byte_rate,
            "mean_packet_size": mean_pkt, "packet_count": packet_count, "byte_count": byte_count,
            "conn_frequency": conn, "syn_count": syn_count, "ack_count": ack_count,
            "syn_ack_ratio": syn_ack_ratio, "unique_dst_ports": uports,
            "is_tcp": (proto == "tcp").astype(int), "is_udp": (proto == "udp").astype(int),
            "is_icmp": (proto == "icmp").astype(int),
        },
        1, atype,
    )


def _low_and_slow(atype: str, n: int, rng: np.random.Generator) -> pd.DataFrame:
    """Application-layer attacks kept UNDER the fixed thresholds on purpose.

    HTTP_FLOOD: many short connections; SLOW_RATE: trickle that holds sockets.
    Baseline misses these (false negatives); ML catches them via conn_frequency,
    duration and SYN/ACK patterns that differ from benign.
    """
    if atype == "HTTP_FLOOD":
        duration = _nn(rng.gamma(1.1, 1.2, n)) + 0.2           # very short conns
        packet_rate = _nn(rng.normal(2200, 700, n)) + 100      # < 5000 threshold
        mean_pkt = _nn(rng.normal(300, 90, n)) + 40
        conn = _nn(rng.normal(130, 35, n))                     # elevated, < 200 threshold
        ack_frac = rng.uniform(0.25, 0.45, n)
        syn_frac = rng.uniform(0.35, 0.55, n)                  # churned connections
        uports = _nn(rng.poisson(1.0, n) + 1)
        proto = np.array(["tcp"] * n)
    else:  # SLOW_RATE
        duration = _nn(rng.normal(55, 18, n)) + 10             # long held sockets
        packet_rate = _nn(rng.normal(120, 50, n)) + 5          # tiny rate
        mean_pkt = _nn(rng.normal(90, 30, n)) + 30
        conn = _nn(rng.normal(150, 40, n))                     # many half-open, < 200
        ack_frac = rng.uniform(0.05, 0.20, n)
        syn_frac = rng.uniform(0.30, 0.55, n)                  # SYN-heavy, but ratio < 3
        uports = _nn(rng.poisson(1.0, n) + 1)
        proto = np.array(["tcp"] * n)

    packet_count = _nn(packet_rate * duration + rng.normal(0, 15, n))
    byte_count = packet_count * mean_pkt
    byte_rate = byte_count / np.maximum(duration, 0.1)         # stays < 4e6 threshold
    ack_count = _nn(packet_count * ack_frac)
    syn_count = _nn(packet_count * syn_frac)
    syn_ack_ratio = syn_count / (ack_count + 1.0)              # kept < 3 on average
    return _assemble(
        {
            "flow_duration": duration, "packet_rate": packet_rate, "byte_rate": byte_rate,
            "mean_packet_size": mean_pkt, "packet_count": packet_count, "byte_count": byte_count,
            "conn_frequency": conn, "syn_count": syn_count, "ack_count": ack_count,
            "syn_ack_ratio": syn_ack_ratio, "unique_dst_ports": uports,
            "is_tcp": np.ones(n, int), "is_udp": np.zeros(n, int), "is_icmp": np.zeros(n, int),
        },
        1, atype,
    )


def generate(
    n_benign: int = 12000,
    n_attack: int = 6000,
    random_state: int = 42,
) -> pd.DataFrame:
    """Generate a labelled, shuffled, class-imbalanced flow dataset."""
    rng = np.random.default_rng(random_state)

    # Benign = 75% normal + 25% legitimate spikes.
    n_spike = int(round(n_benign * 0.25))
    n_normal = n_benign - n_spike
    benign = pd.concat(
        [_benign_normal(n_normal, rng), _benign_spike(n_spike, rng)],
        ignore_index=True,
    )

    # Attack = 55% volumetric (split 3 ways) + 45% low-and-slow (split 2 ways).
    n_vol = int(round(n_attack * 0.55))
    n_slow = n_attack - n_vol
    vol_each = [n_vol // 3] * 3
    vol_each[-1] += n_vol - sum(vol_each)
    slow_each = [n_slow // 2, n_slow - n_slow // 2]
    attack = pd.concat(
        [
            _volumetric("SYN_FLOOD", vol_each[0], rng),
            _volumetric("UDP_FLOOD", vol_each[1], rng),
            _volumetric("ICMP_FLOOD", vol_each[2], rng),
            _low_and_slow("HTTP_FLOOD", slow_each[0], rng),
            _low_and_slow("SLOW_RATE", slow_each[1], rng),
        ],
        ignore_index=True,
    )

    df = pd.concat([benign, attack], ignore_index=True)

    # Measurement noise: multiply continuous features by light lognormal jitter.
    # This blurs the class boundaries so no model is trivially perfect, mimicking
    # the imprecision of real captured flow statistics.
    continuous = [c for c in FEATURE_COLUMNS if c not in ("is_tcp", "is_udp", "is_icmp")]
    jitter = rng.lognormal(mean=0.0, sigma=0.10, size=(len(df), len(continuous)))
    df[continuous] = _nn(df[continuous].to_numpy() * jitter)

    for c in ("is_tcp", "is_udp", "is_icmp"):
        df[c] = df[c].astype(int)
    df = df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)
    return df[FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_TYPE_COLUMN]]


if __name__ == "__main__":
    out = generate()
    print(out.shape)
    print(out[ATTACK_TYPE_COLUMN].value_counts())
