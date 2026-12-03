"""Common feature extraction: every traffic source -> the canonical 28 features.

Two entry points produce the same columns (FEATURE_COLUMNS_V2, same order, same
units), so a model trained on dataset flows sees identical inputs at inference:

  from_cicflowmeter(df)            CICFlowMeter CSVs (CIC-IDS2017, CSE-CIC-IDS2018,
                                   CIC-DDoS2019) -> canonical features + availability
  flows_from_packets(rows, ...)    parsed TShark packet rows (live capture or a PCAP
                                   file) -> bi-directional flows -> canonical features

Definitions follow CICFlowMeter, checked against the CIC-DDoS2019 sample:
  * a flow is bi-directional; the first packet's sender is the "forward" side;
  * packet lengths are payload bytes (headers excluded);
  * rates are count / duration exactly (duration has a 1 microsecond floor);
  * standard deviations are sample std (n-1), like Apache SummaryStatistics;
  * flows with a single packet are not scored: the training data has none.

Only TCP and UDP carry payload bytes; ICMP and other protocols count 0, as in
CICFlowMeter.

Two documented differences from the CIC CSVs:
  * average packet size is recomputed as total payload / total packets on BOTH
    sides (CICFlowMeter's own "Average Packet Size" column does not equal that);
  * CIC CSVs store flag counts as 0/1 presence, while live/PCAP flows count
    packets, so flag features are marked APPROXIMATE for CIC datasets.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from .features import (
    APPROXIMATE,
    DERIVED,
    FEATURE_COLUMNS,
    FEATURE_COLUMNS_V2,
    NATIVE,
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    UNAVAILABLE,
    protocol_one_hot,
    to_iana_protocol,
)

MIN_DURATION_S = 1e-6     # CICFlowMeter's resolution: 1 microsecond
MIN_PACKETS = 2           # CIC flows in the training data always have >= 2 packets

FLAG_FEATURES = ["syn_count", "ack_count", "fin_count", "rst_count", "psh_count"]

# Columns identifying a flow; carried alongside the features but never fed to a model.
# service_port is the well-known side of the connection (see service_port()).
FLOW_META_COLUMNS = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "service_port"]


def service_port(src_port: int, dst_port: int) -> int:
    """The port that identifies the service: the lower non-zero port.

    A capture can start mid-connection, so the first packet (the "forward" side)
    may come from the server; its ephemeral client port would then show up as the
    destination. Services listen on the lower port (443, 53, 104 …) in practice.
    """
    ports = [p for p in (int(src_port), int(dst_port)) if p > 0]
    return min(ports) if ports else 0


def norm_col(name: str) -> str:
    """'Flow Bytes/s', 'flow_bytes_s' and 'Flow Byts/s' style -> 'flowbytess'."""
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


# ---------------------------------------------------------------------------
# CICFlowMeter CSV adapter
# ---------------------------------------------------------------------------

# canonical feature -> accepted CICFlowMeter column spellings
# (CIC-DDoS2019 / CIC-IDS2017 first, then CSE-CIC-IDS2018 abbreviations).
CICFLOWMETER_ALIASES: dict[str, list[str]] = {
    "flow_duration": ["Flow Duration"],
    "flow_packets_per_s": ["Flow Packets/s", "Flow Pkts/s"],
    "flow_bytes_per_s": ["Flow Bytes/s", "Flow Byts/s"],
    # singular spellings ("Total Fwd Packet") are used by the corrected CIC-IDS2017
    # release (Engelen et al., 2021)
    "fwd_packets": ["Total Fwd Packets", "Tot Fwd Pkts", "Total Fwd Packet"],
    "bwd_packets": ["Total Backward Packets", "Tot Bwd Pkts", "Total Bwd packets"],
    "fwd_bytes_total": ["Fwd Packets Length Total", "Total Length of Fwd Packets", "TotLen Fwd Pkts",
                        "Total Length of Fwd Packet"],
    "bwd_bytes_total": ["Bwd Packets Length Total", "Total Length of Bwd Packets", "TotLen Bwd Pkts",
                        "Total Length of Bwd Packet"],
    "pkt_len_mean": ["Packet Length Mean", "Pkt Len Mean"],
    "pkt_len_std": ["Packet Length Std", "Pkt Len Std"],
    "pkt_len_max": ["Packet Length Max", "Max Packet Length", "Pkt Len Max"],
    "pkt_len_min": ["Packet Length Min", "Min Packet Length", "Pkt Len Min"],
    "syn_count": ["SYN Flag Count", "SYN Flag Cnt"],
    "ack_count": ["ACK Flag Count", "ACK Flag Cnt"],
    "fin_count": ["FIN Flag Count", "FIN Flag Cnt"],
    "rst_count": ["RST Flag Count", "RST Flag Cnt"],
    "psh_count": ["PSH Flag Count", "PSH Flag Cnt"],
    "flow_iat_mean": ["Flow IAT Mean"],
    "flow_iat_std": ["Flow IAT Std"],
    "flow_iat_max": ["Flow IAT Max"],
    "flow_iat_min": ["Flow IAT Min"],
    "fwd_packets_per_s": ["Fwd Packets/s", "Fwd Pkts/s"],
    "bwd_packets_per_s": ["Bwd Packets/s", "Bwd Pkts/s"],
}
CIC_PROTOCOL_ALIASES = ["Protocol"]
# CICFlowMeter reports these in microseconds; the canonical unit is seconds.
CIC_MICROSECOND_FEATURES = {"flow_duration", "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min"}


@dataclass
class ExtractResult:
    features: pd.DataFrame                     # FEATURE_COLUMNS_V2, in order
    availability: dict[str, str]               # feature -> native/derived/approximate/unavailable
    source_columns: dict[str, str | None]      # feature -> the CSV column it came from
    notes: dict[str, str] = field(default_factory=dict)
    protocol_values: dict[int, int] = field(default_factory=dict)  # IANA number -> rows


def _find(cols: dict[str, str], aliases: list[str]) -> str | None:
    for a in aliases:
        real = cols.get(norm_col(a))
        if real is not None:
            return real
    return None


def _times_in_microseconds(df: pd.DataFrame, cols: dict[str, str]) -> bool:
    """True when the CIC time columns hold whole microseconds (the CICFlowMeter default)."""
    for name in ("Flow Duration", "Flow IAT Max", "Flow IAT Mean"):
        col = cols.get(norm_col(name))
        if col is None:
            continue
        v = pd.to_numeric(df[col], errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
        v = v[v != 0]
        if v.empty:
            continue
        return bool((v == v.round()).mean() > 0.98)
    return True


def from_cicflowmeter(df: pd.DataFrame) -> ExtractResult:
    """Map a CICFlowMeter export onto the canonical 28 features."""
    cols = {norm_col(c): c for c in df.columns}
    out = pd.DataFrame(index=df.index)
    availability: dict[str, str] = {}
    source: dict[str, str | None] = {}
    notes: dict[str, str] = {}

    def numeric(col: str) -> pd.Series:
        return pd.to_numeric(df[col], errors="coerce").replace([np.inf, -np.inf], np.nan)

    # CICFlowMeter writes times as whole microseconds. Some derived datasets (e.g.
    # feature-selected Kaggle versions) already store seconds as fractions.
    in_us = _times_in_microseconds(df, cols)
    for feat, aliases in CICFLOWMETER_ALIASES.items():
        col = _find(cols, aliases)
        source[feat] = col
        if col is None:
            out[feat] = np.nan
            availability[feat] = UNAVAILABLE
            continue
        values = numeric(col)
        if feat in CIC_MICROSECOND_FEATURES:
            if in_us:
                values = values / 1e6
            else:
                notes[feat] = "already in seconds in this dataset (fractional values)"
        out[feat] = values
        availability[feat] = NATIVE

    # Average packet size: recomputed from the totals (same formula as live flows).
    parts = ["fwd_bytes_total", "bwd_bytes_total", "fwd_packets", "bwd_packets"]
    if all(availability[p] == NATIVE for p in parts):
        pkts = out["fwd_packets"] + out["bwd_packets"]
        out["avg_packet_size"] = (out["fwd_bytes_total"] + out["bwd_bytes_total"]) / pkts.where(pkts > 0)
        availability["avg_packet_size"] = DERIVED
        notes["avg_packet_size"] = "total payload / total packets (CIC's own column is not used)"
    else:
        out["avg_packet_size"] = np.nan
        availability["avg_packet_size"] = UNAVAILABLE
    source["avg_packet_size"] = None

    # Flag counts: CIC exports store presence (0/1), live flows count packets.
    for feat in FLAG_FEATURES:
        if availability[feat] == NATIVE and out[feat].dropna().max() <= 1:
            availability[feat] = APPROXIMATE
            notes[feat] = "0/1 presence in this dataset; live/PCAP flows count packets"

    # Protocol -> IANA numbers -> one-hot; UDP features derive from it.
    proto_col = _find(cols, CIC_PROTOCOL_ALIASES)
    source.update({"is_tcp": proto_col, "is_udp": proto_col, "is_icmp": proto_col})
    protocol_values: dict[int, int] = {}
    if proto_col is not None:
        proto = to_iana_protocol(df[proto_col])
        protocol_values = {int(k): int(v) for k, v in proto.value_counts().items()}
        one_hot = protocol_one_hot(proto)
        for c in one_hot.columns:
            out[c] = one_hot[c].to_numpy()
            availability[c] = NATIVE
        if availability["fwd_packets"] == NATIVE and availability["bwd_packets"] == NATIVE:
            out["udp_packet_count"] = (out["fwd_packets"] + out["bwd_packets"]) * out["is_udp"]
            availability["udp_packet_count"] = DERIVED
        else:
            out["udp_packet_count"] = np.nan
            availability["udp_packet_count"] = UNAVAILABLE
        if availability["flow_bytes_per_s"] == NATIVE:
            out["udp_byte_rate"] = out["flow_bytes_per_s"] * out["is_udp"]
            availability["udp_byte_rate"] = DERIVED
        else:
            out["udp_byte_rate"] = np.nan
            availability["udp_byte_rate"] = UNAVAILABLE
    else:
        for c in ("is_tcp", "is_udp", "is_icmp", "udp_packet_count", "udp_byte_rate"):
            out[c] = np.nan
            availability[c] = UNAVAILABLE
        notes["is_tcp"] = "no Protocol column in this export"
    source["udp_packet_count"] = source["udp_byte_rate"] = None

    return ExtractResult(
        features=out[FEATURE_COLUMNS_V2],
        availability={f: availability[f] for f in FEATURE_COLUMNS_V2},
        source_columns={f: source.get(f) for f in FEATURE_COLUMNS_V2},
        notes=notes,
        protocol_values=protocol_values,
    )


# ---------------------------------------------------------------------------
# Packet adapter (live TShark capture and PCAP files)
# ---------------------------------------------------------------------------

@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    proto: int
    sport: int
    dport: int
    payload: int
    syn: int = 0
    ack: int = 0
    fin: int = 0
    rst: int = 0
    psh: int = 0


def _int(v, default: int = 0) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _flag(v) -> int:
    return 1 if str(v).strip() in ("1", "True", "true") else 0


PROTO_ICMPV6 = 58


def _has(row: dict, key: str) -> bool:
    return bool(str(row.get(key) or "").strip())


# IPv6 extension headers (hop-by-hop, routing, fragment, ESP, AH, destination
# options, mobility, HIP, shim6, experimental): the transport follows them.
_IPV6_EXTENSION_HEADERS = {0, 43, 44, 50, 51, 60, 135, 139, 140, 253, 254}


def packet_protocol(row: dict) -> int:
    """IANA protocol number of a packet (IPv4 or IPv6).

    The outer IP header decides. This matters for ICMP errors, which carry a copy
    of the TCP/UDP header they report on: TShark decodes that inner header too,
    but the packet is still ICMP. Only when IPv6 extension headers hide the
    transport do the decoded TCP/UDP fields decide.
    """
    if _has(row, "ip.proto"):
        return _int(row.get("ip.proto"), -1)
    nxt = _int(row.get("ipv6.nxt"), -1)
    if nxt in _IPV6_EXTENSION_HEADERS or nxt < 0:
        if _has(row, "tcp.srcport") or _has(row, "tcp.len"):
            return PROTO_TCP
        if _has(row, "udp.srcport") or _has(row, "udp.length"):
            return PROTO_UDP
    return nxt


def payload_length(row: dict, proto: int | None = None) -> int:
    """Payload bytes of one packet from TShark fields (headers excluded).

    TCP -> segment length; UDP -> UDP length minus its 8-byte header. When those
    fields are missing, the IPv4 total length minus the IP header (or the IPv6
    payload length) stands in, and the frame length is the last resort.

    Every other protocol (ICMP, ICMPv6, ...) counts as 0 payload bytes, as in
    CICFlowMeter, which only measures TCP and UDP payload: in the lab captures'
    CICFlowMeter export every ICMP flow has 0 bytes. Counting the echo data here
    gave live/PCAP ICMP flows byte features the models never saw in training.
    """
    proto = packet_protocol(row) if proto is None else proto
    if proto == PROTO_TCP and _has(row, "tcp.len"):
        return max(_int(row["tcp.len"]), 0)
    if proto == PROTO_UDP and _has(row, "udp.length"):
        return max(_int(row["udp.length"]) - 8, 0)
    if proto not in (PROTO_TCP, PROTO_UDP) and proto >= 0:
        return 0
    ip_len = _int(row.get("ip.len"), -1)
    if ip_len >= 0:
        return max(ip_len - _int(row.get("ip.hdr_len"), 20), 0)
    plen = _int(row.get("ipv6.plen"), -1)
    if plen >= 0:
        return max(plen, 0)
    return max(_int(row.get("frame.len")), 0)


def parse_packet(row: dict) -> Packet | None:
    src = (row.get("ip.src") or row.get("ipv6.src") or "").strip()
    dst = (row.get("ip.dst") or row.get("ipv6.dst") or "").strip()
    if not src or not dst:
        return None
    try:
        ts = float(row.get("frame.time_epoch") or "")
    except ValueError:
        return None
    proto = packet_protocol(row)
    if proto == PROTO_TCP:
        sport, dport = _int(row.get("tcp.srcport")), _int(row.get("tcp.dstport"))
    elif proto == PROTO_UDP:
        sport, dport = _int(row.get("udp.srcport")), _int(row.get("udp.dstport"))
    else:
        sport = dport = 0
    return Packet(
        ts=ts, src=src, dst=dst, proto=proto, sport=sport, dport=dport,
        payload=payload_length(row, proto),
        syn=_flag(row.get("tcp.flags.syn")), ack=_flag(row.get("tcp.flags.ack")),
        fin=_flag(row.get("tcp.flags.fin")), rst=_flag(row.get("tcp.flags.reset")),
        psh=_flag(row.get("tcp.flags.push")),
    )


@dataclass
class _BiFlow:
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    times: list = field(default_factory=list)
    lengths: list = field(default_factory=list)
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    flags: dict = field(default_factory=lambda: dict.fromkeys(("syn", "ack", "fin", "rst", "psh"), 0))


def _sample_std(values) -> float:
    return float(np.std(values, ddof=1)) if len(values) > 1 else 0.0


@dataclass
class FlowBatch:
    flows: pd.DataFrame        # FLOW_META_COLUMNS + FEATURE_COLUMNS_V2 + legacy columns
    packets: int               # packets parsed
    skipped_short: int         # flows with fewer than MIN_PACKETS packets (not scored)
    protocol_packets: dict = field(default_factory=dict)  # IANA number -> packets


def flows_from_packets(rows, window_seconds: float, min_packets: int = MIN_PACKETS) -> FlowBatch:
    """Aggregate packet rows into bi-directional flows with all features.

    `rows` are dicts keyed by TShark field names. The flow key is the 5-tuple in
    canonical order, so A->B and B->A packets land in the same flow; whoever sent
    the first packet is the forward side.
    """
    flows: dict[tuple, _BiFlow] = {}
    proto_packets: dict[int, int] = defaultdict(int)
    n_packets = 0
    for row in rows:
        p = parse_packet(row)
        if p is None:
            continue
        n_packets += 1
        proto_packets[p.proto] += 1
        a, b = (p.src, p.sport), (p.dst, p.dport)
        key = (min(a, b), max(a, b), p.proto)
        f = flows.get(key)
        if f is None:
            f = flows[key] = _BiFlow(src=p.src, dst=p.dst, sport=p.sport, dport=p.dport, proto=p.proto)
        f.times.append(p.ts)
        f.lengths.append(p.payload)
        if (p.src, p.sport) == (f.src, f.sport):
            f.fwd_packets += 1
            f.fwd_bytes += p.payload
        else:
            f.bwd_packets += 1
            f.bwd_bytes += p.payload
        for flag in f.flags:
            f.flags[flag] += getattr(p, flag)

    conns_per_src: dict[str, int] = defaultdict(int)
    for f in flows.values():
        conns_per_src[f.src] += 1

    records, skipped = [], 0
    for f in flows.values():
        n = f.fwd_packets + f.bwd_packets
        if n < min_packets:
            skipped += 1
            continue
        records.append(_flow_record(f, conns_per_src[f.src], window_seconds))

    columns = FLOW_META_COLUMNS + FEATURE_COLUMNS_V2 + [c for c in FEATURE_COLUMNS if c not in FEATURE_COLUMNS_V2]
    df = pd.DataFrame(records, columns=columns) if records else pd.DataFrame(columns=columns)
    return FlowBatch(flows=df, packets=n_packets, skipped_short=skipped,
                     protocol_packets=dict(proto_packets))


def _flow_record(f: _BiFlow, conns_from_src: int, window_seconds: float) -> dict:
    order = np.argsort(f.times, kind="stable")
    times = np.asarray(f.times, dtype=float)[order]
    lengths = np.asarray(f.lengths, dtype=float)[order]
    n = len(times)
    duration = max(float(times[-1] - times[0]), MIN_DURATION_S)
    iat = np.diff(times)
    total_bytes = f.fwd_bytes + f.bwd_bytes
    is_udp = int(f.proto == PROTO_UDP)
    flow_bytes_per_s = total_bytes / duration

    rec = {
        "src_ip": f.src, "dst_ip": f.dst, "src_port": f.sport, "dst_port": f.dport,
        "protocol": f.proto, "service_port": service_port(f.sport, f.dport),
        # Flow
        "flow_duration": duration,
        "flow_packets_per_s": n / duration,
        "flow_bytes_per_s": flow_bytes_per_s,
        "fwd_packets": float(f.fwd_packets),
        "bwd_packets": float(f.bwd_packets),
        "fwd_bytes_total": float(f.fwd_bytes),
        "bwd_bytes_total": float(f.bwd_bytes),
        # Packet
        "pkt_len_mean": float(lengths.mean()),
        "pkt_len_std": _sample_std(lengths),
        "pkt_len_max": float(lengths.max()),
        "pkt_len_min": float(lengths.min()),
        "avg_packet_size": total_bytes / n,
        # TCP flags
        "syn_count": float(f.flags["syn"]),
        "ack_count": float(f.flags["ack"]),
        "fin_count": float(f.flags["fin"]),
        "rst_count": float(f.flags["rst"]),
        "psh_count": float(f.flags["psh"]),
        # UDP
        "udp_packet_count": float(n * is_udp),
        "udp_byte_rate": flow_bytes_per_s * is_udp,
        # Timing
        "flow_iat_mean": float(iat.mean()) if len(iat) else 0.0,
        "flow_iat_std": _sample_std(iat),
        "flow_iat_max": float(iat.max()) if len(iat) else 0.0,
        "flow_iat_min": float(iat.min()) if len(iat) else 0.0,
        # Rates
        "fwd_packets_per_s": f.fwd_packets / duration,
        "bwd_packets_per_s": f.bwd_packets / duration,
        # Protocol
        "is_tcp": int(f.proto == PROTO_TCP),
        "is_udp": is_udp,
        "is_icmp": int(f.proto == PROTO_ICMP),
    }
    # Legacy 14-feature columns (v1-legacy models), defined as in dataset._read_cic.
    rec.update({
        "packet_rate": rec["flow_packets_per_s"],
        "byte_rate": rec["flow_bytes_per_s"],
        "mean_packet_size": rec["avg_packet_size"],
        "packet_count": float(n),
        "byte_count": float(total_bytes),
        "conn_frequency": conns_from_src / max(window_seconds, 1e-3),
        "syn_ack_ratio": rec["syn_count"] / (rec["ack_count"] + 1.0),
        "unique_dst_ports": 1.0,
    })
    for k, v in rec.items():
        if isinstance(v, float) and not math.isfinite(v):
            rec[k] = 0.0
    return rec


# ---------------------------------------------------------------------------
# Helpers shared by the synthetic generator and the predictor
# ---------------------------------------------------------------------------

def add_legacy_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Fill the legacy 14-feature columns (v1-legacy models) from canonical ones."""
    out = df.copy()
    pk = out["fwd_packets"] + out["bwd_packets"]
    legacy = {
        "packet_rate": out["flow_packets_per_s"],
        "byte_rate": out["flow_bytes_per_s"],
        "mean_packet_size": out["avg_packet_size"],
        "packet_count": pk,
        "byte_count": out["fwd_bytes_total"] + out["bwd_bytes_total"],
        "conn_frequency": 0.0,            # constant in the CIC training data
        "syn_ack_ratio": out["syn_count"] / (out["ack_count"] + 1.0),
        "unique_dst_ports": 1.0,
    }
    for col, values in legacy.items():
        if col not in out:
            out[col] = values
    return out


def harmonize(X: pd.DataFrame, variants: dict[str, str] | None) -> pd.DataFrame:
    """Express features in the definitions a model was trained on.

    CIC exports store TCP flags as 0/1 presence; live and PCAP flows count
    packets. A model trained on presence values gets presence values.
    """
    if not variants:
        return X
    X = X.copy()
    for f, v in variants.items():
        if v == "presence-0/1" and f in X:
            X[f] = (pd.to_numeric(X[f], errors="coerce") > 0).astype(float).where(X[f].notna())
    return X
