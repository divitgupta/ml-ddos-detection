"""Flow-level feature schema shared by training and live detection.

The whole point of a shared schema is that the model sees the *same kind of
input* offline (from the dataset) and online (from captured traffic). Both paths
must produce a row with exactly these columns, in this order.
"""

from __future__ import annotations

from dataclasses import dataclass

# Order matters: the model matrix is built from FEATURE_COLUMNS in this order,
# so the same ordering must be used at training and at inference time.
FEATURE_COLUMNS: list[str] = [
    "flow_duration",        # seconds the flow was active
    "packet_rate",          # packets per second
    "byte_rate",            # bytes per second
    "mean_packet_size",     # bytes
    "packet_count",         # total packets in the flow
    "byte_count",           # total bytes in the flow
    "conn_frequency",       # new connections per second from the source
    "syn_count",            # TCP SYN flags seen
    "ack_count",            # TCP ACK flags seen
    "syn_ack_ratio",        # SYN / (ACK + 1)  -> high for SYN floods
    "unique_dst_ports",     # distinct destination ports touched
    "is_tcp",               # protocol one-hot
    "is_udp",
    "is_icmp",
]

# Human-readable labels for the dashboard.
FEATURE_LABELS: dict[str, str] = {
    "flow_duration": "Flow duration (s)",
    "packet_rate": "Packet rate (pkt/s)",
    "byte_rate": "Byte rate (B/s)",
    "mean_packet_size": "Mean packet size (B)",
    "packet_count": "Packet count",
    "byte_count": "Byte count",
    "conn_frequency": "Connection frequency (conn/s)",
    "syn_count": "SYN count",
    "ack_count": "ACK count",
    "syn_ack_ratio": "SYN/ACK ratio",
    "unique_dst_ports": "Unique dst ports",
    "is_tcp": "TCP",
    "is_udp": "UDP",
    "is_icmp": "ICMP",
}

LABEL_COLUMN = "label"          # 0 = BENIGN, 1 = DDoS
ATTACK_TYPE_COLUMN = "attack_type"  # e.g. BENIGN, SYN_FLOOD, UDP_FLOOD, ICMP_FLOOD, HTTP_FLOOD

BENIGN = "BENIGN"
# Volumetric floods are high-rate; HTTP_FLOOD and SLOW_RATE are low-and-slow
# application-layer attacks that stay under fixed volume thresholds on purpose.
ATTACK_TYPES: list[str] = ["SYN_FLOOD", "UDP_FLOOD", "ICMP_FLOOD", "HTTP_FLOOD", "SLOW_RATE"]


# ---------------------------------------------------------------------------
# Canonical feature schema v2 — 28 flow features.
#
# Every source (CICFlowMeter CSVs, UNSW-NB15, live TShark, PCAP files, the
# synthetic demo) is mapped into exactly these columns, in exactly this order,
# before a model ever sees it. FEATURE_COLUMNS_V2 is the single source of truth:
# the dashboard reads the count and order from the API, never hard-codes them.
#
# Units: seconds, bytes, per-second rates. Packet lengths are PAYLOAD bytes, as in
# CICFlowMeter (headers excluded).
# ---------------------------------------------------------------------------

FEATURE_GROUPS_V2: dict[str, list[str]] = {
    "Flow": [
        "flow_duration", "flow_packets_per_s", "flow_bytes_per_s",
        "fwd_packets", "bwd_packets", "fwd_bytes_total", "bwd_bytes_total",
    ],
    "Packet": ["pkt_len_mean", "pkt_len_std", "pkt_len_max", "pkt_len_min", "avg_packet_size"],
    "TCP flags": ["syn_count", "ack_count", "fin_count", "rst_count", "psh_count"],
    "UDP": ["udp_packet_count", "udp_byte_rate"],
    "Timing": ["flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min"],
    "Rates": ["fwd_packets_per_s", "bwd_packets_per_s"],
    "Protocol": ["is_tcp", "is_udp", "is_icmp"],
}

FEATURE_COLUMNS_V2: list[str] = [c for cols in FEATURE_GROUPS_V2.values() for c in cols]
N_FEATURES_V2 = len(FEATURE_COLUMNS_V2)
assert N_FEATURES_V2 == 28, N_FEATURES_V2  # 7 + 5 + 5 + 2 + 4 + 2 + 3

# label, unit, description — shown in the dashboard and docs/features.md.
FEATURE_INFO_V2: dict[str, tuple[str, str, str]] = {
    "flow_duration": ("Flow duration", "s", "Time from the first to the last packet of the flow"),
    "flow_packets_per_s": ("Flow packets/s", "pkt/s", "All packets in both directions / duration"),
    "flow_bytes_per_s": ("Flow bytes/s", "B/s", "All payload bytes in both directions / duration"),
    "fwd_packets": ("Total forward packets", "pkt", "Packets sent by the flow initiator"),
    "bwd_packets": ("Total backward packets", "pkt", "Packets sent back to the initiator"),
    "fwd_bytes_total": ("Total length of forward packets", "B", "Payload bytes from the initiator"),
    "bwd_bytes_total": ("Total length of backward packets", "B", "Payload bytes back to the initiator"),
    "pkt_len_mean": ("Packet length mean", "B", "Mean payload length over all packets"),
    "pkt_len_std": ("Packet length std", "B", "Sample standard deviation of payload length"),
    "pkt_len_max": ("Packet length max", "B", "Largest payload in the flow"),
    "pkt_len_min": ("Packet length min", "B", "Smallest payload in the flow"),
    "avg_packet_size": ("Average packet size", "B", "Total payload bytes / total packets"),
    "syn_count": ("SYN flag count", "count", "Packets with the TCP SYN flag"),
    "ack_count": ("ACK flag count", "count", "Packets with the TCP ACK flag"),
    "fin_count": ("FIN flag count", "count", "Packets with the TCP FIN flag"),
    "rst_count": ("RST flag count", "count", "Packets with the TCP RST flag"),
    "psh_count": ("PSH flag count", "count", "Packets with the TCP PSH flag"),
    "udp_packet_count": ("UDP packet count", "pkt", "Packets in the flow if it is UDP, else 0"),
    "udp_byte_rate": ("UDP byte rate", "B/s", "Flow bytes/s if the flow is UDP, else 0"),
    "flow_iat_mean": ("Flow IAT mean", "s", "Mean gap between consecutive packets"),
    "flow_iat_std": ("Flow IAT std", "s", "Sample standard deviation of the gaps"),
    "flow_iat_max": ("Flow IAT max", "s", "Longest gap between consecutive packets"),
    "flow_iat_min": ("Flow IAT min", "s", "Shortest gap between consecutive packets"),
    "fwd_packets_per_s": ("Forward packet rate", "pkt/s", "Forward packets / duration"),
    "bwd_packets_per_s": ("Backward packet rate", "pkt/s", "Backward packets / duration"),
    "is_tcp": ("TCP", "0/1", "IP protocol number 6"),
    "is_udp": ("UDP", "0/1", "IP protocol number 17"),
    "is_icmp": ("ICMP", "0/1", "IP protocol number 1"),
}
assert list(FEATURE_INFO_V2) == FEATURE_COLUMNS_V2

# How a dataset provides each canonical feature (shown as the availability matrix).
NATIVE, DERIVED, APPROXIMATE, UNAVAILABLE = "native", "derived", "approximate", "unavailable"

# ---- IP protocol numbers (IANA) -------------------------------------------
PROTO_ICMP, PROTO_TCP, PROTO_UDP = 1, 6, 17
UNKNOWN_PROTOCOL = -1

_PROTOCOL_NAMES: dict[str, int] = {
    "hopopt": 0, "icmp": 1, "igmp": 2, "tcp": 6, "udp": 17,
    "ipv6-icmp": 58, "icmpv6": 58, "icmp6": 58,
}
_PROTOCOL_LABELS = {PROTO_TCP: "TCP", PROTO_UDP: "UDP", PROTO_ICMP: "ICMP"}


def to_iana_protocol(values) -> "pd.Series":
    """Convert a protocol column to IANA protocol numbers.

    Numbers pass through (6, 17, 1, 0, 58 …). Names such as "tcp" / "UDP" /
    "icmp" (UNSW-NB15 style) are looked up. Anything unrecognised becomes -1, so
    an unexpected encoding is visible in the dataset profile instead of silently
    turning into TCP/UDP/ICMP.
    """
    import pandas as pd

    s = pd.Series(values)
    num = pd.to_numeric(s, errors="coerce")
    names = s.astype(str).str.strip().str.lower().map(_PROTOCOL_NAMES)
    out = num.where(num.notna(), names)
    return out.fillna(UNKNOWN_PROTOCOL).astype(int)


def protocol_one_hot(proto) -> "pd.DataFrame":
    """is_tcp / is_udp / is_icmp from IANA numbers. Other protocols -> all zero."""
    import pandas as pd

    p = pd.Series(proto).astype(int)
    return pd.DataFrame({
        "is_tcp": (p == PROTO_TCP).astype(int).to_numpy(),
        "is_udp": (p == PROTO_UDP).astype(int).to_numpy(),
        "is_icmp": (p == PROTO_ICMP).astype(int).to_numpy(),
    })


def protocol_name(number: int) -> str:
    return _PROTOCOL_LABELS.get(int(number), f"Other ({int(number)})")


@dataclass(frozen=True)
class FlowRecord:
    """A single flow with all the features in FEATURE_COLUMNS.

    Used as the common currency between the capture pipeline and the model.
    """

    flow_duration: float
    packet_rate: float
    byte_rate: float
    mean_packet_size: float
    packet_count: float
    byte_count: float
    conn_frequency: float
    syn_count: float
    ack_count: float
    syn_ack_ratio: float
    unique_dst_ports: float
    is_tcp: int
    is_udp: int
    is_icmp: int

    def as_row(self) -> dict[str, float]:
        """Return an ordered dict matching FEATURE_COLUMNS."""
        return {col: getattr(self, col) for col in FEATURE_COLUMNS}
