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
