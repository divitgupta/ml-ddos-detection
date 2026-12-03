"""Tests for the canonical 28-feature schema and the common feature extractor."""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ddos.capture import aggregate_packets, parse_tshark_lines, TSHARK_FIELDS  # noqa: E402
from ddos.feature_extractor import (  # noqa: E402
    flows_from_packets,
    from_cicflowmeter,
    payload_length,
)
from ddos.features import (  # noqa: E402
    APPROXIMATE,
    DERIVED,
    FEATURE_COLUMNS,
    FEATURE_COLUMNS_V2,
    FEATURE_GROUPS_V2,
    FEATURE_INFO_V2,
    N_FEATURES_V2,
    NATIVE,
    UNAVAILABLE,
    protocol_one_hot,
    to_iana_protocol,
)


# ---------------------------------------------------------------- schema

def test_schema_has_exactly_28_features_in_fixed_order():
    assert N_FEATURES_V2 == 28
    assert len(FEATURE_COLUMNS_V2) == 28
    assert len(set(FEATURE_COLUMNS_V2)) == 28
    assert [len(v) for v in FEATURE_GROUPS_V2.values()] == [7, 5, 5, 2, 4, 2, 3]
    flattened = [c for cols in FEATURE_GROUPS_V2.values() for c in cols]
    assert flattened == FEATURE_COLUMNS_V2
    assert list(FEATURE_INFO_V2) == FEATURE_COLUMNS_V2
    assert FEATURE_COLUMNS_V2[0] == "flow_duration" and FEATURE_COLUMNS_V2[-1] == "is_icmp"


# ---------------------------------------------------------------- protocol encoding

def test_protocol_encoding_uses_iana_numbers():
    raw = [6, 17, 1, 0, 58, "tcp", "UDP", " icmp ", "6", "weird"]
    iana = to_iana_protocol(raw).tolist()
    assert iana == [6, 17, 1, 0, 58, 6, 17, 1, 6, -1]
    oh = protocol_one_hot(iana)
    expected = [
        (1, 0, 0), (0, 1, 0), (0, 0, 1),   # 6 TCP, 17 UDP, 1 ICMP
        (0, 0, 0), (0, 0, 0),              # 0 HOPOPT and 58 ICMPv6 are "other"
        (1, 0, 0), (0, 1, 0), (0, 0, 1),   # names
        (1, 0, 0), (0, 0, 0),              # numeric string, unknown
    ]
    assert [tuple(r) for r in oh[["is_tcp", "is_udp", "is_icmp"]].to_numpy()] == expected


# ---------------------------------------------------------------- packets -> flows

def _pkt(ts, src, dst, proto, sport=0, dport=0, *, tcp_len=None, udp_len=None,
         ip_len=None, syn=0, ack=0, fin=0, rst=0, psh=0):
    return {
        "frame.time_epoch": str(ts), "ip.src": src, "ip.dst": dst, "ip.proto": str(proto),
        "ip.len": "" if ip_len is None else str(ip_len), "ip.hdr_len": "20", "frame.len": "999",
        "tcp.srcport": str(sport) if proto == 6 else "", "tcp.dstport": str(dport) if proto == 6 else "",
        "tcp.len": "" if tcp_len is None else str(tcp_len),
        "udp.srcport": str(sport) if proto == 17 else "", "udp.dstport": str(dport) if proto == 17 else "",
        "udp.length": "" if udp_len is None else str(udp_len),
        "tcp.flags.syn": str(syn), "tcp.flags.ack": str(ack), "tcp.flags.fin": str(fin),
        "tcp.flags.reset": str(rst), "tcp.flags.push": str(psh),
    }


A, B, C, D = "10.0.0.1", "10.0.0.2", "10.0.0.3", "8.8.8.8"

PACKETS = [
    # TCP flow A:5000 <-> B:443 (A starts, so A -> B is forward)
    _pkt(100.000, A, B, 6, 5000, 443, tcp_len=0, syn=1),
    _pkt(100.010, B, A, 6, 443, 5000, tcp_len=0, syn=1, ack=1),
    _pkt(100.030, A, B, 6, 5000, 443, tcp_len=100, ack=1, psh=1),
    _pkt(100.070, B, A, 6, 443, 5000, tcp_len=300, ack=1, psh=1),
    _pkt(100.100, A, B, 6, 5000, 443, tcp_len=0, fin=1, ack=1),
    # UDP DNS C:53000 <-> D:53 — payload = udp.length - 8
    _pkt(100.000, C, D, 17, 53000, 53, udp_len=48),
    _pkt(100.002, D, C, 17, 53, 53000, udp_len=128),
    # ICMP echo C <-> D — 0 payload bytes, as in CICFlowMeter (TCP/UDP payload only)
    _pkt(101.000, C, D, 1, ip_len=84),
    _pkt(101.001, D, C, 1, ip_len=84),
    # a single packet: not scored, like the training data
    _pkt(102.000, B, D, 17, 4000, 123, udp_len=56),
]


@pytest.fixture(scope="module")
def flows():
    batch = flows_from_packets(PACKETS, window_seconds=5.0)
    assert batch.packets == len(PACKETS)
    assert batch.skipped_short == 1
    return batch.flows.set_index("protocol")


def test_tcp_flow_hand_computed(flows):
    f = flows.loc[6]
    assert (f.src_ip, f.dst_ip, f.src_port, f.dst_port) == (A, B, 5000, 443)
    assert f.flow_duration == pytest.approx(0.100)
    assert (f.fwd_packets, f.bwd_packets) == (3, 2)
    assert (f.fwd_bytes_total, f.bwd_bytes_total) == (100, 300)
    assert f.flow_packets_per_s == pytest.approx(5 / 0.1)
    assert f.flow_bytes_per_s == pytest.approx(400 / 0.1)
    # payload lengths 0, 0, 100, 300, 0 -> mean 80, sample std sqrt(68000/4)
    assert f.pkt_len_mean == pytest.approx(80)
    assert f.pkt_len_std == pytest.approx(np.sqrt(68000 / 4))
    assert (f.pkt_len_max, f.pkt_len_min) == (300, 0)
    assert f.avg_packet_size == pytest.approx(80)
    assert (f.syn_count, f.ack_count, f.fin_count, f.rst_count, f.psh_count) == (2, 4, 1, 0, 2)
    # gaps 0.010, 0.020, 0.040, 0.030
    assert f.flow_iat_mean == pytest.approx(0.025)
    assert f.flow_iat_std == pytest.approx(np.std([0.01, 0.02, 0.04, 0.03], ddof=1))
    assert f.flow_iat_max == pytest.approx(0.040)
    assert f.flow_iat_min == pytest.approx(0.010)
    assert f.fwd_packets_per_s == pytest.approx(30)
    assert f.bwd_packets_per_s == pytest.approx(20)
    assert (f.udp_packet_count, f.udp_byte_rate) == (0, 0)
    assert (f.is_tcp, f.is_udp, f.is_icmp) == (1, 0, 0)


def test_udp_flow_payload_and_udp_features(flows):
    f = flows.loc[17]
    assert (f.fwd_bytes_total, f.bwd_bytes_total) == (40, 120)
    assert f.flow_duration == pytest.approx(0.002)
    assert f.udp_packet_count == 2
    assert f.udp_byte_rate == pytest.approx(160 / 0.002)
    assert f.udp_byte_rate == pytest.approx(f.flow_bytes_per_s)
    assert (f.is_tcp, f.is_udp, f.is_icmp) == (0, 1, 0)


def test_icmp_flow(flows):
    f = flows.loc[1]
    assert (f.fwd_bytes_total, f.bwd_bytes_total) == (0, 0)
    assert f.pkt_len_mean == 0 and f.avg_packet_size == 0
    assert (f.src_port, f.dst_port) == (0, 0)
    assert (f.is_tcp, f.is_udp, f.is_icmp) == (0, 0, 1)


def test_flow_has_all_v2_and_legacy_columns(flows):
    for c in FEATURE_COLUMNS_V2 + FEATURE_COLUMNS:
        assert c in flows.columns, c
    assert np.isfinite(flows[FEATURE_COLUMNS_V2].to_numpy(dtype=float)).all()


def test_payload_length_fallbacks():
    assert payload_length({"tcp.len": "120"}) == 120
    assert payload_length({"udp.length": "8"}) == 0
    # ICMP / ICMPv6 carry no payload bytes in CICFlowMeter, so none here either
    assert payload_length({"ip.len": "60", "ip.hdr_len": "20", "ip.proto": "1"}) == 0
    assert payload_length({"ipv6.plen": "40", "ipv6.nxt": "58"}) == 0
    # TCP without tcp.len: IP total length minus the IP header
    assert payload_length({"ip.len": "60", "ip.hdr_len": "20", "ip.proto": "6"}) == 40
    assert payload_length({"frame.len": "74"}) == 74


def test_icmp_error_carrying_udp_header_stays_icmp():
    # ICMP "port unreachable": TShark also decodes the quoted inner UDP header.
    row = {"frame.time_epoch": "1.0", "ip.src": A, "ip.dst": B, "ip.proto": "1",
           "ip.len": "56", "ip.hdr_len": "20", "udp.srcport": "53", "udp.dstport": "5000",
           "udp.length": "40"}
    batch = flows_from_packets([row, dict(row, **{"frame.time_epoch": "1.5"})], 5.0)
    f = batch.flows.iloc[0]
    assert f.protocol == 1 and f.is_icmp == 1 and f.is_udp == 0
    assert (f.src_port, f.dst_port) == (0, 0)
    assert f.fwd_bytes_total == 0          # ICMP: no payload bytes, not the quoted UDP length


def test_ipv6_flows():
    C6, D6 = "2001:db8::1", "2001:db8::2"
    rows = [
        # TCP over IPv6 (handshake + data)
        {"frame.time_epoch": "10.0", "ipv6.src": C6, "ipv6.dst": D6, "ipv6.nxt": "6",
         "tcp.srcport": "50000", "tcp.dstport": "443", "tcp.len": "0", "tcp.flags.syn": "1"},
        {"frame.time_epoch": "10.1", "ipv6.src": D6, "ipv6.dst": C6, "ipv6.nxt": "6",
         "tcp.srcport": "443", "tcp.dstport": "50000", "tcp.len": "500", "tcp.flags.ack": "1"},
        # UDP behind a hop-by-hop extension header (nxt = 0)
        {"frame.time_epoch": "11.0", "ipv6.src": C6, "ipv6.dst": D6, "ipv6.nxt": "0",
         "udp.srcport": "5353", "udp.dstport": "5353", "udp.length": "108"},
        {"frame.time_epoch": "11.2", "ipv6.src": C6, "ipv6.dst": D6, "ipv6.nxt": "0",
         "udp.srcport": "5353", "udp.dstport": "5353", "udp.length": "108"},
        # ICMPv6 (58) is not ICMP (1): all protocol flags stay 0
        {"frame.time_epoch": "12.0", "ipv6.src": C6, "ipv6.dst": D6, "ipv6.nxt": "58", "ipv6.plen": "64"},
        {"frame.time_epoch": "12.1", "ipv6.src": D6, "ipv6.dst": C6, "ipv6.nxt": "58", "ipv6.plen": "64"},
    ]
    df = flows_from_packets(rows, 5.0).flows.set_index("protocol")
    assert set(df.index) == {6, 17, 58}
    assert df.loc[6, "bwd_bytes_total"] == 500 and df.loc[6, "is_tcp"] == 1
    assert df.loc[17, "fwd_bytes_total"] == 200 and df.loc[17, "is_udp"] == 1
    assert df.loc[58, "fwd_bytes_total"] == 0      # ICMPv6: no payload bytes, as in CICFlowMeter
    assert tuple(df.loc[58, ["is_tcp", "is_udp", "is_icmp"]]) == (0, 0, 0)


def test_service_port_is_the_well_known_side():
    from ddos.feature_extractor import service_port
    assert service_port(49835, 443) == 443
    assert service_port(443, 49835) == 443      # capture started with the server's packet
    assert service_port(0, 0) == 0


def test_tshark_lines_round_trip():
    line = "\t".join(PACKETS[2].get(f, "") for f in TSHARK_FIELDS)
    rows = list(parse_tshark_lines([line, "garbage line"]))
    assert len(rows) == 1 and rows[0]["tcp.len"] == "100"
    df = aggregate_packets(PACKETS, window_seconds=5.0)
    assert df.attrs["packets"] == len(PACKETS) and df.attrs["skipped_short"] == 1


# ---------------------------------------------------------------- CICFlowMeter adapter

def _cic_row(**over):
    row = {
        "Protocol": 17, "Flow Duration": 2_000_000,           # 2 s in microseconds
        "Total Fwd Packets": 3, "Total Backward Packets": 1,
        "Fwd Packets Length Total": 300.0, "Bwd Packets Length Total": 100.0,
        "Flow Bytes/s": 200.0, "Flow Packets/s": 2.0,
        "Flow IAT Mean": 500_000.0, "Flow IAT Std": 100_000.0,
        "Flow IAT Max": 600_000.0, "Flow IAT Min": 400_000.0,
        "Fwd Packets/s": 1.5, "Bwd Packets/s": 0.5,
        "Packet Length Min": 50.0, "Packet Length Max": 150.0,
        "Packet Length Mean": 100.0, "Packet Length Std": 40.0,
        "FIN Flag Count": 0, "SYN Flag Count": 0, "RST Flag Count": 0,
        "PSH Flag Count": 0, "ACK Flag Count": 1,
        "Avg Packet Size": 125.0,                              # CIC's quirky column, ignored
        "Label": "DrDoS_UDP", "Class": "Attack",
    }
    row.update(over)
    return row


def test_cicflowmeter_mapping_units_and_availability():
    df = pd.DataFrame([_cic_row(), _cic_row(Protocol=6, **{"SYN Flag Count": 1})])
    res = from_cicflowmeter(df)
    X = res.features
    assert list(X.columns) == FEATURE_COLUMNS_V2
    assert X.loc[0, "flow_duration"] == pytest.approx(2.0)          # µs -> s
    assert X.loc[0, "flow_iat_mean"] == pytest.approx(0.5)
    assert X.loc[0, "avg_packet_size"] == pytest.approx(100.0)      # 400 B / 4 packets
    assert X.loc[0, "udp_packet_count"] == 4 and X.loc[1, "udp_packet_count"] == 0
    assert X.loc[0, "udp_byte_rate"] == pytest.approx(200.0)
    assert tuple(X.loc[1, ["is_tcp", "is_udp", "is_icmp"]]) == (1, 0, 0)
    assert res.availability["flow_duration"] == NATIVE
    assert res.availability["avg_packet_size"] == DERIVED
    assert res.availability["udp_byte_rate"] == DERIVED
    assert res.availability["syn_count"] == APPROXIMATE                # 0/1 presence
    assert res.protocol_values == {17: 1, 6: 1}


def test_cse_cic_ids2018_abbreviations_map():
    row = _cic_row()
    renamed = {
        "Total Fwd Packets": "Tot Fwd Pkts", "Total Backward Packets": "Tot Bwd Pkts",
        "Fwd Packets Length Total": "TotLen Fwd Pkts", "Bwd Packets Length Total": "TotLen Bwd Pkts",
        "Flow Bytes/s": "Flow Byts/s", "Flow Packets/s": "Flow Pkts/s",
        "Packet Length Mean": "Pkt Len Mean", "SYN Flag Count": "SYN Flag Cnt",
    }
    df = pd.DataFrame([{renamed.get(k, k): v for k, v in row.items()}])
    res = from_cicflowmeter(df)
    assert res.source_columns["fwd_packets"] == "Tot Fwd Pkts"
    assert res.features.loc[0, "flow_bytes_per_s"] == pytest.approx(200.0)
    assert res.availability["pkt_len_mean"] == NATIVE


def test_missing_protocol_column_is_unavailable_not_guessed():
    df = pd.DataFrame([_cic_row()]).drop(columns=["Protocol"])
    res = from_cicflowmeter(df)
    for c in ("is_tcp", "is_udp", "is_icmp", "udp_packet_count", "udp_byte_rate"):
        assert res.availability[c] == UNAVAILABLE
        assert res.features[c].isna().all()


CIC_SAMPLE = ROOT / "data" / "raw" / "cicddos2019_sample.csv"


@pytest.mark.skipif(not CIC_SAMPLE.exists(), reason="CIC-DDoS2019 sample not present")
def test_real_cic_ddos2019_sample_maps_cleanly():
    df = pd.read_csv(CIC_SAMPLE, low_memory=False)
    res = from_cicflowmeter(df)
    X = res.features
    assert X.shape == (len(df), 28)
    assert not X.isna().any().any()
    # protocol encoding verified on the real file: 6 TCP, 17 UDP, 0 other — no ICMP
    assert set(res.protocol_values) == {0, 6, 17}
    assert X["is_icmp"].sum() == 0
    assert int(X["is_tcp"].sum()) == res.protocol_values[6]
    assert int(X["is_udp"].sum()) == res.protocol_values[17]
    other = res.protocol_values[0]
    assert int((X[["is_tcp", "is_udp", "is_icmp"]].sum(axis=1) == 0).sum()) == other
    # rates are packets / duration, exactly as CICFlowMeter defines them
    pk = X["fwd_packets"] + X["bwd_packets"]
    assert np.allclose(pk / X["flow_duration"], X["flow_packets_per_s"], rtol=1e-6)
    assert (pk >= 2).all()
