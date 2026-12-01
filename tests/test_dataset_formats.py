"""Extra dataset layouts: corrected CIC-IDS2017, CIC feature subsets, window-aggregated
flooding data, binary 0/1 labels and Wireshark I/O graph exports."""

import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ddos import dataset_loader as dl  # noqa: E402
from ddos import dataset_preprocessor as dp  # noqa: E402


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _profile(tmp_path: Path, name: str, text: str) -> dict:
    _write(tmp_path / "raw" / name, text)
    entry = next(e for e in dl.discover(tmp_path / "raw") if e.name == Path(name).stem)
    return dl.profile(entry, tmp_path / "cache", refresh=True)


ENGELEN_HEADER = ("id,Flow ID,Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Flow Duration,"
                  "Total Fwd Packet,Total Bwd packets,Total Length of Fwd Packet,Total Length of Bwd Packet,"
                  "Flow Bytes/s,Flow Packets/s,Flow IAT Mean,Label,Attempted Category\n")


def test_corrected_cicids2017_singular_columns_and_attempted_labels(tmp_path):
    rows = [
        "1,f,10.0.0.1,1,10.0.0.2,80,6,2017-07-07 10:00:00,2000000,4,3,400,300,350,3.5,500000,BENIGN,-1",
        "2,f,10.0.0.3,1,10.0.0.2,80,6,2017-07-07 10:00:01,1000,3,0,0,0,0,3000,500,DDoS,-1",
        "3,f,10.0.0.4,1,10.0.0.2,80,6,2017-07-07 10:00:02,1500,3,1,0,0,0,2666,500,DoS Hulk - Attempted,0",
        "4,f,10.0.0.5,1,10.0.0.2,80,6,2017-07-07 10:00:03,1500,3,1,0,0,0,2666,500,Infiltration - Portscan,-1",
    ]
    p = _profile(tmp_path, "friday.csv", ENGELEN_HEADER + "\n".join(rows) + "\n")
    assert p["family"] == "cicflowmeter-2017" and p["compatible"]
    assert p["availability"]["fwd_packets"] == "native" and p["availability"]["bwd_bytes_total"] == "native"
    assert p["unmapped_labels"] == {}
    assert p["class_counts"] == {"BENIGN": 1, "DDoS": 1, "Other Attack": 2}
    lab = dp.normalize_labels(pd.Series(["DoS Hulk - Attempted", "Botnet", "Web Attack - XSS - Attempted"]))
    assert list(lab["label_class"]) == [dp.OTHER, dp.OTHER, dp.OTHER]
    assert lab["attack_family"].iloc[0] == "HTTP flood (attempted)"


def test_microsecond_times_are_converted_and_fractional_seconds_are_not(tmp_path):
    a = dp.adapt(pd.read_csv(_write(tmp_path / "a.csv", ENGELEN_HEADER +
                 "1,f,a,1,b,2,6,t,2000000,4,3,400,300,1,1,500000,BENIGN,-1\n")), "cicflowmeter-2017")
    assert a.features["flow_duration"].iloc[0] == pytest.approx(2.0)          # 2,000,000 us -> 2 s
    subset = pd.DataFrame({"Protocol": [1, 17], "Flow Duration": [3.4e-05, 0.5], "Flow IAT Max": [1.6e-05, 0.2],
                           "Bwd Pkts/s": [0.0, 4.0], "Pkt Len Std": [0.0, 1.0], "Flow Pkts/s": [1.0, 8.0],
                           "Label": [1, 0]})
    b = dp.adapt(subset, "cicflowmeter-subset")
    assert b.features["flow_duration"].tolist() == pytest.approx([3.4e-05, 0.5])  # already seconds
    assert "seconds" in b.notes["flow_duration"]


def test_cic_feature_subset_with_binary_labels(tmp_path):
    text = ("Protocol,Flow Duration,Flow IAT Max,Bwd Pkts/s,Pkt Len Std,Pkt Len Var,Bwd IAT Tot,Flow Pkts/s,Label\n"
            "1,3.4e-05,1.6e-05,58823.5,0.0,0.0,0.0,147058.8,1\n"
            "6,0.25,0.1,8.0,12.0,144.0,0.2,20.0,0\n"
            "17,0.002,0.001,0.0,0.0,0.0,0.0,1500.0,1\n")
    p = _profile(tmp_path, "ddosdn_binary.csv", text)
    assert p["family"] == "cicflowmeter-subset" and p["compatible"]
    assert p["class_counts"] == {"DDoS": 2, "BENIGN": 1}
    assert p["protocol_values"] == {"1": 1, "6": 1, "17": 1}
    assert p["availability"]["is_icmp"] == "native" and p["availability"]["fwd_packets"] == "unavailable"
    assert p["n_usable_features"] >= 8


def test_window_aggregated_flooding_layout(tmp_path):
    cols = ("Avg_syn_flag,Avg_urg_flag,Avg_fin_flag,Avg_ack_flag,Avg_psh_flag,Avg_rst_flag,Avg_DNS_pkt,Avg_TCP_pkt,"
            "Avg_UDP_pkt,Avg_ICMP_pkt,Duration_window_flow,Avg_delta_time,Min_delta_time,Max_delta_time,"
            "StDev_delta_time,Avg_pkts_lenght,Min_pkts_lenght,Max_pkts_lenght,StDev_pkts_lenght,"
            "Avg_small_payload_pkt,Avg_payload,Min_payload,Max_payload,StDev_payload,Avg_DNS_over_TCP,Label\n")
    rows = ("0.0,0.0,0.0,0.8,0.2,0.0,0.0,1.0,0.0,0.0,0.002848,0.0002848,7.5e-05,0.000914,0.0003,1182.4,96,1454,"
            "572.5,0.2,1116.4,30,1388,572.5,0.0,Normal\n"
            "0.9,0.0,0.0,0.1,0.0,0.0,0.0,1.0,0.0,0.0,0.01,0.001,0.0005,0.002,0.0004,60,60,60,0,1.0,0,0,0,0,0.0,"
            "SYN Flooding\n"
            "0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,1.0,0.0,0.004,0.0004,0.0001,0.001,0.0002,1000,1000,1000,0,0.0,972,"
            "972,972,0,0.0,UDP Flooding\n")
    p = _profile(tmp_path, "Flooding_Based.csv", "﻿" + cols + rows)   # BOM as in the real file
    assert p["family"] == "window-aggregate" and p["compatible"]
    assert p["class_counts"] == {"BENIGN": 1, "DDoS": 2}
    assert p["unmapped_labels"] == {}
    assert p["protocol_values"] == {"6": 2, "17": 1}
    assert p["availability"]["flow_duration"] == "approximate"
    assert p["availability"]["fwd_packets"] == "unavailable"
    a = dp.adapt(pd.read_csv(tmp_path / "raw" / "Flooding_Based.csv", encoding="utf-8-sig"), "window-aggregate")
    assert a.features["syn_count"].tolist() == [0.0, 1.0, 0.0]               # share -> presence
    assert a.features["flow_packets_per_s"].iloc[0] == pytest.approx(11 / 0.002848)
    assert list(a.labels["attack_family"]) == ["Benign", "SYN flood", "UDP flood"]


def test_wireshark_io_graph_export_is_rejected_with_a_reason(tmp_path):
    p = _profile(tmp_path, "HTTP_40_DDOS.csv", "Interval start;All packets;TCP errors\n0;3;0\n1;1;0\n")
    assert p["family"] == "wireshark-io-graph" and not p["compatible"]
    assert "I/O graph" in p["error"] and "PCAP Analysis" in p["error"]
