"""Real-capture check: captures -> live-style flows -> per-capture detection and false-alarm rates."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from ddos.capture import tshark_available  # noqa: E402
from ddos.field_eval import captures, evaluate_models, lab_is_attack  # noqa: E402
from ddos.predictor import Prediction  # noqa: E402
from pcap_utils import ACK, RST, SYN, P, write_pcap  # noqa: E402

needs_tshark = pytest.mark.skipif(not tshark_available(), reason="TShark not installed")


def test_lab_addresses_decide_the_label():
    assert lab_is_attack("10.0.0.7", "10.0.0.1")          # SYN / UDP flood attackers 10.0.0.7-9
    assert lab_is_attack("10.0.0.1", "10.0.0.9")          # the victim's replies belong to the attack
    assert lab_is_attack("10.10.81.3", "10.0.0.1")        # spoofed ICMP flood sources
    assert not lab_is_attack("10.0.0.4", "10.0.0.2")      # normal hosts 10.0.0.1-6


class FlagByPort:
    """Stands in for a model: flags flows to port 80 as DDoS."""

    def predict(self, flows, model_id, attack_type=False):
        out = flows.copy()
        out["classification"] = ["DDoS" if p == 80 else "BENIGN" for p in out["dst_port"]]
        return Prediction(out, {})


@needs_tshark
def test_rates_per_capture_and_summary(tmp_path):
    pcaps = tmp_path / "pcaps"
    (pcaps / "lab").mkdir(parents=True)
    lab = []
    for i in range(4):                                   # 4 attack flows: SYN + RST/ACK, like the lab and hping3
        lab += [P(1.0 + i * 0.01, "10.0.0.7", "10.0.0.1", 6, 40000 + i, 80, flags=SYN),
                P(1.002 + i * 0.01, "10.0.0.1", "10.0.0.7", 6, 80, 40000 + i, flags=RST | ACK)]
    lab += [P(1.5, "10.0.0.4", "10.0.0.2", 6, 50000, 443, payload=100, flags=ACK),   # 1 normal flow
            P(1.6, "10.0.0.2", "10.0.0.4", 6, 443, 50000, payload=300, flags=ACK)]
    write_pcap(pcaps / "lab" / "test_syn.pcap", lab)
    write_pcap(pcaps / "benign_control.pcap",
               [P(2.0, "192.0.2.1", "192.0.2.2", 6, 51000, 80, payload=10, flags=ACK),   # flagged: a false alarm
                P(2.1, "192.0.2.2", "192.0.2.1", 6, 80, 51000, payload=10, flags=ACK),
                P(2.2, "192.0.2.1", "192.0.2.3", 17, 53001, 53, payload=30),
                P(2.3, "192.0.2.3", "192.0.2.1", 17, 53, 53001, payload=90)])
    assert [c.key for c in captures(pcaps)] == ["syn", "benign_control"]

    res = evaluate_models(FlagByPort(), ["M"], pcaps, cache_dir=tmp_path / "cache")
    assert res["available"]
    syn = next(c for c in res["captures"] if c["key"] == "syn")
    assert (syn["flows"], syn["attack_flows"]) == (5, 4)
    m = res["models"]["M"]
    assert m["lab"]["syn"] == {"detection_rate": 1.0, "false_alarm_rate": 0.0}
    assert m["benign"]["benign_control"]["false_alarm_rate"] == 0.5
    assert m["summary"]["lab_detection_rate"] == 1.0 and m["summary"]["benign_false_alarm_rate"] == 0.5
    assert list((tmp_path / "cache").glob("*.pkl"))                  # flows cached for the next run
    again = evaluate_models(FlagByPort(), ["M"], pcaps, cache_dir=tmp_path / "cache")
    assert again["models"] == res["models"]


def test_no_captures_is_reported_not_raised(tmp_path):
    res = evaluate_models(FlagByPort(), ["M"], tmp_path / "missing")
    assert res["available"] is False and res["reason"]


def test_every_bundled_capture_is_found():
    keys = {c.key: c.group for c in captures(ROOT / "data" / "pcaps")}
    assert {k for k, g in keys.items() if g == "lab"} == {"syn", "lowrate", "udp", "icmp"}
    assert "benign_control" in keys and sum(g == "benign" for g in keys.values()) == 11
    assert sum(g == "reflection" for g in keys.values()) == 4


def test_flows_frame_has_no_label_leak():
    # The check labels lab flows by address *after* extraction; addresses are never model inputs.
    from ddos.features import FEATURE_COLUMNS_V2
    assert not {"src_ip", "dst_ip", "is_attack"} & set(FEATURE_COLUMNS_V2)
