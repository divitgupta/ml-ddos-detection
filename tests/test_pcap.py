"""PCAP / PCAPNG ingestion: validation, windows, flows, summary, job persistence."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from pcap_utils import demo_packets, write_pcap, write_pcapng  # noqa: E402

from ddos.capture import tshark_available  # noqa: E402
from ddos.pcap_processor import (  # noqa: E402
    PcapJob,
    PcapJobManager,
    process_capture,
    validate_capture,
    wait_for,
)

needs_tshark = pytest.mark.skipif(not tshark_available(), reason="TShark not installed")


def _run(path, score_fn=None, out_dir=None):
    job = PcapJob(id="0" * 12, filename=Path(path).name, path=str(path), window_seconds=5.0)
    return process_capture(job, score_fn, out_dir)


@pytest.fixture
def pcap(tmp_path):
    p = tmp_path / "demo.pcap"
    write_pcap(p, demo_packets())
    return p


# ---------------------------------------------------------------- validation

def test_empty_file_rejected(tmp_path):
    p = tmp_path / "empty.pcap"
    p.write_bytes(b"")
    v = validate_capture(p)
    assert not v.ok and "empty" in v.error


def test_corrupt_file_rejected(tmp_path):
    p = tmp_path / "corrupt.pcap"
    p.write_bytes(b"definitely not a capture file " * 20)
    v = validate_capture(p)
    assert not v.ok and "not recognised" in v.error


def test_wrong_extension_rejected(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 40)
    v = validate_capture(p)
    assert not v.ok and "Unsupported" in v.error


def test_incomplete_header_rejected(tmp_path):
    p = tmp_path / "short.pcap"
    p.write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00")
    v = validate_capture(p)
    assert not v.ok and "incomplete" in v.error


@needs_tshark
def test_valid_pcap_validates_with_packet_count(pcap):
    v = validate_capture(pcap)
    assert v.ok and v.format == "pcap"
    assert v.packets in (None, 29)   # None only if capinfos is missing


@needs_tshark
def test_corrupt_job_reports_error_not_crash(tmp_path):
    p = tmp_path / "corrupt.pcap"
    p.write_bytes(b"\x00" * 100)
    job = _run(p)
    assert job.status == "error" and job.error


# ---------------------------------------------------------------- processing

@needs_tshark
def test_valid_pcap_produces_windows_and_flows(pcap):
    job = _run(pcap)
    assert job.status == "done" and job.error is None and job.warning is None
    assert job.packets_done == 29
    assert job.progress == 1.0
    # 0-5 s: TCP session + DNS, 5-10 s: ping, 10-15 s: SYN burst
    assert [w["index"] for w in job.windows] == [0, 1, 2]
    assert [len(w["flows"]) for w in job.windows] == [2, 1, 1]
    tcp = next(f for f in job.windows[0]["flows"] if f["protocol"] == 6)
    assert (tcp["fwd_bytes_total"], tcp["bwd_bytes_total"]) == (100, 300)
    assert (tcp["syn_count"], tcp["ack_count"], tcp["fin_count"], tcp["psh_count"]) == (2, 4, 1, 2)
    burst = job.windows[2]["flows"][0]
    assert burst["src_ip"] == "203.0.113.7" and burst["fwd_packets"] == 20 and burst["syn_count"] == 20

    s = job.summary
    assert s["packets"] == 29 and s["ip_packets"] == 29 and s["flows"] == 4 and s["windows"] == 3
    assert s["protocol_packets"] == {"TCP": 25, "UDP": 2, "ICMP": 2}
    assert s["protocol_flows"] == {"TCP": 2, "UDP": 1, "ICMP": 1}
    assert s["top_sources"][0]["ip"] == "203.0.113.7"
    assert s["has_ground_truth"] is False
    assert "classifications" not in s


@needs_tshark
def test_pcapng_gives_same_result_as_pcap(tmp_path, pcap):
    ng = tmp_path / "demo.pcapng"
    write_pcapng(ng, demo_packets())
    a, b = _run(pcap), _run(ng)
    assert b.status == "done" and b.format == "pcapng"
    assert a.summary == b.summary
    assert [w["flows"] for w in a.windows] == [w["flows"] for w in b.windows]


@needs_tshark
def test_truncated_file_is_partial_with_warning(tmp_path, pcap):
    raw = pcap.read_bytes()
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(raw[:-30])
    job = _run(cut)
    assert job.status == "done"
    assert job.packets_done == 28
    assert job.warning and "ends early" in job.warning
    assert "/" not in job.warning.split("(", 1)[1].split(")")[0]   # no server path leaked


@needs_tshark
def test_header_only_file_has_no_packets(tmp_path, pcap):
    hdr = tmp_path / "header.pcap"
    hdr.write_bytes(pcap.read_bytes()[:24])
    job = _run(hdr)
    assert job.status == "done" and job.windows == []
    assert job.warning == "The capture contains no packets."
    assert job.summary["flows"] == 0


@needs_tshark
def test_window_size_controls_number_of_windows(tmp_path, pcap):
    job = PcapJob(id="1" * 12, filename="demo.pcap", path=str(pcap), window_seconds=2.0)
    process_capture(job)
    # packets at 0-0.1 s, 1 s, 6 s and 10 s -> windows 0, 3 and 5
    assert [w["index"] for w in job.windows] == [0, 3, 5]


@needs_tshark
def test_score_fn_predictions_in_summary(pcap):
    def score(df):
        df = df.copy()
        burst = df["syn_count"] >= 10
        df["classification"] = ["DDoS" if b else "BENIGN" for b in burst]
        df["risk_score"] = [95 if b else 5 for b in burst]
        return df

    job = _run(pcap, score_fn=score)
    s = job.summary
    assert s["classifications"] == {"BENIGN": 3, "DDoS": 1}
    assert s["flagged_sources"] == [{"src_ip": "203.0.113.7", "flows": 1, "max_risk": 95}]
    assert s["has_ground_truth"] is False


# ---------------------------------------------------------------- job manager

@needs_tshark
def test_job_manager_runs_persists_and_reloads(tmp_path):
    mgr = PcapJobManager(tmp_path / "uploads")
    job, target = mgr.create("../../evil name.pcap", window_seconds=5.0)
    assert target.parent == tmp_path / "uploads" / job.id     # no path traversal
    assert target.name == "evil_name.pcap"
    write_pcap(target, demo_packets())
    mgr.start(job)
    wait_for(job)
    assert job.status == "done"
    assert (target.parent / "job.json").exists() and (target.parent / "windows.jsonl").exists()

    fresh = PcapJobManager(tmp_path / "uploads")
    again = fresh.get(job.id)
    assert again is not None and again.status == "done"
    assert again.summary == job.summary
    assert len(fresh.windows(job.id, start=1, limit=5)) == 2
    assert fresh.list()[0]["id"] == job.id
    assert "path" not in fresh.list()[0]


def test_job_manager_rejects_bad_ids(tmp_path):
    mgr = PcapJobManager(tmp_path / "uploads")
    assert mgr.get("../etc/passwd") is None
    assert mgr.get("") is None
    assert mgr.windows("nope") == []
