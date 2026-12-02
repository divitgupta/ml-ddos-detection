"""The datasets and captures shipped in the repository (data/raw, data/pcaps) stay usable.

These checks read the real files, so a dataset added to the repository with an
unmapped label or a column layout the loader cannot read fails here instead of
in a Codespace.
"""

import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ddos import dataset_loader as dl  # noqa: E402
from ddos import dataset_preprocessor as dp  # noqa: E402

RAW = ROOT / "data" / "raw"
PCAPS = ROOT / "data" / "pcaps"
BUNDLED = ["ais_cloud_ddos", "cicddos2019_sample", "cicids2017", "ddos_sdn_2025",
           "flooding_ddos_multiclass", "lab-ddos-captures"]


def test_lab_labels_map_to_ddos_families():
    out = dp.normalize_labels(pd.Series(["DDoS-SYN", "DDoS-SYN-LowRate", "DDoS-UDP", "DDoS-ICMP", "BENIGN"]))
    assert list(out["label_class"]) == ["DDoS", "DDoS", "DDoS", "DDoS", "BENIGN"]
    assert list(out["attack_family"])[:4] == ["SYN flood", "Low-rate SYN flood", "UDP flood", "ICMP flood"]


@pytest.mark.parametrize("name", BUNDLED)
def test_bundled_dataset_is_compatible_with_no_unmapped_labels(name, tmp_path):
    entry = next((e for e in dl.discover(RAW) if e.name == name), None)
    if entry is None:
        pytest.skip(f"{name} is not in data/raw")
    prof = dl.profile(entry, tmp_path, refresh=True)
    assert prof["compatible"], prof.get("error")
    assert not prof["unmapped_labels"]
    assert set(prof["class_counts"]) >= {"BENIGN", "DDoS"}


def test_bundled_pcaps_have_a_capture_header():
    files = sorted(PCAPS.rglob("*.pcap")) if PCAPS.exists() else []
    if not files:
        pytest.skip("no bundled captures")
    magics = {b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a"}
    for f in files:
        assert f.read_bytes()[:4] in magics, f
        assert f.stat().st_size < 95 * 2**20, f"{f} is too close to GitHub's 100 MB file limit"


def test_malware_captures_carry_no_executables():
    """Malware-traffic captures are stored headers-only (editcap -s 128): no PE payloads."""
    files = sorted((PCAPS / "malware").rglob("*.pcap")) if (PCAPS / "malware").exists() else []
    if not files:
        pytest.skip("no malware-traffic captures")
    for f in files:
        data = f.read_bytes()
        assert b"This program cannot be run in DOS mode" not in data, f
        assert data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")
        snaplen = int.from_bytes(data[16:20], "little" if data[:4] == b"\xd4\xc3\xb2\xa1" else "big")
        assert snaplen <= 128, f"{f} keeps full payloads (snaplen {snaplen})"
