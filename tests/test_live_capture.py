"""Live capture refreshes every second: one long-running TShark process cut into windows."""

import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "webdash"))
sys.path.insert(0, str(ROOT / "tests"))

from ddos.capture import TSHARK_FIELDS, LiveCapture, aggregate_packets  # noqa: E402
from test_features_v2 import PACKETS  # noqa: E402

# Stands in for TShark: prints the first batch of packet lines, waits for a "go"
# file, prints the second batch, then keeps running like a live capture would.
FAKE_TSHARK = """
import sys, time, pathlib
first, second, go = sys.argv[1:4]
print(open(first).read(), end="", flush=True)
while not pathlib.Path(go).exists():
    time.sleep(0.05)
print(open(second).read(), end="", flush=True)
time.sleep(60)
"""


def _lines(rows) -> str:
    return "".join("\t".join(r.get(f, "") for f in TSHARK_FIELDS) + "\n" for r in rows)


def _wait_for_rows(cap: LiveCapture, timeout: float = 10.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        with cap._lock:
            if cap._rows:
                return
        time.sleep(0.05)
    raise AssertionError("no packets arrived from the capture process")


@pytest.fixture
def fake_capture(tmp_path):
    tcp, udp_icmp = PACKETS[:5], PACKETS[5:]
    (tmp_path / "first.tsv").write_text(_lines(tcp))
    (tmp_path / "second.tsv").write_text(_lines(udp_icmp))
    cmd = [sys.executable, "-c", FAKE_TSHARK,
           str(tmp_path / "first.tsv"), str(tmp_path / "second.tsv"), str(tmp_path / "go")]
    cap = LiveCapture("eth0", cmd=cmd)
    yield cap, tmp_path / "go"
    cap.stop()


def test_each_window_holds_only_the_packets_since_the_previous_one(fake_capture):
    cap, go = fake_capture
    _wait_for_rows(cap)
    w1 = cap.take_window()
    assert w1.attrs["packets"] == 5 and list(w1["protocol"]) == [6]
    assert 0 < w1.attrs["window_seconds"] < 15
    go.touch()
    _wait_for_rows(cap)
    w2 = cap.take_window()
    assert w2.attrs["packets"] == len(PACKETS) - 5 and sorted(w2["protocol"]) == [1, 17]   # + 1 lone packet, not scored
    w3 = cap.take_window()                          # nothing new: an empty window, not an error
    assert len(w3) == 0 and w3.attrs["packets"] == 0
    assert cap.alive()                              # one process the whole time
    full = aggregate_packets(PACKETS, 1.0)
    assert len(w1) + len(w2) == len(full)


def test_a_capture_that_fails_reports_tsharks_reason(tmp_path):
    cmd = [sys.executable, "-c",
           "import sys; print(\"tshark: You don't have permission to capture on that device\", file=sys.stderr);"
           " sys.exit(2)"]
    cap = LiveCapture("eth0", cmd=cmd)
    cap.proc.wait(timeout=10)
    time.sleep(0.2)                                 # let the stderr reader finish
    with pytest.raises(RuntimeError, match="permission to capture"):
        cap.take_window()
    assert not cap.stopped                          # a crash, not a deliberate stop


def test_an_unread_capture_stops_itself(fake_capture):
    cap, _ = fake_capture
    cap.idle_stop_s = 0.3
    end = time.time() + 10
    while cap.alive() and time.time() < end:
        time.sleep(0.1)
    assert not cap.alive() and cap.stopped


# --- the dashboard side ------------------------------------------------------

class FakeLiveCapture:
    """What webdash/app.py sees: a capture whose windows we choose."""
    max_age_s = 600.0
    started: list = []
    windows: list = []

    def __init__(self, interface, exclude_ports=()):
        self.interface = interface
        self.exclude_ports = exclude_ports
        self.stopped = False
        FakeLiveCapture.started.append(self)

    def alive(self):
        return not self.stopped

    def age(self):
        return 0.0

    def take_window(self):
        rows = FakeLiveCapture.windows.pop(0) if FakeLiveCapture.windows else []
        df = aggregate_packets(rows, 1.0)
        df.attrs["window_seconds"] = 1.0
        return df

    def stop(self):
        self.stopped = True


ARTIFACTS = ROOT / "artifacts"
needs_models = pytest.mark.skipif(
    not (ARTIFACTS / "models" / "registry.json").exists() or not (ARTIFACTS / "holdout_flows.joblib").exists(),
    reason="trained registry / hold-out pool not present (run make train-all)")


@needs_models
def test_dashboard_reuses_one_capture_and_treats_a_quiet_second_as_normal(monkeypatch, tmp_path):
    import app as webapp
    from ddos.mitigation import MitigationController

    monkeypatch.setattr(webapp, "LiveCapture", FakeLiveCapture)
    monkeypatch.setattr(webapp, "tshark_available", lambda: True)
    monkeypatch.setattr(webapp, "LIVE_WINDOW_SECONDS", 0.0)
    monkeypatch.setitem(webapp._res, "mitigation", MitigationController(tmp_path / "mit.jsonl"))
    FakeLiveCapture.started.clear()
    FakeLiveCapture.windows[:] = [PACKETS, []]
    c = webapp.app.test_client()
    c.post("/api/reset")
    body = {"model": "XGBoost", "environment": "banking", "source": "live", "interface": "eth0"}

    r1 = c.post("/api/step", json=body).get_json()
    assert "error" not in r1, r1
    assert r1["window"]["captured_packets"] == len(PACKETS) and r1["summary"]["total"] == 3
    assert r1["window"]["window_seconds"] == 1.0
    # the dashboard's own HTTP port is never captured (each page refresh would be a flow)
    assert FakeLiveCapture.started[0].exclude_ports == (webapp.DASHBOARD_PORT,)
    assert r1["window"]["excluded_ports"] == [webapp.DASHBOARD_PORT]

    r2 = c.post("/api/step", json=body).get_json()           # a quiet second
    assert "error" not in r2, r2
    assert r2["summary"]["total"] == 0 and r2["window"]["captured_packets"] == 0
    assert r2["model"]["label"] == "XGBoost"                     # the model pill still names the model
    assert len(FakeLiveCapture.started) == 1                  # TShark started once, not per window

    c.post("/api/step", json={**body, "source": "synthetic"})  # leaving Live stops the capture
    assert FakeLiveCapture.started[0].stopped
    c.post("/api/step", json=body)
    assert len(FakeLiveCapture.started) == 2
    c.post("/api/reset")                                      # so does Reset
    assert FakeLiveCapture.started[1].stopped


def test_the_dashboard_port_is_left_out_of_live_captures():
    from ddos.capture import live_capture_filter

    assert live_capture_filter() == "ip or ip6"
    assert live_capture_filter("ip or ip6", (8501,)) == "(ip or ip6) and not (tcp port 8501)"
    assert live_capture_filter("ip", (8501, 9000)) == "(ip) and not (tcp port 8501 or tcp port 9000)"
    cap = LiveCapture("lo", cmd=[sys.executable, "-c", "pass"], exclude_ports=(8501,))
    try:
        assert cap.bpf_filter == "(ip or ip6) and not (tcp port 8501)"
    finally:
        cap.stop()

