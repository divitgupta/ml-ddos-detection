"""The on-EC2 live loop reports a failed capture and keeps running (no crash loop)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ddos import live  # noqa: E402


class _NoDetector:
    def __init__(self, *a, **kw):
        pass

    def assess_batch(self, *a, **kw):  # pragma: no cover - never reached here
        raise AssertionError("nothing should be scored when the capture fails")


def test_capture_failure_is_logged_and_retried(monkeypatch, capsys):
    calls = {"capture": 0, "sleep": 0}

    def failing_capture(interface, window_seconds):
        calls["capture"] += 1
        raise RuntimeError("There is no device named bad0")

    def sleep(_seconds):
        calls["sleep"] += 1
        if calls["sleep"] >= 2:          # stop the endless loop after two retries
            raise KeyboardInterrupt

    monkeypatch.setattr(live, "Detector", _NoDetector)
    monkeypatch.setattr(live, "tshark_available", lambda: True)
    monkeypatch.setattr(live, "capture_window", failing_capture)
    monkeypatch.setattr(live.time, "sleep", sleep)

    live.run(interface="bad0", window=0.01, model="XGBoost", simulate=False)

    out = capsys.readouterr().out
    assert calls["capture"] == 2         # it retried instead of exiting
    assert "capture failed on bad0: There is no device named bad0" in out
    assert "stopped" in out
