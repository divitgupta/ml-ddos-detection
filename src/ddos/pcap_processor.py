"""Recorded traffic: validate a .pcap/.pcapng file, turn it into scored flow windows.

Pipeline (same as live capture, only the input differs):

    file -> validate (extension, size, magic bytes, capinfos packet count)
         -> `tshark -r` with the shared TSHARK_FIELDS (capture.tshark_command)
         -> fixed time windows (default 1 s, by packet timestamp)
         -> feature_extractor.flows_from_packets   (canonical 28 features)
         -> optional score_fn (model predictions)
         -> windows.jsonl + job.json under data/uploads/<job id>/

Recorded files usually carry no labels, so results are model PREDICTIONS, never
accuracy against ground truth. Flows are cut at window boundaries (CICFlowMeter
uses a 120 s timeout instead) — documented in docs/features.md.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import pandas as pd

from .capture import parse_tshark_lines, tshark_available, tshark_command
from .feature_extractor import flows_from_packets
from .features import protocol_name

MAX_PCAP_BYTES = 200 * 1024 * 1024
ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}
# First four bytes of each supported format.
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": "pcap",          # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": "pcap",          # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": "pcap",          # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": "pcap",          # big-endian, nanoseconds
    b"\x0a\x0d\x0d\x0a": "pcapng",
}
_MIN_HEADER = {"pcap": 24, "pcapng": 28}
_MAC_CAPINFOS = "/Applications/Wireshark.app/Contents/MacOS/capinfos"
_JOB_ID = re.compile(r"^[0-9a-f]{12}$")

ScoreFn = Callable[[pd.DataFrame], pd.DataFrame]


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

@dataclass
class Validation:
    ok: bool
    format: str | None = None
    size: int = 0
    packets: int | None = None      # from capinfos; None if capinfos is unavailable
    error: str | None = None


def capinfos_path() -> str | None:
    found = shutil.which("capinfos")
    if found:
        return found
    return _MAC_CAPINFOS if os.path.exists(_MAC_CAPINFOS) else None


def count_packets(path: Path) -> int | None:
    """Packet count via `capinfos -c` (machine-readable). None if unknown."""
    exe = capinfos_path()
    if exe is None:
        return None
    try:
        proc = subprocess.run([exe, "-c", "-M", "-T", "-m", "-r", str(path)],
                              capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in reversed(proc.stdout.strip().splitlines()):
        tail = line.rsplit(",", 1)[-1].strip()
        if tail.isdigit():
            return int(tail)
    return None


def validate_capture(path: str | Path) -> Validation:
    """Check a capture before processing. Never raises for a bad file."""
    p = Path(path)
    if p.suffix.lower() not in ALLOWED_EXTENSIONS:
        return Validation(False, error=f"Unsupported file type '{p.suffix}'. Upload a .pcap or .pcapng file.")
    if not p.is_file():
        return Validation(False, error="File not found.")
    size = p.stat().st_size
    if size == 0:
        return Validation(False, size=0, error="The file is empty.")
    if size > MAX_PCAP_BYTES:
        return Validation(False, size=size,
                          error=f"File is {size / 1e6:.0f} MB; the limit is {MAX_PCAP_BYTES // 2**20} MB.")
    with open(p, "rb") as f:
        head = f.read(4)
    fmt = _MAGIC.get(head)
    if fmt is None:
        return Validation(False, size=size,
                          error="Not a pcap or pcapng file (the header is not recognised).")
    if size < _MIN_HEADER[fmt]:
        return Validation(False, format=fmt, size=size, error="The capture header is incomplete.")
    return Validation(True, format=fmt, size=size, packets=count_packets(p))


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------

@dataclass
class PcapJob:
    id: str
    filename: str
    path: str
    window_seconds: float = 1.0
    model: str | None = None          # model id used to score the flows
    status: str = "queued"            # queued | processing | done | error
    error: str | None = None
    warning: str | None = None
    format: str | None = None
    size: int = 0
    packets_total: int | None = None  # from capinfos
    packets_done: int = 0
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    finished: str | None = None
    summary: dict = field(default_factory=dict)
    windows: list = field(default_factory=list, repr=False)

    @property
    def progress(self) -> float:
        if self.status == "done":
            return 1.0
        if not self.packets_total:
            return 0.0
        return min(self.packets_done / self.packets_total, 1.0)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("windows")
        d.pop("path")
        d["progress"] = round(self.progress, 4)
        d["window_count"] = len(self.windows)
        return d


def process_capture(job: PcapJob, score_fn: ScoreFn | None = None,
                    out_dir: Path | None = None) -> PcapJob:
    """Validate and process one capture file in the calling thread."""
    v = validate_capture(job.path)
    job.format, job.size, job.packets_total = v.format, v.size, v.packets
    if not v.ok:
        job.status, job.error = "error", v.error
        return _finish(job, out_dir)
    if not tshark_available():
        job.status, job.error = "error", "TShark is not installed on this server."
        return _finish(job, out_dir)

    job.status = "processing"
    _save(job, out_dir)
    w = float(job.window_seconds)
    windows_file = open(out_dir / "windows.jsonl", "w") if out_dir else None
    buckets: dict[int, list[dict]] = defaultdict(list)
    t0: float | None = None

    def flush(idx: int) -> None:
        rows = buckets.pop(idx)
        batch = flows_from_packets(rows, w)
        flows = batch.flows
        if score_fn is not None and len(flows):
            flows = score_fn(flows)
        window = {
            "index": idx,
            "start": t0 + idx * w,
            "end": t0 + (idx + 1) * w,
            "packets": len(rows),
            "ip_packets": batch.packets,
            "skipped_short": batch.skipped_short,
            "protocol_packets": {protocol_name(k): v for k, v in batch.protocol_packets.items()},
            "flows": json.loads(flows.to_json(orient="records")) if len(flows) else [],
        }
        job.windows.append(window)
        if windows_file:
            windows_file.write(json.dumps(window) + "\n")

    try:
        with tempfile.TemporaryFile("w+") as err:
            proc = subprocess.Popen(tshark_command(["-r", str(job.path)]),
                                    stdout=subprocess.PIPE, stderr=err, text=True)
            for row in parse_tshark_lines(proc.stdout):
                job.packets_done += 1
                try:
                    ts = float(row["frame.time_epoch"])
                except ValueError:
                    continue
                if t0 is None:
                    t0 = ts
                idx = max(int((ts - t0) // w), 0)
                buckets[idx].append(row)
                # Captures are time-ordered; allow one window of reordering.
                for old in sorted(k for k in buckets if k < idx - 1):
                    flush(old)
            rc = proc.wait()
            err.seek(0)
            message = _first_error_line(err.read())
        for idx in sorted(buckets):
            flush(idx)
    finally:
        if windows_file:
            windows_file.close()

    if rc != 0 and job.packets_done == 0:
        job.status, job.error = "error", message or f"TShark could not read the file (exit {rc})."
    else:
        job.status = "done"
        if rc != 0:
            job.warning = (f"The file ends early ({message or 'TShark exit ' + str(rc)}). "
                           f"Processed the first {job.packets_done} packets.")
        elif job.packets_done == 0:
            job.warning = "The capture contains no packets."
    job.summary = summarise(job.windows, has_scores=score_fn is not None)
    return _finish(job, out_dir)


def _first_error_line(text: str) -> str | None:
    for line in text.splitlines():
        line = line.strip()
        if line:
            # Drop the absolute server path from TShark's message.
            return re.sub(r'"[^"]*/([^"/]+)"', r'"\1"', line.removeprefix("tshark: "))
    return None


def _finish(job: PcapJob, out_dir: Path | None) -> PcapJob:
    job.finished = datetime.now(timezone.utc).isoformat(timespec="seconds")
    _save(job, out_dir)
    return job


def _save(job: PcapJob, out_dir: Path | None) -> None:
    if out_dir is None:
        return
    d = job.to_dict()
    d["path"] = job.path
    (out_dir / "job.json").write_text(json.dumps(d, indent=2))


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

def summarise(windows: list[dict], has_scores: bool = False, top: int = 10) -> dict:
    """Totals, protocol mix and top talkers over all windows of a capture."""
    proto_packets: Counter = Counter()
    proto_flows: Counter = Counter()
    sent_pk: Counter = Counter()
    sent_by: Counter = Counter()
    recv_pk: Counter = Counter()
    dst_ports: Counter = Counter()
    classes: Counter = Counter()
    attack_types: Counter = Counter()
    services: Counter = Counter()
    flagged: dict[str, dict] = {}
    n_flows = skipped = packets = ip_packets = 0

    for w in windows:
        packets += w["packets"]
        ip_packets += w["ip_packets"]
        skipped += w["skipped_short"]
        proto_packets.update(w["protocol_packets"])
        for f in w["flows"]:
            n_flows += 1
            proto_flows[protocol_name(f["protocol"])] += 1
            sent_pk[f["src_ip"]] += f["fwd_packets"]
            sent_by[f["src_ip"]] += f["fwd_bytes_total"]
            sent_pk[f["dst_ip"]] += f["bwd_packets"]
            sent_by[f["dst_ip"]] += f["bwd_bytes_total"]
            recv_pk[f["dst_ip"]] += f["fwd_packets"]
            recv_pk[f["src_ip"]] += f["bwd_packets"]
            if f.get("service_port"):
                dst_ports[f"{protocol_name(f['protocol'])}/{f['service_port']}"] += 1
            if f.get("service"):
                services[f["service"]] += 1
            if has_scores and "classification" in f:
                classes[f["classification"]] += 1
                if f["classification"] != "BENIGN":
                    if f.get("attack_type"):
                        attack_types[f["attack_type"]] += 1
                    e = flagged.setdefault(f["src_ip"], {"src_ip": f["src_ip"], "flows": 0, "max_risk": 0})
                    e["flows"] += 1
                    e["max_risk"] = max(e["max_risk"], int(f.get("risk_score", 0)))

    start = windows[0]["start"] if windows else None
    end = windows[-1]["end"] if windows else None
    out = {
        "packets": packets,
        "ip_packets": ip_packets,
        "flows": n_flows,
        "skipped_single_packet_flows": skipped,
        "windows": len(windows),
        "start": _iso(start),
        "end": _iso(end),
        "duration_s": round(end - start, 3) if windows else 0.0,
        "protocol_packets": dict(proto_packets),
        "protocol_flows": dict(proto_flows),
        "top_sources": [{"ip": ip, "packets": int(n), "bytes": int(sent_by[ip])}
                        for ip, n in sent_pk.most_common() if n > 0][:top],
        "top_destinations": [{"ip": ip, "packets": int(n)}
                             for ip, n in recv_pk.most_common() if n > 0][:top],
        "top_service_ports": [{"port": p, "flows": n} for p, n in dst_ports.most_common(top)],
        "services": dict(services.most_common(top)),
        "has_ground_truth": False,     # recorded files carry no labels: predictions only
    }
    if has_scores:
        out["classifications"] = dict(classes)
        out["attack_types"] = dict(attack_types.most_common())
        out["flagged_sources"] = sorted(flagged.values(), key=lambda e: (-e["max_risk"], -e["flows"]))[:top]
    return out


def _iso(ts: float | None) -> str | None:
    return None if ts is None else datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Job manager (one per web process)
# ---------------------------------------------------------------------------

class PcapJobManager:
    """Keeps upload jobs in memory and on disk under `root/<job id>/`."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._jobs: dict[str, PcapJob] = {}
        self._lock = threading.Lock()

    def create(self, filename: str, window_seconds: float = 1.0) -> tuple[PcapJob, Path]:
        """Register a job; returns it and the path the upload must be saved to."""
        job_id = uuid.uuid4().hex[:12]
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name)[:120] or "capture.pcap"
        folder = self.root / job_id
        folder.mkdir()
        target = folder / safe
        job = PcapJob(id=job_id, filename=safe, path=str(target), window_seconds=window_seconds)
        with self._lock:
            self._jobs[job_id] = job
        return job, target

    def start(self, job: PcapJob, score_fn: ScoreFn | None = None, background: bool = True):
        folder = self.root / job.id

        def run():
            try:
                process_capture(job, score_fn, folder)
            except Exception as e:  # keep the error visible to the UI
                job.status, job.error = "error", f"Processing failed: {e}"
                _finish(job, folder)

        if not background:
            run()
            return None
        t = threading.Thread(target=run, name=f"pcap-{job.id}", daemon=True)
        t.start()
        return t

    def get(self, job_id: str) -> PcapJob | None:
        if not _JOB_ID.match(job_id or ""):
            return None
        with self._lock:
            job = self._jobs.get(job_id)
        if job is not None:
            return job
        meta = self.root / job_id / "job.json"
        if not meta.exists():
            return None
        d = json.loads(meta.read_text())
        job = PcapJob(**{k: d[k] for k in PcapJob.__dataclass_fields__ if k in d and k != "windows"})
        wf = self.root / job_id / "windows.jsonl"
        if wf.exists():
            job.windows = [json.loads(line) for line in wf.read_text().splitlines() if line.strip()]
        with self._lock:
            self._jobs[job_id] = job
        return job

    def list(self, limit: int = 20) -> list[dict]:
        ids = sorted((p.name for p in self.root.iterdir() if _JOB_ID.match(p.name)),
                     key=lambda i: (self.root / i).stat().st_mtime, reverse=True)
        jobs = [self.get(i) for i in ids[:limit]]
        return [j.to_dict() for j in jobs if j is not None]

    def windows(self, job_id: str, start: int = 0, limit: int = 50) -> list[dict]:
        job = self.get(job_id)
        if job is None:
            return []
        return job.windows[max(start, 0): max(start, 0) + max(limit, 0)]


def wait_for(job: PcapJob, timeout: float = 60.0) -> PcapJob:
    """Block until a background job finishes (used by tests and scripts)."""
    end = time.time() + timeout
    while job.status in ("queued", "processing") and time.time() < end:
        time.sleep(0.05)
    return job
