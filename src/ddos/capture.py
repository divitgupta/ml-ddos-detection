"""Traffic capture: turn live packets (via TShark) into flow-level features.

TShark emits per-packet fields; feature_extractor.flows_from_packets groups them
into bi-directional flows and computes the canonical 28 features (plus the legacy
14 for the v1 models). The same reader is used for PCAP files, so live, recorded
and dataset flows all share one schema.

If TShark is unavailable (e.g. on a dev laptop without capture rights), use
`simulate_window()` to emit flows for the demo instead.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pandas as pd

from .feature_extractor import flows_from_packets
from .features import FEATURE_COLUMNS, LABEL_COLUMN

# TShark fields pulled per packet. Lengths give payload bytes (headers excluded),
# ports identify the flow and the service, flags feed the TCP flag counts.
TSHARK_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ip.len",
    "ip.hdr_len",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.nxt",
    "ipv6.plen",
    "frame.len",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.len",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.fin",
    "tcp.flags.reset",
    "tcp.flags.push",
]


_MAC_TSHARK = "/Applications/Wireshark.app/Contents/MacOS/tshark"


def tshark_path() -> str | None:
    found = shutil.which("tshark")
    if found:
        return found
    return _MAC_TSHARK if os.path.exists(_MAC_TSHARK) else None


def tshark_available() -> bool:
    return tshark_path() is not None


def default_interface() -> str:
    """The interface that carries the default route: en0 on a Mac, eth0 in a Codespace."""
    probes = (["ip", "route", "show", "default"], ["route", "-n", "get", "default"])
    for cmd in probes:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        words = out.split()
        if "dev" in words and words.index("dev") + 1 < len(words):            # Linux: "... dev eth0 ..."
            return words[words.index("dev") + 1]
        if "interface:" in words and words.index("interface:") + 1 < len(words):  # macOS: "interface: en0"
            return words[words.index("interface:") + 1]
    return "en0" if os.uname().sysname == "Darwin" else "eth0"


def tshark_command(source_args: list[str]) -> list[str]:
    """Build a TShark command that prints TSHARK_FIELDS, tab-separated.

    `source_args` selects the input: ["-i", "en0", "-a", "duration:5"] for live
    capture or ["-r", "file.pcap"] for a recording. occurrence=f keeps only the
    first value of a repeated field (e.g. the outer IP header of an ICMP error),
    so every line has exactly one value per field.
    """
    tshark = tshark_path()
    if tshark is None:
        raise RuntimeError("TShark not found; install Wireshark/tshark.")
    cmd = [tshark, *source_args, "-T", "fields",
           "-E", "separator=/t", "-E", "occurrence=f", "-E", "header=n"]
    for fld in TSHARK_FIELDS:
        cmd += ["-e", fld]
    return cmd


def parse_tshark_lines(lines):
    """Yield one dict per TShark output line; malformed lines are skipped."""
    n = len(TSHARK_FIELDS)
    for line in lines:
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) == n:
            yield dict(zip(TSHARK_FIELDS, parts))


def aggregate_packets(rows: list[dict], window_seconds: float) -> pd.DataFrame:
    """Aggregate parsed packet rows into a flow-feature dataframe.

    Columns: src_ip, dst_ip, src_port, dst_port, protocol, the 28 canonical
    features and the legacy features. df.attrs carries the packet count and how
    many single-packet flows were left out.
    """
    batch = flows_from_packets(rows, window_seconds)
    df = batch.flows
    df.attrs.update(packets=batch.packets, skipped_short=batch.skipped_short,
                    protocol_packets=batch.protocol_packets)
    return df


def capture_window(
    interface: str = "eth0",
    window_seconds: float = 5.0,
    bpf_filter: str = "ip or ip6",
) -> pd.DataFrame:
    """Capture one window of traffic with TShark and return flow features.

    Requires TShark and capture privileges. Raises RuntimeError if unavailable.
    """
    cmd = tshark_command(["-i", interface, "-a", f"duration:{window_seconds}", "-f", bpf_filter])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=window_seconds + 15)
    except FileNotFoundError as e:
        raise RuntimeError("TShark not found; install Wireshark/tshark.") from e
    rows = list(parse_tshark_lines(proc.stdout.splitlines()))
    if not rows and proc.returncode != 0:
        # e.g. "You don't have permission to capture on that device" (macOS: install
        # Wireshark's ChmodBPF; Linux: add the user to the wireshark group).
        lines = [ln.strip() for ln in proc.stderr.splitlines() if ln.strip()]
        reason = next((ln for ln in lines if "permission" in ln.lower()), lines[0] if lines else f"exit {proc.returncode}")
        raise RuntimeError(reason.removeprefix("tshark: "))
    return aggregate_packets(rows, window_seconds)


def live_capture_filter(base: str = "ip or ip6", exclude_ports: tuple[int, ...] = ()) -> str:
    """BPF capture filter that leaves out TCP traffic on `exclude_ports`.

    The dashboard excludes its own port: on a loopback interface (lo / lo0) every page
    refresh is itself a short TCP flow to that port (in a Codespace the forwarded
    browser requests arrive over loopback too), so without this the model would be
    scoring the dashboard's own traffic every second.
    """
    ports = [int(p) for p in exclude_ports]
    if not ports:
        return base
    return f"({base}) and not ({' or '.join(f'tcp port {p}' for p in ports)})"


class LiveCapture:
    """One long-running TShark process, cut into windows on demand.

    Starting TShark costs about a second of CPU and ~170 MB, so the dashboard keeps a
    single process running and calls `take_window()` once a second: each call returns
    the flows of the packets that arrived since the previous call. Consecutive windows
    therefore neither overlap nor leave gaps between captures.

    The process stops itself after `idle_stop_s` without a `take_window()` call (the
    dashboard was paused or closed), and the dashboard restarts it every
    `max_age_s` so TShark's per-packet bookkeeping cannot grow without bound.
    """

    max_rows = 200_000          # packets buffered between two windows (a flood is capped, not OOM)
    idle_stop_s = 60.0
    max_age_s = 600.0

    def __init__(self, interface: str, bpf_filter: str = "ip or ip6", cmd: list[str] | None = None,
                 exclude_ports: tuple[int, ...] = ()):
        import threading
        import time

        self.interface = interface
        self.exclude_ports = tuple(exclude_ports)
        self.bpf_filter = live_capture_filter(bpf_filter, self.exclude_ports)
        if cmd is None:
            # -l flushes every packet line, so the pipe delivers packets as they arrive.
            cmd = tshark_command(["-i", interface, "-l", "-f", self.bpf_filter])
        self._time = time.monotonic
        self._lock = threading.Lock()
        self._rows: list[dict] = []
        self._dropped = 0
        self._stderr: list[str] = []
        self.started = self._last_take = self._time()
        self.stopped = False        # True once stop() ran (idle or replaced), not a crash
        try:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                         text=True, bufsize=1)
        except FileNotFoundError as e:
            raise RuntimeError("TShark not found; install Wireshark/tshark.") from e
        for target in (self._pump_stdout, self._pump_stderr, self._watchdog):
            threading.Thread(target=target, daemon=True).start()

    def _pump_stdout(self) -> None:
        for row in parse_tshark_lines(self.proc.stdout):
            with self._lock:
                if len(self._rows) < self.max_rows:
                    self._rows.append(row)
                else:
                    self._dropped += 1

    def _pump_stderr(self) -> None:
        for line in self.proc.stderr:
            line = line.strip()
            if line and len(self._stderr) < 50:
                self._stderr.append(line)

    def _watchdog(self) -> None:
        import time

        while self.alive():
            time.sleep(1.0)
            if self._time() - self._last_take > self.idle_stop_s:
                self.stop()

    def alive(self) -> bool:
        return self.proc.poll() is None

    def age(self) -> float:
        return self._time() - self.started

    def failure_reason(self) -> str:
        """TShark's own explanation, e.g. "You don't have permission to capture on that device"."""
        lines = [ln.removeprefix("tshark: ") for ln in self._stderr if not ln.startswith("Capturing on")]
        reason = next((ln for ln in lines if "permission" in ln.lower()), lines[0] if lines else None)
        return reason or f"TShark stopped (exit {self.proc.poll()})"

    def take_window(self) -> pd.DataFrame:
        """Flows from the packets captured since the previous call (or since start)."""
        now = self._time()
        with self._lock:
            rows, self._rows = self._rows, []
            dropped, self._dropped = self._dropped, 0
            span = max(now - self._last_take, 1e-3)
            self._last_take = now
        if not rows and not self.alive():
            raise RuntimeError(self.failure_reason())
        df = aggregate_packets(rows, span)
        df.attrs.update(window_seconds=round(span, 3), dropped_packets=dropped)
        return df

    def stop(self) -> None:
        self.stopped = True
        if self.alive():
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def simulate_window(
    n_flows: int = 40,
    attack_fraction: float = 0.0,
    random_state: int | None = None,
) -> pd.DataFrame:
    """Emit a window of synthetic flows (for demos without live capture).

    attack_fraction controls how much of the window is attack traffic, so a demo
    can switch from 'normal' to 'surge' by raising it.
    """
    import numpy as np

    from . import synthetic

    rng = np.random.default_rng(random_state)
    n_attack = int(round(n_flows * attack_fraction))
    n_benign = n_flows - n_attack
    df = synthetic.generate(
        n_benign=max(n_benign, 0),
        n_attack=max(n_attack, 0),
        random_state=int(rng.integers(0, 10_000)),
    )
    df = df.head(n_flows).copy()
    # Fake a source IP so mitigation has something to act on.
    df.insert(0, "src_ip", [f"10.0.0.{int(rng.integers(2, 250))}" for _ in range(len(df))])
    return df[["src_ip"] + FEATURE_COLUMNS]


_LIVE_SAMPLE = None


def real_window(
    n_flows: int = 40,
    attack_fraction: float = 0.0,
    random_state: int | None = None,
    processed_dir=None,
):
    """Sample a window of REAL flows from data/processed/live_sample.csv.

    Returns None if the sample file isn't present (so callers fall back to
    simulation). The sample is written by train.py from the training dataset, so
    the flows match the distribution the models were trained on.
    """
    import numpy as np

    from .config import load_config

    global _LIVE_SAMPLE
    if processed_dir is None:
        processed_dir = load_config().paths.data_processed
    path = Path(processed_dir) / "live_sample.csv"
    if not path.exists():
        return None
    if _LIVE_SAMPLE is None:
        _LIVE_SAMPLE = pd.read_csv(path)
    df = _LIVE_SAMPLE
    rng = np.random.default_rng(random_state)

    n_attack = int(round(n_flows * attack_fraction))
    n_benign = n_flows - n_attack
    benign = df[df[LABEL_COLUMN] == 0]
    attack = df[df[LABEL_COLUMN] == 1]
    picks = []
    if n_benign > 0 and len(benign):
        picks.append(benign.sample(n=n_benign, replace=len(benign) < n_benign,
                                   random_state=int(rng.integers(0, 1_000_000))))
    if n_attack > 0 and len(attack):
        picks.append(attack.sample(n=n_attack, replace=len(attack) < n_attack,
                                   random_state=int(rng.integers(0, 1_000_000))))
    if not picks:
        return None
    out = pd.concat(picks, ignore_index=True).sample(frac=1.0).reset_index(drop=True)
    out.insert(0, "src_ip", [f"10.0.0.{int(rng.integers(2, 250))}" for _ in range(len(out))])
    return out[["src_ip"] + FEATURE_COLUMNS]


_GENERATOR = None


def next_window(n_flows: int = 40, attack_fraction: float = 0.0, random_state: int | None = None,
                environment: str = "banking"):
    """A window of flows for callers that only know an attack fraction.

    Uses the profile generator (real hold-out flows, canonical + legacy columns)
    when available; otherwise the legacy live sample, then synthetic flows.
    """
    global _GENERATOR
    from .traffic_profiles import MIXED, default_generator

    if _GENERATOR is None:
        _GENERATOR = default_generator(seed=random_state) or False
    if _GENERATOR:
        n_attack = int(round(n_flows * attack_fraction))
        df, _ = _GENERATOR.window(environment, n_flows - n_attack, MIXED if n_attack else None, n_attack)
        return df
    w = real_window(n_flows, attack_fraction, random_state)
    if w is not None and len(w):
        return w
    return simulate_window(n_flows, attack_fraction, random_state)
