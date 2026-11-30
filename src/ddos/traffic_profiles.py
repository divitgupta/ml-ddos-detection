"""Industry profiles and the synthetic traffic generator for the live demo.

One continuous stream: every window holds normal flows addressed to the selected
profile's services, plus — while an attack is running — injected attack flows.

Where flows come from (never invented when real ones exist):
  * normal flows       -> real BENIGN flows from the hold-out set of the active
                          training run (flows the models never trained on),
                          matched to each service's protocol;
  * SYN / UDP floods   -> real hold-out flows of those attack families;
  * HTTP flood         -> real flows when a dataset provides them (CIC-IDS2017),
                          otherwise generated packet by packet;
  * ICMP flood         -> generated packet by packet: no ICMP flows exist in the
                          training data, so it is an UNSEEN attack.

Generated attacks go through feature_extractor.flows_from_packets, exactly like
live capture. Ports, service names and origin are labels for the dashboard and
are never model inputs.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import yaml

from .feature_extractor import FLOW_META_COLUMNS, add_legacy_columns, flows_from_packets
from .features import FEATURE_COLUMNS, FEATURE_COLUMNS_V2, PROTO_ICMP, PROTO_TCP, PROTO_UDP

PROTO_NUM = {"TCP": PROTO_TCP, "UDP": PROTO_UDP, "ICMP": PROTO_ICMP}
ATTACKER_RANGES = ["203.0.113.0/24", "198.51.100.0/24"]     # documentation ranges (RFC 5737)
MIN_REPLAY_ROWS = 20
MIXED = "mixed"


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------

@dataclass
class Profiles:
    profiles: dict
    attacks: dict
    well_known: dict

    @classmethod
    def load(cls, path: Path) -> "Profiles":
        raw = yaml.safe_load(Path(path).read_text())
        p = cls(raw["profiles"], raw["attacks"],
                {proto: {int(k): v for k, v in m.items()} for proto, m in raw.get("well_known_ports", {}).items()})
        p.validate()
        return p

    def validate(self) -> None:
        for pid, prof in self.profiles.items():
            names = {s["name"] for s in prof["services"]}
            total = sum(float(s["share"]) for s in prof["services"])
            if abs(total - 1.0) > 0.01:
                raise ValueError(f"{pid}: service shares add up to {total:.2f}, not 1")
            for s in prof["services"]:
                if s["protocol"] not in ("TCP", "UDP"):
                    raise ValueError(f"{pid}/{s['name']}: protocol must be TCP or UDP")
            for a in prof["attacks"]:
                if a["id"] not in self.attacks:
                    raise ValueError(f"{pid}: unknown attack {a['id']!r}")
                if a["target"] not in names:
                    raise ValueError(f"{pid}: attack target {a['target']!r} is not one of its services")
            ipaddress.ip_network(prof["server_subnet"])
            ipaddress.ip_network(prof["client_subnet"])

    def ids(self) -> list[str]:
        return list(self.profiles)

    def get(self, pid: str) -> dict:
        if pid not in self.profiles:
            raise KeyError(f"Unknown environment {pid!r}; choose from {self.ids()}")
        return self.profiles[pid]

    def server_ip(self, pid: str, service_name: str) -> str:
        prof = self.get(pid)
        net = ipaddress.ip_network(prof["server_subnet"])
        idx = [s["name"] for s in prof["services"]].index(service_name)
        return str(net.network_address + 10 + idx)

    def service_name(self, protocol: int, port: int, pid: str | None = None) -> tuple[str, str]:
        """(service, application) for a flow, from the profile first, then well-known ports."""
        proto = {PROTO_TCP: "TCP", PROTO_UDP: "UDP", PROTO_ICMP: "ICMP"}.get(int(protocol))
        if proto == "ICMP":
            return "ICMP", "ICMP"
        if pid and pid in self.profiles:
            for s in self.profiles[pid]["services"]:
                if s["protocol"] == proto and int(s["port"]) == int(port):
                    return s["name"], s["app"]
        if proto and int(port) in self.well_known.get(proto, {}):
            app = self.well_known[proto][int(port)]
            return app, app
        return (f"Other {proto}" if proto else "Other", "—")

    def public(self) -> dict:
        """Profiles for the API (services and attack list)."""
        return {pid: {"id": pid, "name": p["name"], "short": p.get("short", pid), "objective": p["objective"],
                      "services": p["services"], "attacks": p["attacks"]}
                for pid, p in self.profiles.items()}


# ---------------------------------------------------------------------------
# Flow pool
# ---------------------------------------------------------------------------

@dataclass
class FlowPool:
    frame: pd.DataFrame          # FEATURE_COLUMNS_V2 + label_class / attack_family / ...
    source: str
    holdout: bool                # True = flows the active models never trained on

    @classmethod
    def from_artifacts(cls, artifacts_dir: Path) -> "FlowPool | None":
        path = Path(artifacts_dir) / "holdout_flows.joblib"
        if not path.exists():
            return None
        d = joblib.load(path)
        frame = d["frame"].reindex(columns=FEATURE_COLUMNS_V2 + [c for c in d["frame"].columns
                                                               if c not in FEATURE_COLUMNS_V2])
        datasets = ", ".join(sorted(frame["__dataset"].unique())) if "__dataset" in frame else "dataset"
        return cls(frame, f"hold-out flows of training run {d['run_id']} ({datasets})", True)

    @classmethod
    def from_raw(cls, raw_dir: Path, cache_dir: Path | None = None, dataset_id: str = "cicddos2019-sample",
                 max_rows: int = 20_000) -> "FlowPool | None":
        from . import dataset_loader as dl

        entry = dl.get_entry(raw_dir, dataset_id)
        if entry is None:
            return None
        a, _ = dl.load_profiled(entry, cache_dir, max_rows=max_rows, min_rows_per_label=200)
        frame = pd.concat([a.features, a.labels], axis=1)
        return cls(frame, f"{entry.name} (no hold-out saved yet: may include training flows)", False)

    def _protocol(self) -> pd.Series:
        f = self.frame
        return pd.Series(np.select([f["is_tcp"] == 1, f["is_udp"] == 1, f["is_icmp"] == 1],
                                   [PROTO_TCP, PROTO_UDP, PROTO_ICMP], 0), index=f.index)

    def benign(self, protocol: int | None = None) -> pd.DataFrame:
        f = self.frame[self.frame["label_class"] == "BENIGN"]
        if protocol is not None:
            g = f[self._protocol().loc[f.index] == protocol]
            return g if len(g) else f
        return f

    def attacks(self, families: list[str] | None, protocol: int | None = None) -> pd.DataFrame:
        f = self.frame[self.frame["label_class"] != "BENIGN"]
        if families is not None:
            f = f[f["attack_family"].isin(families)]
        if protocol is not None:
            f = f[self._protocol().loc[f.index] == protocol]
        return f


# ---------------------------------------------------------------------------
# Generated (unseen) attacks, built packet by packet
# ---------------------------------------------------------------------------

def _pkt(ts, src, dst, proto, sport=0, dport=0, payload=0, syn=0, ack=0, fin=0, psh=0) -> dict:
    row = {"frame.time_epoch": f"{ts:.6f}", "ip.src": src, "ip.dst": dst, "ip.proto": str(proto),
           "ip.hdr_len": "20", "tcp.flags.syn": str(syn), "tcp.flags.ack": str(ack),
           "tcp.flags.fin": str(fin), "tcp.flags.reset": "0", "tcp.flags.push": str(psh)}
    if proto == PROTO_TCP:
        row.update({"tcp.srcport": str(sport), "tcp.dstport": str(dport), "tcp.len": str(payload)})
    elif proto == PROTO_UDP:
        row.update({"udp.srcport": str(sport), "udp.dstport": str(dport), "udp.length": str(payload + 8)})
    else:
        row["ip.len"] = str(20 + 8 + payload)
    return row


def icmp_flood_packets(attackers: list[str], target: str, rng, t0: float) -> list[dict]:
    """One echo-request stream per attacker: 20-200 packets, ~2 ms apart."""
    rows = []
    for src in attackers:
        k = int(rng.integers(20, 200))
        size = int(rng.choice([56, 120, 512, 1024, 1472]))
        times = t0 + rng.random() * 0.5 + np.cumsum(rng.exponential(0.002, k))
        answered = rng.random() < 0.3
        for t in times:
            rows.append(_pkt(t, src, target, PROTO_ICMP, payload=size))
            if answered:
                rows.append(_pkt(t + 0.0003, target, src, PROTO_ICMP, payload=size))
    return rows


def http_flood_packets(attackers: list[str], target: str, port: int, rng, t0: float) -> list[dict]:
    """One complete HTTP connection per attacker port, firing 1-4 requests."""
    rows = []
    for i, src in enumerate(attackers):
        sport = 40000 + i
        t = t0 + rng.random() * 0.5
        step = lambda: float(rng.exponential(0.0008)) + 0.0001  # noqa: E731
        rows.append(_pkt(t, src, target, PROTO_TCP, sport, port, syn=1)); t += step()
        rows.append(_pkt(t, target, src, PROTO_TCP, port, sport, syn=1, ack=1)); t += step()
        rows.append(_pkt(t, src, target, PROTO_TCP, sport, port, ack=1)); t += step()
        for _ in range(int(rng.integers(1, 5))):
            rows.append(_pkt(t, src, target, PROTO_TCP, sport, port, int(rng.integers(180, 420)), ack=1, psh=1))
            t += step()
            rows.append(_pkt(t, target, src, PROTO_TCP, port, sport, int(rng.integers(400, 1400)), ack=1, psh=1))
            t += step()
        rows.append(_pkt(t, src, target, PROTO_TCP, sport, port, fin=1, ack=1)); t += step()
        rows.append(_pkt(t, target, src, PROTO_TCP, port, sport, fin=1, ack=1))
    return rows


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------

@dataclass
class WindowInfo:
    environment: str
    scenario: str | None
    injected: int
    trained: bool | None
    source: str | None
    normal_source: str
    notes: list[str] = field(default_factory=list)


class TrafficGenerator:
    def __init__(self, profiles: Profiles, pool: FlowPool, seed: int | None = None):
        self.profiles, self.pool = profiles, pool
        self.rng = np.random.default_rng(seed)

    # ---- scenarios ------------------------------------------------------------
    def scenario_status(self, attack_id: str) -> dict:
        a = self.profiles.attacks[attack_id]
        proto = PROTO_NUM[a["protocol"]]
        rows = self.pool.attacks(a["families"], proto) if a["families"] else self.pool.frame.iloc[0:0]
        trained = len(rows) >= MIN_REPLAY_ROWS
        return {"id": attack_id, "label": a["label"], "protocol": a["protocol"],
                "description": a["description"], "trained": trained,
                "source": (f"replays {len(rows):,} real hold-out flows ({', '.join(a['families'])})"
                           if trained else "generated packet by packet — not in the training data (unseen attack)")}

    def scenarios(self, pid: str) -> list[dict]:
        return [{**self.scenario_status(a["id"]), "target": a["target"]} for a in self.profiles.get(pid)["attacks"]]

    # ---- windows --------------------------------------------------------------
    def window(self, pid: str, n_benign: int, attack: str | None = None, n_attack: int = 0,
               t0: float = 1.7e9) -> tuple[pd.DataFrame, WindowInfo]:
        prof = self.profiles.get(pid)
        rng = self.rng
        parts = [self._normal(pid, prof, n_benign, rng)] if n_benign > 0 else []
        info = WindowInfo(pid, None, 0, None, None, self.pool.source)
        if attack and n_attack > 0:
            df, info.trained, info.source = self._attack(pid, prof, attack, n_attack, rng, t0)
            info.scenario, info.injected = attack, len(df)
            parts.append(df)
        if not parts:
            return pd.DataFrame(columns=FLOW_META_COLUMNS + FEATURE_COLUMNS_V2), info
        out = pd.concat(parts, ignore_index=True)
        out = out.sample(frac=1.0, random_state=int(rng.integers(0, 2**31 - 1))).reset_index(drop=True)
        return out, info

    def _normal(self, pid: str, prof: dict, n: int, rng) -> pd.DataFrame:
        services = prof["services"]
        shares = np.array([float(s["share"]) for s in services])
        picks = rng.choice(len(services), size=n, p=shares / shares.sum())
        clients = ipaddress.ip_network(prof["client_subnet"])
        rows = []
        for idx in picks:
            s = services[idx]
            proto = PROTO_NUM[s["protocol"]]
            pool = self.pool.benign(proto)
            row = pool.iloc[int(rng.integers(0, len(pool)))]
            rows.append(self._meta_row(
                row, src=str(clients.network_address + int(rng.integers(2, min(clients.num_addresses - 2, 60000)))),
                dst=self.profiles.server_ip(pid, s["name"]), sport=int(rng.integers(49152, 65535)),
                dport=int(s["port"]), proto=proto, service=s["name"], app=s["app"],
                origin="synthetic-normal", scenario="", unseen=False))
        return add_legacy_columns(pd.DataFrame(rows))

    def _attack(self, pid, prof, attack_id, n, rng, t0):
        if attack_id == MIXED:
            pool = self.pool.attacks(None)
            rows = [self._meta_row(pool.iloc[int(i)], src=_attacker_ip(rng), dst="10.0.0.10",
                                   sport=int(rng.integers(1024, 65535)), dport=0, proto=None,
                                   service="Mixed attack", app="—", origin="injected-attack",
                                   scenario=MIXED, unseen=False)
                    for i in rng.integers(0, len(pool), size=n)]
            return add_legacy_columns(pd.DataFrame(rows)), True, "real hold-out attack flows (all families)"

        target_name = next(a["target"] for a in prof["attacks"] if a["id"] == attack_id)
        target = next(s for s in prof["services"] if s["name"] == target_name)
        target_ip = self.profiles.server_ip(pid, target_name)
        status = self.scenario_status(attack_id)
        a = self.profiles.attacks[attack_id]
        proto = PROTO_NUM[a["protocol"]]
        botnet = _botnet(rng, n)

        if status["trained"]:
            pool = self.pool.attacks(a["families"], proto)
            rows = []
            for i, ridx in enumerate(rng.integers(0, len(pool), size=n)):
                rows.append(self._meta_row(
                    pool.iloc[int(ridx)], src=botnet[i % len(botnet)], dst=target_ip,
                    sport=int(rng.integers(1024, 65535)), dport=int(target["port"]), proto=proto,
                    service=target_name, app=target["app"], origin="injected-attack",
                    scenario=attack_id, unseen=False))
            return add_legacy_columns(pd.DataFrame(rows)), True, status["source"]

        # Unseen attack: build packets, extract features exactly like live capture.
        attackers = _distinct_attackers(n)
        if attack_id == "icmp_flood":
            packets = icmp_flood_packets(attackers, target_ip, rng, t0)
        elif attack_id == "http_flood":
            port = int(target["port"]) if target["protocol"] == "TCP" else 80
            packets = http_flood_packets(attackers, target_ip, port, rng, t0)
        else:
            raise ValueError(f"No generator for unseen attack {attack_id!r}")
        df = flows_from_packets(packets, window_seconds=5.0).flows
        svc_port = int(target["port"]) if proto != PROTO_ICMP else 0
        df["service"] = target_name if proto != PROTO_ICMP else f"{target_name} (ICMP)"
        df["app"] = target["app"] if proto != PROTO_ICMP else "ICMP"
        df["service_port"] = svc_port
        df["origin"], df["scenario"], df["unseen"] = "injected-attack", attack_id, True
        return df, False, status["source"]

    @staticmethod
    def _meta_row(row: pd.Series, *, src, dst, sport, dport, proto, service, app, origin, scenario, unseen) -> dict:
        feats = {c: row[c] for c in FEATURE_COLUMNS_V2}
        if proto is None:
            proto = PROTO_TCP if row["is_tcp"] == 1 else PROTO_UDP if row["is_udp"] == 1 else (
                PROTO_ICMP if row["is_icmp"] == 1 else 0)
        if proto == PROTO_ICMP or proto == 0:
            sport = dport = 0
        return {"src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport, "protocol": proto,
                "service_port": dport, "service": service, "app": app, "origin": origin,
                "scenario": scenario, "unseen": unseen, **feats}


def _attacker_ip(rng) -> str:
    net = ipaddress.ip_network(ATTACKER_RANGES[int(rng.integers(0, len(ATTACKER_RANGES)))])
    return str(net.network_address + int(rng.integers(2, 255)))


def _botnet(rng, n: int) -> list[str]:
    """A handful of attacker hosts sending many flows each (20-60 hosts)."""
    size = int(min(max(n // 3, 5), 60))
    return [_attacker_ip(rng) for _ in range(size)]


def _distinct_attackers(n: int) -> list[str]:
    """n different attacker addresses (one ICMP / HTTP flow each)."""
    hosts = []
    for r in ATTACKER_RANGES:
        hosts += [str(h) for h in list(ipaddress.ip_network(r).hosts())[1:]]
    return hosts[:n]


# ---------------------------------------------------------------------------
# Default instance
# ---------------------------------------------------------------------------

def default_profiles_path() -> Path:
    from .config import PROJECT_ROOT
    return PROJECT_ROOT / "config" / "profiles.yaml"


@lru_cache(maxsize=1)
def load_profiles() -> Profiles:
    return Profiles.load(default_profiles_path())


def default_generator(cfg=None, seed: int | None = None) -> TrafficGenerator | None:
    """Generator over the saved hold-out pool (or the raw sample as a fallback)."""
    from .config import load_config

    cfg = cfg or load_config()
    pool = FlowPool.from_artifacts(cfg.paths.artifacts) or FlowPool.from_raw(
        cfg.paths.data_raw, cfg.paths.data_processed / "profiles")
    if pool is None:
        return None
    return TrafficGenerator(load_profiles(), pool, seed)
