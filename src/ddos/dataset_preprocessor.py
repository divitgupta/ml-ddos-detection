"""Map datasets into the canonical 28-feature schema, normalise labels, combine.

Every dataset goes through an adapter for its schema family BEFORE combining:

  CICFlowMeter (CIC-IDS2017, CSE-CIC-IDS2018, CIC-DDoS2019)
      feature_extractor.from_cicflowmeter: aliases, microseconds -> seconds.
  UNSW-NB15 (Argus/Bro features)
      native:      dur, spkts, dpkts, protocol
      derived:     packet rates from counts / duration
      approximate: byte features (UNSW counts headers, CIC counts payload),
                   IAT mean (Argus inter-packet means), IAT std (jitter)
      unavailable: TCP flag counts, packet length std/max/min, IAT max/min

Each canonical feature gets an availability level (native / derived /
approximate / unavailable) and a *definition variant*. Two datasets can share a
feature only when both provide it with the same variant, e.g. CIC byte counts
(payload) and UNSW byte counts (with headers) are NOT combined.

Labels are normalised to BENIGN / DDoS / DoS / Other Attack / Unknown through an
explicit table (docs/labels.md). The original label is always kept, and a label
missing from the table becomes "Unknown" and is reported — never merged silently.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

from .feature_extractor import FLAG_FEATURES, from_cicflowmeter, harmonize, norm_col
from .features import (
    APPROXIMATE,
    DERIVED,
    FEATURE_COLUMNS_V2,
    NATIVE,
    PROTO_UDP,
    UNAVAILABLE,
    protocol_one_hot,
    to_iana_protocol,
)

CANONICAL = "canonical"   # the definition used by live/PCAP extraction

# ---------------------------------------------------------------------------
# Labels
# ---------------------------------------------------------------------------

BENIGN, DDOS, DOS, OTHER, UNKNOWN = "BENIGN", "DDoS", "DoS", "Other Attack", "Unknown"
COMMON_CLASSES = [BENIGN, DDOS, DOS, OTHER, UNKNOWN]

# (original label as written in the dataset, common class, attack family, dataset)
_LABEL_ROWS: list[tuple[str, str, str, str]] = [
    ("BENIGN / Benign", BENIGN, "Benign", "CIC datasets"),
    ("Normal", BENIGN, "Benign", "UNSW-NB15"),
    # CIC-DDoS2019
    ("Syn", DDOS, "SYN flood", "CIC-DDoS2019"),
    ("UDP", DDOS, "UDP flood", "CIC-DDoS2019"),
    ("DrDoS_UDP", DDOS, "UDP flood", "CIC-DDoS2019"),
    ("UDP-lag / UDPLag", DDOS, "UDP-lag", "CIC-DDoS2019"),
    ("DrDoS_NTP / NTP", DDOS, "Reflection: NTP", "CIC-DDoS2019"),
    ("DrDoS_DNS / DNS", DDOS, "Reflection: DNS", "CIC-DDoS2019"),
    ("DrDoS_LDAP / LDAP", DDOS, "Reflection: LDAP", "CIC-DDoS2019"),
    ("DrDoS_MSSQL / MSSQL", DDOS, "Reflection: MSSQL", "CIC-DDoS2019"),
    ("DrDoS_NetBIOS / NetBIOS", DDOS, "Reflection: NetBIOS", "CIC-DDoS2019"),
    ("DrDoS_SNMP / SNMP", DDOS, "Reflection: SNMP", "CIC-DDoS2019"),
    ("DrDoS_SSDP / SSDP", DDOS, "Reflection: SSDP", "CIC-DDoS2019"),
    ("TFTP", DDOS, "Reflection: TFTP", "CIC-DDoS2019"),
    ("Portmap", DDOS, "Reflection: Portmap", "CIC-DDoS2019"),
    ("WebDDoS", DDOS, "HTTP flood", "CIC-DDoS2019"),
    # CIC-IDS2017
    ("DDoS", DDOS, "HTTP flood", "CIC-IDS2017 (LOIC)"),
    ("DoS Hulk", DOS, "HTTP flood", "CIC-IDS2017"),
    ("DoS GoldenEye", DOS, "HTTP flood", "CIC-IDS2017"),
    ("DoS slowloris", DOS, "Slow HTTP", "CIC-IDS2017"),
    ("DoS Slowhttptest", DOS, "Slow HTTP", "CIC-IDS2017"),
    ("PortScan", OTHER, "Port scan", "CIC-IDS2017"),
    ("Infiltration - Portscan", OTHER, "Port scan", "CIC-IDS2017 (corrected, Engelen et al.)"),
    ("Bot / Botnet", OTHER, "Botnet", "CIC-IDS2017 / CSE-CIC-IDS2018"),
    ("Infiltration", OTHER, "Infiltration", "CIC-IDS2017"),
    ("Heartbleed", OTHER, "Heartbleed", "CIC-IDS2017"),
    ("FTP-Patator", OTHER, "Brute force", "CIC-IDS2017"),
    ("SSH-Patator", OTHER, "Brute force", "CIC-IDS2017"),
    ("Web Attack – Brute Force", OTHER, "Web attack", "CIC-IDS2017"),
    ("Web Attack – XSS", OTHER, "Web attack", "CIC-IDS2017"),
    ("Web Attack – Sql Injection", OTHER, "Web attack", "CIC-IDS2017"),
    # CSE-CIC-IDS2018
    ("DDoS attacks-LOIC-HTTP", DDOS, "HTTP flood", "CSE-CIC-IDS2018"),
    ("DDOS attack-HOIC", DDOS, "HTTP flood", "CSE-CIC-IDS2018"),
    ("DDOS attack-LOIC-UDP", DDOS, "UDP flood", "CSE-CIC-IDS2018"),
    ("DoS attacks-Hulk", DOS, "HTTP flood", "CSE-CIC-IDS2018"),
    ("DoS attacks-GoldenEye", DOS, "HTTP flood", "CSE-CIC-IDS2018"),
    ("DoS attacks-Slowloris", DOS, "Slow HTTP", "CSE-CIC-IDS2018"),
    ("DoS attacks-SlowHTTPTest", DOS, "Slow HTTP", "CSE-CIC-IDS2018"),
    ("Brute Force -Web", OTHER, "Web attack", "CSE-CIC-IDS2018"),
    ("Brute Force -XSS", OTHER, "Web attack", "CSE-CIC-IDS2018"),
    ("SQL Injection", OTHER, "Web attack", "CSE-CIC-IDS2018"),
    ("FTP-BruteForce", OTHER, "Brute force", "CSE-CIC-IDS2018"),
    ("SSH-Bruteforce", OTHER, "Brute force", "CSE-CIC-IDS2018"),
    ("Infilteration", OTHER, "Infiltration", "CSE-CIC-IDS2018"),
    # UNSW-NB15 attack_cat
    ("DoS", DOS, "DoS", "UNSW-NB15"),
    ("Exploits", OTHER, "Exploits", "UNSW-NB15"),
    ("Fuzzers", OTHER, "Fuzzers", "UNSW-NB15"),
    ("Generic", OTHER, "Generic", "UNSW-NB15"),
    ("Reconnaissance", OTHER, "Reconnaissance", "UNSW-NB15"),
    ("Backdoor / Backdoors", OTHER, "Backdoor", "UNSW-NB15"),
    ("Analysis", OTHER, "Analysis", "UNSW-NB15"),
    ("Shellcode", OTHER, "Shellcode", "UNSW-NB15"),
    ("Worms", OTHER, "Worms", "UNSW-NB15"),
    # Flooding-based DDoS multi-class dataset (window-aggregated features)
    ("UDP Flooding", DDOS, "UDP flood", "Flooding-based DDoS"),
    ("SYN Flooding", DDOS, "SYN flood", "Flooding-based DDoS"),
    ("ACK Flooding", DDOS, "ACK flood", "Flooding-based DDoS"),
    ("HTTP Flooding", DDOS, "HTTP flood", "Flooding-based DDoS"),
    ("ICMP Flooding", DDOS, "ICMP flood", "Flooding-based DDoS"),
    # Lab DDoS captures (this project's controlled testbed, data/raw/lab-ddos-captures)
    ("DDoS-SYN", DDOS, "SYN flood", "Lab DDoS captures"),
    ("DDoS-SYN-LowRate", DDOS, "Low-rate SYN flood", "Lab DDoS captures"),
    ("DDoS-UDP", DDOS, "UDP flood", "Lab DDoS captures"),
    ("DDoS-ICMP", DDOS, "ICMP flood", "Lab DDoS captures"),
    # binary 0/1 labels (e.g. DDoS-SDN 2025 "binary_0n1d": 0 = normal, 1 = DDoS)
    ("Binary label 0", BENIGN, "Benign", "binary-labelled datasets"),
    ("Binary label 1", DDOS, "DDoS (unspecified)", "binary-labelled datasets"),
]
ATTEMPTED_SUFFIX = "attempted"   # CIC-IDS2017 corrected: "DoS Hulk - Attempted" etc.


def _label_key(s) -> str:
    # Lower-case, letters/digits only. CIC-IDS2017's "Web Attack – XSS" uses an
    # en dash that often decodes as a replacement character; both drop out here.
    return re.sub(r"[^a-z0-9]", "", str(s).lower())


LABEL_TABLE: dict[str, tuple[str, str]] = {}
for _orig, _cls, _fam, _ds in _LABEL_ROWS:
    for _variant in _orig.split(" / "):
        LABEL_TABLE[_label_key(_variant)] = (_cls, _fam)


def _lookup(key: str):
    hit = LABEL_TABLE.get(key)
    if hit is None and key.endswith(ATTEMPTED_SUFFIX) and len(key) > len(ATTEMPTED_SUFFIX):
        # An attack that was attempted but had no effect is not attack traffic of
        # that type; keep it out of DDoS/DoS and say so in the family name.
        base = LABEL_TABLE.get(key[: -len(ATTEMPTED_SUFFIX)])
        if base is not None:
            return (OTHER, f"{base[1]} (attempted)")
    return hit


def normalize_labels(original: pd.Series) -> pd.DataFrame:
    """Map original labels to (label_class, attack_family) through LABEL_TABLE."""
    orig = original.astype(str).str.strip()
    keys = orig.map(_label_key)
    mapped = keys.map(_lookup)
    cls = mapped.map(lambda t: t[0] if isinstance(t, tuple) else UNKNOWN)
    fam = mapped.map(lambda t: t[1] if isinstance(t, tuple) else "Unknown")
    return pd.DataFrame({"label_original": orig, "label_class": cls, "attack_family": fam},
                        index=original.index)


def labels_markdown() -> str:
    lines = [
        "# Label normalisation",
        "",
        "Generated from `LABEL_TABLE` in `src/ddos/dataset_preprocessor.py`.",
        "Matching ignores case, spaces and punctuation. A label that is not in this table",
        "becomes **Unknown**, is listed in the dataset profile, and is excluded from",
        "training until it is added here — it is never merged silently.",
        "",
        "| Original label | Common class | Attack family | Dataset |",
        "|---|---|---|---|",
    ]
    lines += [f"| {o} | {c} | {f} | {d} |" for o, c, f, d in _LABEL_ROWS]
    lines += [
        "",
        "UNSW-NB15: `attack_cat` is used; an empty `attack_cat` with `label = 0` means Normal.",
        "CIC-DDoS2019 Kaggle export: the fine-grained `Label` is used, not the binary `Class`.",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------

@dataclass
class Adapted:
    family: str
    features: pd.DataFrame                    # FEATURE_COLUMNS_V2
    labels: pd.DataFrame                      # label_original, label_class, attack_family
    availability: dict[str, str]
    variants: dict[str, str]                  # feature -> definition variant
    notes: dict[str, str] = field(default_factory=dict)
    source_columns: dict[str, str | None] = field(default_factory=dict)
    protocol_values: dict = field(default_factory=dict)
    meta: pd.DataFrame | None = None          # __timestamp / __src_ip / __dst_ip when present

    @property
    def unmapped_labels(self) -> dict[str, int]:
        m = self.labels["label_class"] == UNKNOWN
        return {str(k): int(v) for k, v in self.labels.loc[m, "label_original"].value_counts().items()}


def _col(df: pd.DataFrame, *aliases: str) -> str | None:
    cols = {norm_col(c): c for c in df.columns}
    for a in aliases:
        c = cols.get(norm_col(a))
        if c is not None:
            return c
    return None


def _num(df: pd.DataFrame, col: str | None) -> pd.Series:
    if col is None:
        return pd.Series(np.nan, index=df.index)
    return pd.to_numeric(df[col], errors="coerce").replace([np.inf, -np.inf], np.nan)


def _meta(df: pd.DataFrame, family: str, ts_col, src_col, dst_col, epoch: bool = False) -> pd.DataFrame | None:
    meta = pd.DataFrame(index=df.index)
    if ts_col is not None:
        if epoch:
            meta["__timestamp"] = _num(df, ts_col)
        else:
            ts = pd.to_datetime(df[ts_col].astype(str).str.strip(), errors="coerce",
                                format="mixed", dayfirst=(family == "cicflowmeter-2018"))
            meta["__timestamp"] = (ts - pd.Timestamp("1970-01-01")) / pd.Timedelta(seconds=1)
    if src_col is not None:
        meta["__src_ip"] = df[src_col].astype(str).str.strip()
    if dst_col is not None:
        meta["__dst_ip"] = df[dst_col].astype(str).str.strip()
    return meta if len(meta.columns) else None


def _binary_labels(raw: pd.Series) -> pd.Series:
    """A label column holding only 0/1 means normal/attack; name it so the table can map it."""
    s = raw.astype(str).str.strip()
    if len(s) and s.isin(["0", "1", "0.0", "1.0"]).all():
        return s.str.replace(".0", "", regex=False).map({"0": "Binary label 0", "1": "Binary label 1"})
    return raw


def adapt_cicflowmeter(df: pd.DataFrame, family: str) -> Adapted:
    res = from_cicflowmeter(df)
    variants = {f: CANONICAL for f in FEATURE_COLUMNS_V2}
    for f in FLAG_FEATURES:
        if res.availability[f] == APPROXIMATE:
            variants[f] = "presence-0/1"
    lab = _col(df, "Label") or _col(df, "Class")
    if lab is None:
        raise ValueError("No Label/Class column found.")
    labels = normalize_labels(_binary_labels(df[lab]))
    meta = _meta(df, family,
                 _col(df, "Timestamp"),
                 _col(df, "Source IP", "Src IP"),
                 _col(df, "Destination IP", "Dst IP"))
    return Adapted(family, res.features, labels, res.availability, variants, res.notes,
                   res.source_columns, res.protocol_values, meta)


def adapt_unsw(df: pd.DataFrame) -> Adapted:
    c = {k: _col(df, *a) for k, a in {
        "dur": ("dur",), "spkts": ("spkts",), "dpkts": ("dpkts",),
        "sbytes": ("sbytes",), "dbytes": ("dbytes",), "proto": ("proto",),
        "smean": ("smean", "smeansz"), "dmean": ("dmean", "dmeansz"),
        "sinpkt": ("sinpkt", "sintpkt"), "dinpkt": ("dinpkt", "dintpkt"),
        "sjit": ("sjit",), "djit": ("djit",),
        "attack_cat": ("attack_cat",), "label": ("label",),
        "stime": ("stime",), "srcip": ("srcip",), "dstip": ("dstip",),
    }.items()}
    missing = [k for k in ("dur", "spkts", "dpkts", "sbytes", "dbytes") if c[k] is None]
    if missing:
        raise ValueError(f"UNSW-NB15 columns missing: {', '.join(missing)}")

    dur = _num(df, c["dur"])
    sp, dp = _num(df, c["spkts"]), _num(df, c["dpkts"])
    sb, db = _num(df, c["sbytes"]), _num(df, c["dbytes"])
    pkts = sp + dp
    d = dur.clip(lower=1e-6)
    X = pd.DataFrame(index=df.index)
    av, var, notes, src = {}, {}, {}, {}

    def put(feat, values, level, variant=CANONICAL, from_col=None, note=None):
        X[feat] = values
        av[feat], var[feat], src[feat] = level, variant, from_col
        if note:
            notes[feat] = note

    hdr = "includes-headers"
    put("flow_duration", dur, NATIVE, from_col=c["dur"])
    put("flow_packets_per_s", pkts / d, DERIVED)
    put("flow_bytes_per_s", (sb + db) / d, APPROXIMATE, hdr, note="UNSW byte counts include headers")
    put("fwd_packets", sp, NATIVE, from_col=c["spkts"])
    put("bwd_packets", dp, NATIVE, from_col=c["dpkts"])
    put("fwd_bytes_total", sb, APPROXIMATE, hdr, c["sbytes"], "includes headers (CIC: payload only)")
    put("bwd_bytes_total", db, APPROXIMATE, hdr, c["dbytes"], "includes headers (CIC: payload only)")
    if c["smean"] and c["dmean"]:
        mean = (_num(df, c["smean"]) * sp + _num(df, c["dmean"]) * dp) / pkts.where(pkts > 0)
        put("pkt_len_mean", mean, APPROXIMATE, hdr, note="packet-weighted smean/dmean")
    else:
        put("pkt_len_mean", np.nan, UNAVAILABLE)
    for f in ("pkt_len_std", "pkt_len_max", "pkt_len_min"):
        put(f, np.nan, UNAVAILABLE)
    put("avg_packet_size", (sb + db) / pkts.where(pkts > 0), APPROXIMATE, hdr)
    for f in FLAG_FEATURES:
        put(f, np.nan, UNAVAILABLE, note="UNSW-NB15 has no TCP flag counts")

    proto_iana = to_iana_protocol(df[c["proto"]]) if c["proto"] else None
    if proto_iana is not None:
        oh = protocol_one_hot(proto_iana)
        is_udp = pd.Series(oh["is_udp"].to_numpy(), index=df.index)
        put("udp_packet_count", pkts * is_udp, DERIVED)
        put("udp_byte_rate", (sb + db) / d * is_udp, APPROXIMATE, hdr)
    else:
        put("udp_packet_count", np.nan, UNAVAILABLE)
        put("udp_byte_rate", np.nan, UNAVAILABLE)

    # Argus inter-packet times are in milliseconds.
    if c["sinpkt"] and c["dinpkt"]:
        iat = (_num(df, c["sinpkt"]) * sp + _num(df, c["dinpkt"]) * dp) / pkts.where(pkts > 0) / 1000.0
        put("flow_iat_mean", iat, APPROXIMATE, "argus-interpacket-mean",
            note="packet-weighted sinpkt/dinpkt (ms -> s)")
    else:
        put("flow_iat_mean", np.nan, UNAVAILABLE)
    if c["sjit"] and c["djit"]:
        jit = (_num(df, c["sjit"]) * sp + _num(df, c["djit"]) * dp) / pkts.where(pkts > 0) / 1000.0
        put("flow_iat_std", jit, APPROXIMATE, "argus-jitter", note="jitter used as a spread estimate")
    else:
        put("flow_iat_std", np.nan, UNAVAILABLE)
    put("flow_iat_max", np.nan, UNAVAILABLE)
    put("flow_iat_min", np.nan, UNAVAILABLE)
    put("fwd_packets_per_s", sp / d, DERIVED)
    put("bwd_packets_per_s", dp / d, DERIVED)

    protocol_values = {}
    if proto_iana is not None:
        for f in ("is_tcp", "is_udp", "is_icmp"):
            put(f, oh[f].to_numpy(), NATIVE, from_col=c["proto"])
        raw = df[c["proto"]].astype(str).str.strip().str.lower()
        protocol_values = {str(k): int(v) for k, v in raw.value_counts().head(25).items()}
        if (proto_iana == -1).any():
            notes["is_tcp"] = "protocols other than TCP/UDP/ICMP (e.g. 'unas', 'arp') count as other"
    else:
        for f in ("is_tcp", "is_udp", "is_icmp"):
            put(f, np.nan, UNAVAILABLE)

    # Labels: attack_cat names the attack; empty attack_cat with label 0 is Normal.
    if c["attack_cat"] is not None:
        raw = df[c["attack_cat"]]
        # pandas 3 keeps empty cells as missing (not the text "nan"): check both.
        cat = raw.astype(str).str.strip().where(raw.notna(), "")
        empty = cat.isin(["", "nan", "None", "-"])
        if c["label"] is not None:
            lab = _num(df, c["label"])
            cat = cat.mask(empty & (lab == 0), "Normal").mask(empty & (lab == 1), "Unlabelled attack")
        labels = normalize_labels(cat)
    elif c["label"] is not None:
        lab = _num(df, c["label"])
        labels = normalize_labels(lab.map({0: "Normal"}).fillna("Unlabelled attack"))
    else:
        raise ValueError("No attack_cat/label column found.")

    meta = _meta(df, "unsw-nb15", c["stime"], c["srcip"], c["dstip"], epoch=True)
    return Adapted("unsw-nb15", X[FEATURE_COLUMNS_V2], labels,
                   {f: av[f] for f in FEATURE_COLUMNS_V2}, {f: var[f] for f in FEATURE_COLUMNS_V2},
                   notes, {f: src.get(f) for f in FEATURE_COLUMNS_V2}, protocol_values, meta)


def adapt_window_aggregate(df: pd.DataFrame) -> Adapted:
    """Flooding-based DDoS layout: each row summarises a WINDOW of packets, not one flow.

    Columns such as Avg_syn_flag (share of packets with SYN), Duration_window_flow,
    Avg/Min/Max/StDev_delta_time and _payload are mapped onto the closest canonical
    features and marked approximate; there is no forward/backward split.
    """
    col = lambda *a: _col(df, *a)  # noqa: E731
    need = {"Duration_window_flow": col("Duration_window_flow"), "Avg_delta_time": col("Avg_delta_time"),
            "Avg_payload": col("Avg_payload"), "Label": col("Label")}
    missing = [k for k, v in need.items() if v is None]
    if missing:
        raise ValueError(f"Window-aggregated layout: columns missing: {', '.join(missing)}")

    dur = _num(df, need["Duration_window_flow"])
    d = dur.clip(lower=1e-6)
    gap = _num(df, need["Avg_delta_time"])
    pkts = (dur / gap.where(gap > 0)).round() + 1          # n packets -> n-1 gaps
    payload = _num(df, need["Avg_payload"])
    X = pd.DataFrame(index=df.index)
    av, var, notes, src = {}, {}, {}, {}
    win = "window-aggregate"

    def put(feat, values, level, variant=win, from_col=None, note=None):
        X[feat] = values
        av[feat], var[feat], src[feat] = level, variant, from_col
        if note:
            notes[feat] = note

    put("flow_duration", dur, APPROXIMATE, from_col=need["Duration_window_flow"],
        note="duration of a packet window, not of one flow")
    put("flow_packets_per_s", pkts / d, APPROXIMATE, note="packets = window duration / mean gap + 1")
    put("flow_bytes_per_s", pkts * payload / d, APPROXIMATE, note="estimated packets x mean payload / duration")
    for f in ("fwd_packets", "bwd_packets", "fwd_bytes_total", "bwd_bytes_total",
              "fwd_packets_per_s", "bwd_packets_per_s"):
        put(f, np.nan, UNAVAILABLE, CANONICAL, note="window statistics have no forward/backward split")
    for feat, name in (("pkt_len_mean", "Avg_payload"), ("pkt_len_std", "StDev_payload"),
                       ("pkt_len_max", "Max_payload"), ("pkt_len_min", "Min_payload")):
        c = col(name)
        put(feat, _num(df, c), APPROXIMATE if c else UNAVAILABLE, from_col=c)
    c = col("Avg_pkts_lenght", "Avg_pkts_length")
    put("avg_packet_size", _num(df, c), APPROXIMATE if c else UNAVAILABLE, "includes-headers", c,
        "mean packet length including headers")
    for feat, name in (("syn_count", "Avg_syn_flag"), ("ack_count", "Avg_ack_flag"), ("fin_count", "Avg_fin_flag"),
                       ("rst_count", "Avg_rst_flag"), ("psh_count", "Avg_psh_flag")):
        c = col(name)
        if c is None:
            put(feat, np.nan, UNAVAILABLE, CANONICAL)
        else:
            share = _num(df, c)
            put(feat, (share > 0).astype(float).where(share.notna()), APPROXIMATE, "presence-0/1", c,
                "share of packets with the flag, reduced to 0/1 presence")
    for feat, name in (("flow_iat_mean", "Avg_delta_time"), ("flow_iat_std", "StDev_delta_time"),
                       ("flow_iat_max", "Max_delta_time"), ("flow_iat_min", "Min_delta_time")):
        c = col(name)
        put(feat, _num(df, c), APPROXIMATE if c else UNAVAILABLE, from_col=c)

    # Protocol: the window's majority protocol from the TCP/UDP/ICMP packet shares.
    shares = pd.DataFrame({6: _num(df, col("Avg_TCP_pkt")), 17: _num(df, col("Avg_UDP_pkt")),
                           1: _num(df, col("Avg_ICMP_pkt"))}).fillna(0.0)
    proto = shares.idxmax(axis=1).where(shares.max(axis=1) > 0, -1).astype(int)
    oh = protocol_one_hot(proto)
    for f in ("is_tcp", "is_udp", "is_icmp"):
        put(f, oh[f].to_numpy(), APPROXIMATE, CANONICAL, note="majority protocol of the packet window")
    is_udp = pd.Series(oh["is_udp"].to_numpy(), index=df.index)
    put("udp_packet_count", pkts * is_udp, APPROXIMATE)
    put("udp_byte_rate", X["flow_bytes_per_s"] * is_udp, APPROXIMATE)
    protocol_values = {int(k): int(v) for k, v in proto.value_counts().items()}

    labels = normalize_labels(df[need["Label"]])
    return Adapted("window-aggregate", X[FEATURE_COLUMNS_V2], labels,
                   {f: av[f] for f in FEATURE_COLUMNS_V2}, {f: var[f] for f in FEATURE_COLUMNS_V2},
                   notes, {f: src.get(f) for f in FEATURE_COLUMNS_V2}, protocol_values, None)


WIRESHARK_IO_GRAPH_ERROR = (
    "This is a Wireshark I/O graph export: packet counts per time interval, with no flows and no "
    "attack labels, so a flow-level model cannot be trained on it. Upload the capture itself on the "
    "PCAP Analysis page, or export labelled flows with CICFlowMeter.")


def adapt(df: pd.DataFrame, family: str) -> Adapted:
    if family.startswith("cicflowmeter"):
        return adapt_cicflowmeter(df, family)
    if family == "unsw-nb15":
        return adapt_unsw(df)
    if family == "window-aggregate":
        return adapt_window_aggregate(df)
    if family == "wireshark-io-graph":
        raise ValueError(WIRESHARK_IO_GRAPH_ERROR)
    raise ValueError("Unknown schema: no CICFlowMeter, UNSW-NB15 or window-aggregated columns were found.")


# ---------------------------------------------------------------------------
# Combining datasets
# ---------------------------------------------------------------------------

INTERSECTION, IMPUTE = "intersection", "impute_indicators"
LEAKAGE_WARNING = ("Missing-value indicator columns reveal which dataset a row came from. "
                   "If the datasets have different attack ratios, a model can learn the source "
                   "instead of the traffic — compare against the intersection strategy.")


@dataclass
class CombinePlan:
    strategy: str
    features: list[str]                  # canonical features kept, in canonical order
    indicators: list[str]                # "<feature>__missing" columns (impute strategy)
    dropped: dict[str, str]              # feature -> reason
    warning: str | None = None
    variants: dict[str, str] = field(default_factory=dict)   # kept feature -> its definition
    converted: dict[str, list[str]] = field(default_factory=dict)  # feature -> datasets re-expressed

    def to_dict(self) -> dict:
        return {"strategy": self.strategy, "features": self.features, "n_features": len(self.features),
                "indicators": self.indicators, "dropped": self.dropped, "warning": self.warning,
                "variants": self.variants, "converted": self.converted}


PRESENCE = "presence-0/1"


def plan_combination(datasets: dict[str, Adapted], strategy: str = INTERSECTION) -> CombinePlan:
    """Decide which canonical features survive when these datasets are combined."""
    if strategy not in (INTERSECTION, IMPUTE):
        raise ValueError(f"Unknown strategy {strategy!r}")
    keep, indicators, dropped, kept_variants, converted = [], [], {}, {}, {}
    for f in FEATURE_COLUMNS_V2:
        providers = {n: a for n, a in datasets.items() if a.availability[f] != UNAVAILABLE}
        missing = [n for n in datasets if n not in providers]
        variants = {a.variants[f] for a in providers.values()}
        if f in FLAG_FEATURES and variants == {CANONICAL, PRESENCE}:
            # A flag count always converts to presence (count > 0), never the reverse:
            # keep the flag as 0/1 in every dataset instead of dropping it.
            converted[f] = sorted(n for n, a in providers.items() if a.variants[f] == CANONICAL)
            variants = {PRESENCE}
        if not providers:
            dropped[f] = "unavailable in every dataset"
        elif len(variants) > 1:
            dropped[f] = "definitions differ: " + ", ".join(
                f"{n}={a.variants[f]}" for n, a in providers.items())
        elif missing and strategy == INTERSECTION:
            dropped[f] = "unavailable in " + ", ".join(missing)
        else:
            keep.append(f)
            kept_variants[f] = next(iter(variants))
            if missing:
                indicators.append(f"{f}__missing")
    warning = LEAKAGE_WARNING if indicators else None
    converted = {f: v for f, v in converted.items() if f in keep}
    return CombinePlan(strategy, keep, indicators, dropped, warning, kept_variants, converted)


def combine(datasets: dict[str, Adapted], strategy: str = INTERSECTION,
            min_packets: int = 2) -> tuple[pd.DataFrame, CombinePlan]:
    """Stack datasets on the planned canonical features.

    Columns: kept features (canonical order), indicator columns, label_original,
    label_class, attack_family, __dataset, plus __timestamp/__src_ip/__dst_ip when
    available. __dataset is for auditing and cross-dataset splits — never a feature.
    Flows with fewer than `min_packets` packets are dropped, as in live extraction.
    """
    plan = plan_combination(datasets, strategy)
    parts = []
    for name, a in datasets.items():
        part = a.features[plan.features].copy()
        to_presence = {f: PRESENCE for f, names in plan.converted.items() if name in names}
        if to_presence:
            part = harmonize(part, to_presence)
        for ind in plan.indicators:
            part[ind] = int(a.availability[ind.removesuffix("__missing")] == UNAVAILABLE)
        part = pd.concat([part, a.labels], axis=1)
        part["__dataset"] = name
        if a.meta is not None:
            part = pd.concat([part, a.meta], axis=1)
        pkts = a.features["fwd_packets"] + a.features["bwd_packets"]
        parts.append(part[(pkts >= min_packets).to_numpy()])
    df = pd.concat(parts, ignore_index=True)
    return df, plan


def availability_matrix(datasets: dict[str, Adapted]) -> pd.DataFrame:
    """Rows = canonical features, columns = datasets, cells = availability level."""
    return pd.DataFrame({n: [a.availability[f] for f in FEATURE_COLUMNS_V2] for n, a in datasets.items()},
                        index=FEATURE_COLUMNS_V2)


def export_combined(df: pd.DataFrame, plan: CombinePlan, datasets: dict[str, Adapted],
                    out_dir: Path, name: str) -> dict[str, str]:
    """Write the processed CSV plus the preprocessing config (JSON)."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", name) or "combined"
    csv_path, cfg_path = out_dir / f"{safe}.csv", out_dir / f"{safe}.config.json"
    df.to_csv(csv_path, index=False)
    cfg = {
        "name": name,
        "rows": len(df),
        "datasets": {n: {"family": a.family, "rows": len(a.features),
                         "unmapped_labels": a.unmapped_labels} for n, a in datasets.items()},
        "combine": plan.to_dict(),
        "availability": availability_matrix(datasets).to_dict(),
        "variants": {n: a.variants for n, a in datasets.items()},
        "notes": {n: a.notes for n, a in datasets.items()},
        "label_classes": df["label_class"].value_counts().to_dict(),
        "label_mapping": {o: [c, f] for o, c, f, _ in _LABEL_ROWS},
    }
    cfg_path.write_text(json.dumps(cfg, indent=2, default=str))
    return {"csv": str(csv_path), "config": str(cfg_path)}
