"""Find, profile and load flow datasets from data/raw/.

Layout:
  data/raw/<file>.csv              one dataset per top-level CSV
  data/raw/<folder>/*.csv          one dataset per folder (e.g. the 8 CIC-IDS2017 day files)
  data/raw/uploaded/<file>.csv     dashboard uploads, one dataset each

Files are read in chunks, so multi-GB datasets can be profiled without loading
them whole. Profiles are cached in data/processed/profiles/ and refreshed when a
file changes.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

from . import dataset_preprocessor as dp
from .feature_extractor import CICFLOWMETER_ALIASES, FLAG_FEATURES, norm_col
from .features import APPROXIMATE, NATIVE

UPLOAD_FOLDER = "uploaded"
MAX_UPLOAD_BYTES = 500 * 1024 * 1024
CHUNK_ROWS = 200_000
PROFILE_VERSION = 2   # bumped: new families + aliases, so cached "incompatible" profiles are redone

# UNSW-NB15_1..4.csv ship without a header row (names are in NUSW-NB15_features.csv).
UNSW_RAW_COLUMNS = [
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes", "dbytes",
    "sttl", "dttl", "sloss", "dloss", "service", "Sload", "Dload", "Spkts", "Dpkts",
    "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz", "trans_depth", "res_bdy_len",
    "Sjit", "Djit", "Stime", "Ltime", "Sintpkt", "Dintpkt", "tcprtt", "synack", "ackdat",
    "is_sm_ips_ports", "ct_state_ttl", "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd",
    "ct_srv_src", "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "Label",
]
_UNSW_SIGNATURE = {"dur", "spkts", "dpkts", "sbytes", "dbytes"}

FAMILY_NAMES = {
    "cicflowmeter-2017": "CICFlowMeter (CIC-IDS2017 layout)",
    "cicflowmeter-2018": "CICFlowMeter (CSE-CIC-IDS2018 layout)",
    "cicflowmeter-2019": "CICFlowMeter (CIC-DDoS2019 layout)",
    "cicflowmeter-subset": "CICFlowMeter subset (selected features only)",
    "window-aggregate": "Window-aggregated packet statistics (flooding datasets)",
    "unsw-nb15": "UNSW-NB15 (Argus/Bro features)",
    "wireshark-io-graph": "Wireshark I/O graph export (packet counts per interval)",
    "unknown": "Unknown schema",
}

# Columns that identify the window-aggregated "Flooding Based DDoS" layout.
_WINDOW_SIGNATURE = {"avgsynflag", "durationwindowflow", "avgdeltatime", "avgpayload"}
# Every CICFlowMeter spelling we can map; a file needs a few of them plus a label.
_CIC_KNOWN = {norm_col(a) for aliases in CICFLOWMETER_ALIASES.values() for a in aliases} | {"protocol"}


@dataclass
class DatasetEntry:
    id: str
    name: str
    files: list[Path]
    size_bytes: int
    signature: str            # changes when any file changes

    def to_dict(self, raw_dir: Path) -> dict:
        return {"id": self.id, "name": self.name, "size_bytes": self.size_bytes,
                "files": [str(f.relative_to(raw_dir)) for f in self.files]}


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "dataset"


def _entry(id_: str, name: str, files: list[Path]) -> DatasetEntry:
    files = sorted(files)
    stats = [(str(f), f.stat().st_size, int(f.stat().st_mtime)) for f in files]
    sig = hashlib.sha1(json.dumps(stats).encode()).hexdigest()[:16]
    return DatasetEntry(id_, name, files, sum(s for _, s, _ in stats), sig)


def discover(raw_dir: Path) -> list[DatasetEntry]:
    raw_dir = Path(raw_dir)
    out: list[DatasetEntry] = []
    if not raw_dir.exists():
        return out
    for p in sorted(raw_dir.iterdir()):
        if p.is_file() and p.suffix.lower() == ".csv":
            out.append(_entry(_slug(p.stem), p.stem, [p]))
        elif p.is_dir() and p.name == UPLOAD_FOLDER:
            for f in sorted(p.glob("*.csv")):
                out.append(_entry(f"{UPLOAD_FOLDER}-{_slug(f.stem)}", f.stem, [f]))
        elif p.is_dir() and not p.name.startswith("."):
            files = sorted(p.rglob("*.csv"))
            if files:
                out.append(_entry(_slug(p.name), p.name, files))
                out.extend(_split_entries(p, files))
    return out


SPLIT_NAMES = ("train", "test")


def _split_entries(folder: Path, files: list[Path]) -> list[DatasetEntry]:
    """A folder holding train.csv and test.csv also offers each half on its own.

    The lab captures are two separate recordings: training on `<folder>-train` keeps
    `<folder>-test` (and the PCAPs it was exported from) unseen for evaluation.
    """
    by_split = {f.stem.lower(): f for f in files if f.parent == folder}
    if not all(s in by_split for s in SPLIT_NAMES):
        return []
    return [_entry(f"{_slug(folder.name)}-{s}", f"{folder.name} ({s})", [by_split[s]]) for s in SPLIT_NAMES]


def get_entry(raw_dir: Path, dataset_id: str) -> DatasetEntry | None:
    return next((e for e in discover(raw_dir) if e.id == dataset_id), None)


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def _read_header(path: Path) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        first = f.readline()
    return [c.strip() for c in first.rstrip("\r\n").split(",")]


def _is_headerless_unsw(header: list[str]) -> bool:
    if len(header) != len(UNSW_RAW_COLUMNS):
        return False
    # A data row starts with an IP address; a header row starts with a name.
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", header[0])) or header[0] == "" or \
        header[0][:1].isdigit()


def detect_family(columns: list[str]) -> str:
    cols = {norm_col(c) for c in columns}
    if _UNSW_SIGNATURE <= cols:
        return "unsw-nb15"
    if "flowduration" in cols and ({"totalfwdpackets", "totfwdpkts", "totalfwdpacket"} & cols):
        if "totfwdpkts" in cols:
            return "cicflowmeter-2018"
        if "fwdpacketslengthtotal" in cols or "simillarhttp" in cols or "inbound" in cols:
            return "cicflowmeter-2019"
        return "cicflowmeter-2017"
    if _WINDOW_SIGNATURE <= cols:
        return "window-aggregate"
    if ({"label", "class"} & cols) and len(_CIC_KNOWN & cols) >= 4:
        return "cicflowmeter-subset"
    # Wireshark "I/O Graph" CSV export (often ';'-separated, so it can arrive as one column).
    if any("intervalstart" in c for c in cols):
        return "wireshark-io-graph"
    return "unknown"


def file_columns(path: Path) -> tuple[list[str], bool]:
    """(column names, has_header) for a CSV, handling header-less UNSW files."""
    header = _read_header(path)
    if _is_headerless_unsw(header):
        return list(UNSW_RAW_COLUMNS), False
    return header, True


def entry_family(entry: DatasetEntry) -> str:
    families = {detect_family(file_columns(f)[0]) for f in entry.files}
    return families.pop() if len(families) == 1 else "mixed"


def iter_chunks(entry: DatasetEntry, chunk_rows: int = CHUNK_ROWS):
    """Yield DataFrame chunks with stripped column names and repeated header rows removed."""
    for path in entry.files:
        cols, has_header = file_columns(path)
        reader = pd.read_csv(
            path, chunksize=chunk_rows, low_memory=False,
            header=0 if has_header else None, names=None if has_header else cols,
            encoding="utf-8", encoding_errors="replace", skipinitialspace=True,
        )
        for chunk in reader:
            chunk.columns = [str(c).strip() for c in chunk.columns]
            chunk = chunk.loc[:, ~chunk.columns.str.match(r"^Unnamed: \d+$")]
            # CSE-CIC-IDS2018 day files repeat the header row inside the data.
            lab = dp._col(chunk, "Label")
            if lab is not None:
                chunk = chunk[chunk[lab].astype(str).str.strip() != lab]
            yield chunk


# ---------------------------------------------------------------------------
# Profiling
# ---------------------------------------------------------------------------

def profile(entry: DatasetEntry, cache_dir: Path | None = None, refresh: bool = False) -> dict:
    """Rows, columns, labels, missing values, inf, duplicates, mapping and availability."""
    cache = Path(cache_dir) / f"{entry.id}.json" if cache_dir else None
    if cache and cache.exists() and not refresh:
        cached = json.loads(cache.read_text())
        if cached.get("signature") == entry.signature and cached.get("version") == PROFILE_VERSION:
            return cached

    family = entry_family(entry)
    prof: dict = {
        "version": PROFILE_VERSION, "id": entry.id, "name": entry.name, "signature": entry.signature,
        "files": [f.name for f in entry.files], "size_bytes": entry.size_bytes,
        "family": family, "family_name": FAMILY_NAMES.get(family, family), "compatible": False,
    }
    if family in ("unknown", "mixed"):
        prof["error"] = ("No known flow-feature columns were found. Expected a CICFlowMeter export "
                         "(CIC-IDS2017 / CSE-CIC-IDS2018 / CIC-DDoS2019) or UNSW-NB15."
                         if family == "unknown" else "The files in this folder use different schemas.")
        prof["columns"] = file_columns(entry.files[0])[0]
        _write(cache, prof)
        return prof

    rows = 0
    missing: dict[str, int] = {}
    inf_cells = 0
    hashes = []
    orig_counts: dict[str, int] = {}
    class_counts: dict[str, int] = {}
    proto_counts: dict = {}
    flag_max = {f: 0.0 for f in FLAG_FEATURES}
    columns: list[str] = []
    first: dp.Adapted | None = None
    has_ts = has_ip = False
    try:
        for chunk in iter_chunks(entry):
            if not columns:
                columns = list(chunk.columns)
            rows += len(chunk)
            num = chunk.select_dtypes(include="number")
            inf_cells += int(np.isinf(num.to_numpy(dtype=float, na_value=np.nan)).sum()) if len(num.columns) else 0
            for c, n in chunk.isna().sum().items():
                if n:
                    missing[c] = missing.get(c, 0) + int(n)
            hashes.append(pd.util.hash_pandas_object(chunk, index=False).to_numpy())
            a = dp.adapt(chunk, family)
            first = first or a
            for k, v in a.labels["label_original"].value_counts().items():
                orig_counts[k] = orig_counts.get(k, 0) + int(v)
            for k, v in a.labels["label_class"].value_counts().items():
                class_counts[k] = class_counts.get(k, 0) + int(v)
            for k, v in a.protocol_values.items():
                proto_counts[k] = proto_counts.get(k, 0) + v
            for f in FLAG_FEATURES:
                if a.availability[f] != "unavailable":
                    m = a.features[f].max()
                    if pd.notna(m):
                        flag_max[f] = max(flag_max[f], float(m))
            if a.meta is not None:
                has_ts = has_ts or ("__timestamp" in a.meta and a.meta["__timestamp"].notna().any())
                has_ip = has_ip or "__src_ip" in a.meta
    except ValueError as e:
        prof["error"] = str(e)
        prof["columns"] = columns
        _write(cache, prof)
        return prof

    availability, variants, notes = dict(first.availability), dict(first.variants), dict(first.notes)
    for f in FLAG_FEATURES:   # decide presence-vs-count on the whole file, not the first chunk
        if availability[f] in (NATIVE, APPROXIMATE):
            presence = flag_max[f] <= 1
            availability[f] = APPROXIMATE if presence else NATIVE
            variants[f] = "presence-0/1" if presence else dp.CANONICAL
            if presence:
                notes[f] = "0/1 presence in this dataset; live/PCAP flows count packets"
            else:
                notes.pop(f, None)

    all_hashes = np.concatenate(hashes) if hashes else np.array([])
    duplicates = int(len(all_hashes) - len(np.unique(all_hashes)))
    used = {c for c in first.source_columns.values() if c}
    label_cols = {c for c in columns if norm_col(c) in ("label", "class", "attackcat")}
    total_classes = sum(class_counts.values()) or 1
    attack_rows = total_classes - class_counts.get(dp.BENIGN, 0) - class_counts.get(dp.UNKNOWN, 0)
    prof.update({
        "compatible": True,
        "rows": rows,
        "n_columns": len(columns),
        "columns": columns,
        "mapped_columns": {f: s for f, s in first.source_columns.items() if s},
        "unused_columns": [c for c in columns if c not in used and c not in label_cols],
        "label_counts": dict(sorted(orig_counts.items(), key=lambda kv: -kv[1])),
        "class_counts": class_counts,
        "unmapped_labels": {k: v for k, v in orig_counts.items()
                            if dp.normalize_labels(pd.Series([k]))["label_class"].iloc[0] == dp.UNKNOWN},
        "imbalance": {
            "benign_fraction": round(class_counts.get(dp.BENIGN, 0) / total_classes, 4),
            "attack_fraction": round(attack_rows / total_classes, 4),
            "minority_class": min(class_counts, key=class_counts.get) if class_counts else None,
        },
        "missing_values": dict(sorted(missing.items(), key=lambda kv: -kv[1])),
        "missing_cells": sum(missing.values()),
        "inf_cells": inf_cells,
        "duplicate_rows": duplicates,
        "protocol_values": {str(k): v for k, v in sorted(proto_counts.items(), key=lambda kv: -kv[1])},
        "availability": availability,
        "variants": variants,
        "notes": notes,
        "n_usable_features": sum(1 for v in availability.values() if v != "unavailable"),
        "has_timestamp": bool(has_ts),
        "has_ip_addresses": bool(has_ip),
    })
    _write(cache, prof)
    return prof


def cached_profile(entry: DatasetEntry, cache_dir: Path | None) -> dict | None:
    """The cached profile if it is up to date, without computing anything."""
    cache = Path(cache_dir) / f"{entry.id}.json" if cache_dir else None
    if cache and cache.exists():
        prof = json.loads(cache.read_text())
        if prof.get("signature") == entry.signature and prof.get("version") == PROFILE_VERSION:
            return prof
    return None


def _write(cache: Path | None, prof: dict) -> None:
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(prof, indent=2, default=str))


# ---------------------------------------------------------------------------
# Loading for training
# ---------------------------------------------------------------------------

def load(entry: DatasetEntry, max_rows: int | None = None, random_state: int = 42,
         min_rows_per_label: int = 2_000, label_counts: dict[str, int] | None = None) -> dp.Adapted:
    """Read a dataset (optionally a stratified sample) and adapt it to the canonical schema.

    Sampling is stratified by the ORIGINAL label, and every label keeps at least
    `min_rows_per_label` rows (or all of them), so rare attacks survive sampling.
    """
    family = entry_family(entry)
    if family in ("unknown", "mixed"):
        raise ValueError(f"{entry.name}: unsupported schema ({family}).")
    total = sum(label_counts.values()) if label_counts else None
    rng = np.random.default_rng(random_state)
    parts = []
    for chunk in iter_chunks(entry):
        if max_rows and total and total > max_rows:
            # attack_cat first: UNSW-NB15's "Label" is only 0/1.
            lab = dp._col(chunk, "attack_cat") or dp._col(chunk, "Label") or dp._col(chunk, "Class")
            keys = chunk[lab].astype(str).str.strip()
            frac = max_rows / total
            keep = np.zeros(len(chunk), dtype=bool)
            for k, idx in keys.groupby(keys).groups.items():
                n_label = label_counts.get(k, len(idx))
                f = max(frac, min(1.0, min_rows_per_label / max(n_label, 1)))
                keep[chunk.index.get_indexer(idx)] = rng.random(len(idx)) < f
            chunk = chunk[keep]
        parts.append(chunk)
    df = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame()
    return dp.adapt(df, family)


def load_profiled(entry: DatasetEntry, cache_dir: Path | None, max_rows: int | None = None,
                  random_state: int = 42, min_rows_per_label: int = 2_000) -> tuple[dp.Adapted, dict]:
    """Profile (cached) then load; applies the whole-file flag decision to the sample."""
    prof = profile(entry, cache_dir)
    if not prof.get("compatible"):
        raise ValueError(f"{entry.name}: {prof.get('error', 'not compatible')}")
    a = load(entry, max_rows=max_rows, random_state=random_state,
             min_rows_per_label=min_rows_per_label, label_counts=prof["label_counts"])
    for f in FLAG_FEATURES:
        a.availability[f] = prof["availability"][f]
        a.variants[f] = prof["variants"][f]
        if f in prof["notes"]:
            a.notes[f] = prof["notes"][f]
        else:
            a.notes.pop(f, None)
    return a, prof


def save_upload(raw_dir: Path, filename: str, data_stream, max_bytes: int = MAX_UPLOAD_BYTES) -> Path:
    """Store an uploaded CSV under data/raw/uploaded/ (size-limited, safe name)."""
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).stem)[:80] or "dataset"
    if Path(filename).suffix.lower() != ".csv":
        raise ValueError("Upload a .csv file.")
    folder = Path(raw_dir) / UPLOAD_FOLDER
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{stem}.csv"
    written = 0
    with open(target, "wb") as out:
        while True:
            block = data_stream.read(1 << 20)
            if not block:
                break
            written += len(block)
            if written > max_bytes:
                out.close()
                target.unlink(missing_ok=True)
                raise ValueError(f"File is larger than {max_bytes // 2**20} MB; copy it into data/raw/ instead.")
            out.write(block)
    return target


def main() -> None:
    """`python -m ddos.dataset_loader` — profile every dataset in data/raw/."""
    import argparse

    from .config import load_config

    ap = argparse.ArgumentParser(description=main.__doc__)
    ap.add_argument("--refresh", action="store_true", help="ignore cached profiles")
    args = ap.parse_args()
    cfg = load_config()
    raw = cfg.paths.data_raw
    cache = cfg.paths.data_processed / "profiles"
    entries = discover(raw)
    if not entries:
        print(f"No CSV datasets found in {raw}")
        return
    for e in entries:
        p = profile(e, cache, refresh=args.refresh)
        print(f"\n== {e.name}  [{e.id}]  {e.size_bytes / 1e6:.1f} MB, {len(e.files)} file(s)")
        print(f"   schema: {p['family_name']}")
        if not p.get("compatible"):
            print(f"   NOT COMPATIBLE: {p.get('error')}")
            continue
        print(f"   rows {p['rows']:,} | duplicates {p['duplicate_rows']:,} | missing cells "
              f"{p['missing_cells']:,} | inf cells {p['inf_cells']:,}")
        print(f"   classes: {p['class_counts']}")
        if p["unmapped_labels"]:
            print(f"   UNMAPPED labels (excluded until added to docs/labels.md): {p['unmapped_labels']}")
        levels = {}
        for f, lvl in p["availability"].items():
            levels.setdefault(lvl, []).append(f)
        print("   features: " + ", ".join(f"{k} {len(v)}" for k, v in levels.items())
              + f"  ({p['n_usable_features']}/28 usable)")
        print(f"   time-based split: {'yes' if p['has_timestamp'] else 'no (no timestamps)'} | "
              f"IP-grouped split: {'yes' if p['has_ip_addresses'] else 'no (no IP columns)'}")


if __name__ == "__main__":
    main()
