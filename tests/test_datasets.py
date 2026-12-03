"""Multiple-dataset ingestion: discovery, schema detection, profiling, canonical
mapping, label normalisation, combining strategies and export."""

import io
import json
import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ddos import dataset_loader as dl  # noqa: E402
from ddos import dataset_preprocessor as dp  # noqa: E402
from ddos.feature_extractor import FLAG_FEATURES  # noqa: E402
from ddos.features import (  # noqa: E402
    APPROXIMATE,
    DERIVED,
    FEATURE_COLUMNS_V2,
    NATIVE,
    UNAVAILABLE,
)

# ---------------------------------------------------------------- fixture files


def cic_row(i, label="BENIGN", proto=6, fwd=3, bwd=2, syn=0, ack=1):
    dur_us = 1000.0 * (i + 1)
    fb, bb = 100.0 * fwd, 50.0 * bwd
    d = dur_us / 1e6
    return {
        "Protocol": proto, "Flow Duration": dur_us,
        "Total Fwd Packets": fwd, "Total Backward Packets": bwd,
        "Fwd Packets Length Total": fb, "Bwd Packets Length Total": bb,
        "Flow Bytes/s": (fb + bb) / d, "Flow Packets/s": (fwd + bwd) / d,
        "Flow IAT Mean": dur_us / 4, "Flow IAT Std": 10.0, "Flow IAT Max": dur_us / 2, "Flow IAT Min": 1.0,
        "Fwd Packets/s": fwd / d, "Bwd Packets/s": bwd / d,
        "Packet Length Min": 0.0, "Packet Length Max": 100.0,
        "Packet Length Mean": (fb + bb) / (fwd + bwd), "Packet Length Std": 40.0,
        "FIN Flag Count": 0, "SYN Flag Count": syn, "RST Flag Count": 0, "PSH Flag Count": 0,
        "ACK Flag Count": ack, "Avg Packet Size": 99.0, "Label": label,
    }


RENAME_2017 = {
    "Protocol": " Protocol", "Flow Duration": " Flow Duration", "Total Fwd Packets": " Total Fwd Packets",
    "Total Backward Packets": " Total Backward Packets",
    "Fwd Packets Length Total": "Total Length of Fwd Packets",
    "Bwd Packets Length Total": " Total Length of Bwd Packets",
    "Flow Packets/s": " Flow Packets/s", "Packet Length Min": " Min Packet Length",
    "Packet Length Max": " Max Packet Length", "Label": " Label",
}
RENAME_2018 = {
    "Total Fwd Packets": "Tot Fwd Pkts", "Total Backward Packets": "Tot Bwd Pkts",
    "Fwd Packets Length Total": "TotLen Fwd Pkts", "Bwd Packets Length Total": "TotLen Bwd Pkts",
    "Flow Bytes/s": "Flow Byts/s", "Flow Packets/s": "Flow Pkts/s",
    "Fwd Packets/s": "Fwd Pkts/s", "Bwd Packets/s": "Bwd Pkts/s",
    "Packet Length Min": "Pkt Len Min", "Packet Length Max": "Pkt Len Max",
    "Packet Length Mean": "Pkt Len Mean", "Packet Length Std": "Pkt Len Std",
    "FIN Flag Count": "FIN Flag Cnt", "SYN Flag Count": "SYN Flag Cnt", "RST Flag Count": "RST Flag Cnt",
    "PSH Flag Count": "PSH Flag Cnt", "ACK Flag Count": "ACK Flag Cnt", "Avg Packet Size": "Pkt Size Avg",
}


def write_cic2019(path, labels=("Benign", "Syn", "DrDoS_NTP", "UDP-lag", "TFTP", "Benign")):
    rows = [dict(cic_row(i, lab, proto=6 if lab in ("Benign", "Syn") else 17,
                         syn=int(lab == "Syn")), **{"Class": "Benign" if lab == "Benign" else "Attack"})
            for i, lab in enumerate(labels)]
    df = pd.DataFrame(rows)
    df.insert(0, "Unnamed: 0", range(len(df)))
    df.to_csv(path, index=False)


def write_cic2017(path):
    # The en dash is written as cp1252 byte 0x96, exactly like the real CIC-IDS2017 files.
    labels = ["BENIGN", "BENIGN", "DDoS", "DoS Hulk", "PortScan", "Web Attack – Brute Force"]
    rows = [cic_row(i, lab) for i, lab in enumerate(labels)]
    rows.append(dict(rows[0]))                              # one duplicate row
    df = pd.DataFrame(rows).rename(columns=RENAME_2017)
    df.loc[1, "Flow Bytes/s"] = float("inf")                # CIC-IDS2017 has Infinity rates
    df.loc[2, "Flow IAT Std"] = None                        # and some missing cells
    df.insert(0, " Timestamp", "7/7/2017 3:30:00 PM")
    df.insert(0, " Destination IP", "192.168.10.50")
    df.insert(0, " Source IP", "172.16.0.1")
    df.to_csv(path, index=False, encoding="cp1252")


def write_cse2018(path):
    labels = ["Benign", "DDOS attack-HOIC", "Infilteration", "DoS attacks-Slowloris"]
    df = pd.DataFrame([cic_row(i, lab) for i, lab in enumerate(labels)]).rename(columns=RENAME_2018)
    df.insert(0, "Timestamp", "02/03/2018 08:47:38")
    header_row = pd.DataFrame([dict(zip(df.columns, df.columns))])
    pd.concat([df.iloc[:2], header_row, df.iloc[2:]]).to_csv(path, index=False)


UNSW_ROWS = [
    # dur, proto, spkts, dpkts, sbytes, dbytes, sinpkt, dinpkt, sjit, djit, smean, dmean, attack_cat, label
    (0.5, "tcp", 6, 4, 600, 2000, 50.0, 60.0, 5.0, 6.0, 100, 500, "Normal", 0),
    (0.01, "udp", 2, 0, 264, 0, 5.0, 0.0, 0.0, 0.0, 132, 0, "DoS", 1),
    (1.2, "tcp", 10, 8, 1200, 900, 80.0, 90.0, 1.0, 2.0, 120, 112, "Exploits", 1),
    (0.0, "unas", 1, 0, 200, 0, 0.0, 0.0, 0.0, 0.0, 200, 0, "Generic", 1),   # 1 packet
]


def write_unsw(path):
    cols = ["dur", "proto", "spkts", "dpkts", "sbytes", "dbytes", "sinpkt", "dinpkt",
            "sjit", "djit", "smean", "dmean", "attack_cat", "label"]
    df = pd.DataFrame(UNSW_ROWS, columns=cols)
    df.insert(0, "id", range(1, len(df) + 1))
    df.to_csv(path, index=False)


def write_unsw_raw(path):
    lines = []
    for i, r in enumerate(UNSW_ROWS[:3]):
        vals = dict.fromkeys(dl.UNSW_RAW_COLUMNS, 0)
        vals.update(srcip="59.166.0.0", sport=1390 + i, dstip="149.171.126.6", dsport=53,
                    proto=r[1], dur=r[0], Spkts=r[2], Dpkts=r[3], sbytes=r[4], dbytes=r[5],
                    Sintpkt=r[6], Dintpkt=r[7], Sjit=r[8], Djit=r[9], smeansz=r[10], dmeansz=r[11],
                    Stime=1421927414 + i, attack_cat="" if r[12] == "Normal" else r[12], Label=r[13])
        lines.append(",".join(str(vals[c]) for c in dl.UNSW_RAW_COLUMNS))
    Path(path).write_text("\n".join(lines) + "\n")


@pytest.fixture
def raw(tmp_path):
    raw = tmp_path / "raw"
    (raw / "cicids2017").mkdir(parents=True)
    write_cic2019(raw / "cicddos2019_mini.csv")
    write_cic2017(raw / "cicids2017" / "Friday.csv")
    write_cic2017(raw / "cicids2017" / "Thursday.csv")
    write_cse2018(raw / "cse2018.csv")
    write_unsw(raw / "unsw_training.csv")
    write_unsw_raw(raw / "UNSW-NB15_1.csv")
    pd.DataFrame({"a": [1, 2], "b": [3, 4]}).to_csv(raw / "random_table.csv", index=False)
    return raw


def entry(raw, ds_id):
    e = dl.get_entry(raw, ds_id)
    assert e is not None, ds_id
    return e


# ---------------------------------------------------------------- discovery + detection

def test_discover_one_dataset_per_file_or_folder(raw):
    ids = {e.id: e for e in dl.discover(raw)}
    assert set(ids) == {"cicddos2019-mini", "cicids2017", "cse2018", "unsw-training",
                        "unsw-nb15-1", "random-table"}
    assert len(ids["cicids2017"].files) == 2


def test_a_folder_with_train_and_test_files_offers_each_half(tmp_path):
    folder = tmp_path / "raw" / "lab"
    folder.mkdir(parents=True)
    for name in ("train.csv", "test.csv"):
        (folder / name).write_text("Flow Duration,Label\n1,BENIGN\n")
    entries = {e.id: e for e in dl.discover(tmp_path / "raw")}
    assert set(entries) == {"lab", "lab-train", "lab-test"}
    assert len(entries["lab"].files) == 2
    assert [f.name for f in entries["lab-train"].files] == ["train.csv"]
    assert [f.name for f in entries["lab-test"].files] == ["test.csv"]


def test_schema_family_detection(raw):
    fam = {e.id: dl.entry_family(e) for e in dl.discover(raw)}
    assert fam == {
        "cicddos2019-mini": "cicflowmeter-2019", "cicids2017": "cicflowmeter-2017",
        "cse2018": "cicflowmeter-2018", "unsw-training": "unsw-nb15",
        "unsw-nb15-1": "unsw-nb15", "random-table": "unknown",
    }


def test_incompatible_schema_is_reported(raw, tmp_path):
    prof = dl.profile(entry(raw, "random-table"), tmp_path / "profiles")
    assert prof["compatible"] is False and "No known flow-feature columns" in prof["error"]


# ---------------------------------------------------------------- profiling

def test_profile_cicids2017_folder(raw, tmp_path):
    p = dl.profile(entry(raw, "cicids2017"), tmp_path / "profiles")
    assert p["compatible"] and p["rows"] == 14                     # 2 files x 7 rows
    assert p["duplicate_rows"] == 8      # 1 repeated row in each file + the second file repeats the first (6 unique rows)
    assert p["inf_cells"] == 2 and p["missing_cells"] == 2
    assert p["class_counts"] == {"BENIGN": 6, "DDoS": 2, "DoS": 2, "Other Attack": 4}
    assert p["unmapped_labels"] == {}
    assert any("Web Attack" in k for k in p["label_counts"])       # cp1252 dash decoded safely
    assert p["has_timestamp"] and p["has_ip_addresses"]
    assert p["n_usable_features"] == 28
    assert p["availability"]["syn_count"] == APPROXIMATE           # 0/1 presence
    assert p["variants"]["syn_count"] == "presence-0/1"
    assert p["mapped_columns"]["fwd_bytes_total"] == "Total Length of Fwd Packets"
    assert "Source IP" in p["unused_columns"]


def test_profile_cse2018_drops_repeated_header_and_parses_day_first(raw, tmp_path):
    e = entry(raw, "cse2018")
    p = dl.profile(e, tmp_path / "profiles")
    assert p["rows"] == 4
    assert p["class_counts"] == {"BENIGN": 1, "DDoS": 1, "Other Attack": 1, "DoS": 1}
    a = dl.load(e)
    expected = pd.Timestamp("2018-03-02 08:47:38").timestamp()      # 2 March, not 3 February
    assert a.meta["__timestamp"].iloc[0] == pytest.approx(expected)


def test_profile_is_cached_and_refreshed_on_change(raw, tmp_path):
    cache = tmp_path / "profiles"
    e = entry(raw, "cicddos2019-mini")
    p1 = dl.profile(e, cache)
    assert (cache / "cicddos2019-mini.json").exists()
    assert dl.profile(e, cache) == p1
    write_cic2019(raw / "cicddos2019_mini.csv", labels=("Benign", "Syn", "Syn", "Syn", "Benign", "TFTP", "UDP"))
    p2 = dl.profile(entry(raw, "cicddos2019-mini"), cache)
    assert p2["rows"] == 7 and p2["signature"] != p1["signature"]


def test_class_imbalance_reported(raw, tmp_path):
    p = dl.profile(entry(raw, "cicddos2019-mini"), tmp_path / "profiles")
    assert p["imbalance"]["benign_fraction"] == pytest.approx(2 / 6, abs=1e-3)
    assert p["imbalance"]["attack_fraction"] == pytest.approx(4 / 6, abs=1e-3)


# ---------------------------------------------------------------- UNSW-NB15 canonical mapping

EXPECTED_UNSW = {
    NATIVE: {"flow_duration", "fwd_packets", "bwd_packets", "is_tcp", "is_udp", "is_icmp"},
    DERIVED: {"flow_packets_per_s", "fwd_packets_per_s", "bwd_packets_per_s", "udp_packet_count"},
    APPROXIMATE: {"flow_bytes_per_s", "fwd_bytes_total", "bwd_bytes_total", "pkt_len_mean",
                  "avg_packet_size", "udp_byte_rate", "flow_iat_mean", "flow_iat_std"},
    UNAVAILABLE: {"pkt_len_std", "pkt_len_max", "pkt_len_min", "syn_count", "ack_count", "fin_count",
                  "rst_count", "psh_count", "flow_iat_max", "flow_iat_min"},
}


def test_unsw_availability_matrix(raw):
    a = dl.load(entry(raw, "unsw-training"))
    got = {lvl: {f for f, v in a.availability.items() if v == lvl} for lvl in EXPECTED_UNSW}
    assert got == EXPECTED_UNSW
    assert sum(len(v) for v in EXPECTED_UNSW.values()) == 28
    X = a.features
    assert list(X.columns) == FEATURE_COLUMNS_V2
    assert X.loc[0, "flow_packets_per_s"] == pytest.approx(10 / 0.5)
    assert X.loc[0, "flow_iat_mean"] == pytest.approx((50 * 6 + 60 * 4) / 10 / 1000)   # ms -> s
    assert X.loc[1, "udp_packet_count"] == 2 and X.loc[0, "udp_packet_count"] == 0
    assert tuple(X.loc[3, ["is_tcp", "is_udp", "is_icmp"]]) == (0, 0, 0)               # 'unas' = other
    assert a.labels["label_class"].tolist() == ["BENIGN", "DoS", "Other Attack", "Other Attack"]


def test_unsw_headerless_raw_file(raw, tmp_path):
    cols, has_header = dl.file_columns(raw / "UNSW-NB15_1.csv")
    assert not has_header and cols == dl.UNSW_RAW_COLUMNS
    p = dl.profile(entry(raw, "unsw-nb15-1"), tmp_path / "profiles")
    assert p["compatible"] and p["rows"] == 3
    assert p["class_counts"] == {"BENIGN": 1, "DoS": 1, "Other Attack": 1}  # empty attack_cat + label 0
    assert p["has_timestamp"] and p["has_ip_addresses"]


# ---------------------------------------------------------------- labels

def test_label_normalisation_table():
    raw = pd.Series(["BENIGN", "Benign", "Syn", "DrDoS_NTP", "UDPLag", "DDoS", "DoS Hulk",
                     "DDOS attack-LOIC-UDP", "Web Attack � XSS", "Infilteration", "Normal", "Worms"])
    out = dp.normalize_labels(raw)
    assert out["label_class"].tolist() == [
        "BENIGN", "BENIGN", "DDoS", "DDoS", "DDoS", "DDoS", "DoS",
        "DDoS", "Other Attack", "Other Attack", "BENIGN", "Other Attack"]
    assert out.loc[2, "attack_family"] == "SYN flood"
    assert out.loc[3, "attack_family"] == "Reflection: NTP"
    assert out.loc[7, "attack_family"] == "UDP flood"
    assert out["label_original"].tolist() == raw.tolist()          # original always kept


def test_unknown_label_is_flagged_not_merged(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    write_cic2019(raw / "odd.csv", labels=("Benign", "Mystery Attack", "Syn"))
    p = dl.profile(dl.get_entry(raw, "odd"), None)
    assert p["unmapped_labels"] == {"Mystery Attack": 1}
    assert p["class_counts"]["Unknown"] == 1


def test_labels_markdown_lists_every_rule():
    md = dp.labels_markdown()
    assert "| Infilteration | Other Attack |" in md and "| DDOS attack-LOIC-UDP | DDoS | UDP flood" in md


# ---------------------------------------------------------------- combining

def _adapted(raw, *ids):
    return {i: dl.load_profiled(entry(raw, i), None)[0] for i in ids}


def test_intersection_of_cicflowmeter_layouts_keeps_all_28(raw):
    ds = _adapted(raw, "cicddos2019-mini", "cicids2017", "cse2018")
    plan = dp.plan_combination(ds, dp.INTERSECTION)
    assert plan.features == FEATURE_COLUMNS_V2 and plan.dropped == {} and plan.indicators == []


def test_flag_counts_and_flag_presence_combine_as_presence(raw):
    import copy
    ds = _adapted(raw, "cicddos2019-mini", "cicids2017")
    counts = copy.deepcopy(ds["cicids2017"])            # a dataset that counts flags (lab / corrected CIC-IDS2017)
    for f in FLAG_FEATURES:
        counts.variants[f] = dp.CANONICAL
    counts.features["syn_count"] = 3.0
    counts.features["ack_count"] = 0.0
    ds["cicids2017"] = counts
    plan = dp.plan_combination(ds, dp.INTERSECTION)
    assert plan.features == FEATURE_COLUMNS_V2 and plan.dropped == {}
    assert all(plan.variants[f] == "presence-0/1" for f in FLAG_FEATURES)
    assert plan.converted["syn_count"] == ["cicids2017"]
    df, _ = dp.combine(ds, dp.INTERSECTION)
    part = df[df["__dataset"] == "cicids2017"]
    assert set(part["syn_count"]) == {1.0} and set(part["ack_count"]) == {0.0}
    assert set(df["syn_count"].dropna()) <= {0.0, 1.0}


def test_intersection_cic_with_unsw_drops_incompatible_definitions(raw):
    ds = _adapted(raw, "cicddos2019-mini", "unsw-training")
    plan = dp.plan_combination(ds, dp.INTERSECTION)
    assert plan.features == ["flow_duration", "flow_packets_per_s", "fwd_packets", "bwd_packets",
                             "udp_packet_count", "fwd_packets_per_s", "bwd_packets_per_s",
                             "is_tcp", "is_udp", "is_icmp"]
    assert plan.dropped["fwd_bytes_total"].startswith("definitions differ")
    assert plan.dropped["flow_iat_mean"].startswith("definitions differ")
    assert plan.dropped["syn_count"] == "unavailable in unsw-training"
    assert plan.warning is None


def test_impute_strategy_keeps_more_with_indicators_and_warning(raw):
    ds = _adapted(raw, "cicddos2019-mini", "unsw-training")
    plan = dp.plan_combination(ds, dp.IMPUTE)
    assert len(plan.features) == 20
    assert "syn_count" in plan.features and "syn_count__missing" in plan.indicators
    assert "fwd_bytes_total" not in plan.features          # different definitions are never mixed
    assert plan.warning == dp.LEAKAGE_WARNING
    df, _ = dp.combine(ds, dp.IMPUTE)
    unsw = df[df["__dataset"] == "unsw-training"]
    assert (unsw["syn_count__missing"] == 1).all() and unsw["syn_count"].isna().all()


def test_combined_frame_columns_and_min_packets(raw):
    ds = _adapted(raw, "cicddos2019-mini", "unsw-training")
    df, plan = dp.combine(ds, dp.INTERSECTION)
    assert list(df.columns[: len(plan.features)]) == plan.features
    for c in ("label_original", "label_class", "attack_family", "__dataset"):
        assert c in df.columns and c not in plan.features
    assert (df["__dataset"] == "unsw-training").sum() == 3     # the 1-packet flow is dropped
    assert (df["__dataset"] == "cicddos2019-mini").sum() == 6


def test_export_writes_csv_and_config(raw, tmp_path):
    ds = _adapted(raw, "cicddos2019-mini", "cicids2017")
    df, plan = dp.combine(ds)
    paths = dp.export_combined(df, plan, ds, tmp_path / "out", "cic mix")
    assert Path(paths["csv"]).name == "cic_mix.csv"
    assert len(pd.read_csv(paths["csv"])) == len(df)
    cfg = json.loads(Path(paths["config"]).read_text())
    assert cfg["combine"]["n_features"] == 28
    assert set(cfg["availability"]) == {"cicddos2019-mini", "cicids2017"}
    assert cfg["label_classes"]["BENIGN"] == 2 + 6


# ---------------------------------------------------------------- uploads

def test_save_upload_size_limit_and_safe_name(tmp_path):
    raw = tmp_path / "raw"
    p = dl.save_upload(raw, "../my data!.csv", io.BytesIO(b"a,b\n1,2\n"))
    assert p == raw / "uploaded" / "my_data_.csv" and p.read_text() == "a,b\n1,2\n"
    with pytest.raises(ValueError, match="larger than"):
        dl.save_upload(raw, "big.csv", io.BytesIO(b"x" * 2048), max_bytes=1024)
    assert not (raw / "uploaded" / "big.csv").exists()
    with pytest.raises(ValueError, match=".csv"):
        dl.save_upload(raw, "data.xlsx", io.BytesIO(b"x"))
    assert dl.get_entry(raw, "uploaded-my-data") is not None


# ---------------------------------------------------------------- the real CIC-DDoS2019 sample

REAL = ROOT / "data" / "raw"
needs_sample = pytest.mark.skipif(not (REAL / "cicddos2019_sample.csv").exists(),
                                  reason="CIC-DDoS2019 sample not present")


@needs_sample
def test_real_sample_profile(tmp_path):
    e = dl.get_entry(REAL, "cicddos2019-sample")
    p = dl.profile(e, tmp_path)
    assert p["family"] == "cicflowmeter-2019" and p["rows"] == 70_000
    assert p["duplicate_rows"] == 211
    assert p["class_counts"] == {"DDoS": 54_125, "BENIGN": 15_875}
    assert p["unmapped_labels"] == {}
    assert p["protocol_values"] == {"17": 50_787, "6": 18_931, "0": 282}
    assert not p["has_timestamp"] and not p["has_ip_addresses"]
    assert p["availability"]["fin_count"] == APPROXIMATE


@needs_sample
def test_real_sample_stratified_load_keeps_rare_labels(tmp_path):
    e = dl.get_entry(REAL, "cicddos2019-sample")
    a, p = dl.load_profiled(e, tmp_path, max_rows=5_000, random_state=0)
    got = a.labels["label_original"].value_counts()
    assert got["WebDDoS"] == 8 and got["UDPLag"] == 7               # rare labels kept whole
    assert 5_000 < len(a.features) < 70_000
    again, _ = dl.load_profiled(e, tmp_path, max_rows=5_000, random_state=0)
    assert again.features.equals(a.features)                        # reproducible
