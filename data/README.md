# Bundled data

Everything in this folder is committed, so a Codespace has datasets and captures to
work with straight after it is created. Large files are reduced to samples: no file is
over 25 MB among the datasets, no capture is over 64 MB, and the repository stays
inside GitHub's limits (100 MB per file, about 400 MB in total).
Full-size downloads you put in `data/raw/` are git-ignored and stay on your machine.

## Flow datasets (`data/raw/`), shown on the Dataset Manager page

| Dataset | Folder / file | Rows | Features (of 28) | Classes | Notes |
|---|---|---:|---:|---|---|
| CIC-DDoS2019 (sample) | `cicddos2019_sample.csv` | 70,000 | 28 | DDoS 54,125 · BENIGN 15,875 | In the default training mix. SYN, UDP, UDP-lag and reflection attacks. |
| CIC-IDS2017, corrected | `cicids2017/` (5 days) | 200,000 | 28 | BENIGN 133,028 · DoS 14,117 · DDoS 8,298 · Other 44,557 | Stratified 40,000-flow sample per day (seed 42, duplicates removed, every attack class kept). Has **timestamps and IP addresses**, so the time-based and IP-grouped splits work. |
| Lab DDoS captures | `lab-ddos-captures/` (train + test) | 68,774 | 28 | DDoS 46,900 · BENIGN 21,874 | This project's controlled testbed (CICFlowMeter export). SYN, low-rate SYN, UDP and **ICMP** floods. Has timestamps and IPs (lab addresses 10.0.0.x). |
| Cloud DDoS attacks (AIS) | `ais_cloud_ddos.csv` | 52,318 | 25 | DDoS 26,892 · BENIGN 25,426 | CICFlowMeter layout. |
| Flooding-based DDoS, multi-class | `flooding_ddos_multiclass.csv` | 123,707 | 22 | DDoS 107,088 · BENIGN 16,619 | Window-aggregated features, not per-flow. UDP, SYN, ACK, HTTP and **ICMP** floods. |
| DDoS-SDN 2025 (binary) | `ddos_sdn_2025.csv` | 200,378 | 8 | DDoS 154,301 · BENIGN 46,077 | Only 8 CICFlowMeter columns; best used with the *impute + missing indicators* strategy. |

Label mapping for all of them: [docs/labels.md](../docs/labels.md).

**The default training mix** (`config/training.yaml`) is CIC-DDoS2019 + the lab captures'
**train** recording (`lab-ddos-captures-train`) + CIC-IDS2017. A folder holding
`train.csv` and `test.csv` also appears as `<folder>-train` and `<folder>-test`, so
training can leave the lab's separately recorded **test** half (and the
`data/pcaps/lab/test_*.pcap` files it came from) unseen for the real-capture check.
The CIC-DDoS2019-only models (the poster and paper numbers) come back with
`datasets: [cicddos2019-sample]`; see [docs/results.md](../docs/results.md).

## PCAP captures (`data/pcaps/`), shown on the PCAP Analysis page

| Folder / file | Packets | What it is |
|---|---:|---|
| `lab/train_{syn,lowrate,udp,icmp}.pcap` | 47k–84k each, ~3 min | Lab SYN, low-rate SYN, UDP and ICMP floods (testbed, 10.0.0.x); the source of `lab-ddos-captures/train.csv` |
| `lab/test_{syn,lowrate,udp,icmp}.pcap` | 29k–52k each, ~2 min | The same four floods, recorded separately; the source of `lab-ddos-captures/test.csv` |
| `reflection/amp.TCP.reflection.SYNACK.pcap` | 8,000 | TCP SYN-ACK reflection |
| `reflection/amp.UDP.DNSANY.pcap` | 12,000 | DNS ANY amplification |
| `reflection/amp.UDP.isakmp.pcap` | 3,984 | ISAKMP amplification |
| `reflection/amp.UDP.memcached.ntp.cldap.pcap` | 29,000 | Memcached / NTP / CLDAP amplification |
| `malware/dridex/2020-*-Dridex-infection-traffic.pcap` (5) | 5k–13k each | Dridex banking-trojan infection traffic: **not DDoS**, useful to check false positives |
| `malware/ursnif/Ursnif-traffic-example-{1..5}.pcap` | 1.4k–7.8k each | Ursnif infection traffic: **not DDoS** |
| `benign_control.pcap` | 357 | Benign control traffic (documentation addresses) |

**The malware captures are stored headers-only.** `editcap -s 128` keeps the first 128 bytes
of every packet, so the Dridex and Ursnif executables they carried are no longer in the
files. TShark still reports every packet's original length, so the dashboard extracts
exactly the same 28 features as from the full captures (checked field by field on
`2020-09-29`); only Wireshark's payload view is lost. The originals stay in your local
analysis folders. A test fails if an executable or a full-payload capture appears there.

Captures contain no labels, so the PCAP page shows **model predictions only**. Four lab
captures are over 50 MB; GitHub accepts files up to 100 MB.

## Sources and citation

- **CIC-DDoS2019**: I. Sharafaldin, A. H. Lashkari, S. Hakak, A. A. Ghorbani,
  "Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy",
  ICCST 2019. Canadian Institute for Cybersecurity, University of New Brunswick.
- **CIC-IDS2017**: I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, "Toward Generating a New
  Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.
  Corrected labels and flows: G. Engelen, V. Rimmer, W. Joosen, "Troubleshooting an
  Intrusion Detection Dataset: the CICIDS2017 Case Study", IEEE SPW 2021.
- **Lab DDoS captures** and **benign_control.pcap**: generated for this project in a
  controlled test network.
- **Dridex and Ursnif traffic**: public malware-traffic analysis exercises (e.g.
  malware-traffic-analysis.net); used here headers-only.
- **Cloud DDoS (AIS)**, **Flooding-based DDoS multi-class**, **DDoS-SDN 2025** and the
  **amp.\*** reflection captures: public research datasets. Add their citations here
  before publishing results that use them.

The CIC datasets may be redistributed with a citation. The repository is private; check
each source's terms before making it public.
