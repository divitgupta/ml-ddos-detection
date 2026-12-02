# Bundled data

Everything in this folder is committed, so a Codespace has datasets and captures to
work with straight after it is created. Large files are reduced to samples: no file is
over 25 MB, and the repository stays well inside GitHub's limits (100 MB per file).
Full-size downloads you put in `data/raw/` are git-ignored and stay on your machine.

## Flow datasets (`data/raw/`), shown on the Dataset Manager page

| Dataset | Folder / file | Rows | Features (of 28) | Classes | Notes |
|---|---|---:|---:|---|---|
| CIC-DDoS2019 (sample) | `cicddos2019_sample.csv` | 70,000 | 28 | DDoS 54,125 · BENIGN 15,875 | The training default. SYN, UDP, UDP-lag and reflection attacks. |
| CIC-IDS2017, corrected | `cicids2017/` (5 days) | 200,000 | 28 | BENIGN 133,028 · DoS 14,117 · DDoS 8,298 · Other 44,557 | Stratified 40,000-flow sample per day (seed 42, duplicates removed, every attack class kept). Has **timestamps and IP addresses**, so the time-based and IP-grouped splits work. |
| Lab DDoS captures | `lab-ddos-captures/` (train + test) | 68,774 | 28 | DDoS 46,900 · BENIGN 21,874 | This project's controlled testbed (CICFlowMeter export). SYN, low-rate SYN, UDP and **ICMP** floods. Has timestamps and IPs (lab addresses 10.0.0.x). |
| Cloud DDoS attacks (AIS) | `ais_cloud_ddos.csv` | 52,318 | 25 | DDoS 26,892 · BENIGN 25,426 | CICFlowMeter layout. |
| Flooding-based DDoS, multi-class | `flooding_ddos_multiclass.csv` | 123,707 | 22 | DDoS 107,088 · BENIGN 16,619 | Window-aggregated features, not per-flow. UDP, SYN, ACK, HTTP and **ICMP** floods. |
| DDoS-SDN 2025 (binary) | `ddos_sdn_2025.csv` | 200,378 | 8 | DDoS 154,301 · BENIGN 46,077 | Only 8 CICFlowMeter columns; best used with the *impute + missing indicators* strategy. |

Label mapping for all of them: [docs/labels.md](../docs/labels.md). Training still uses
the CIC-DDoS2019 sample by default (the reported results come from it); pick other
datasets on the Model Training page. ICMP floods stay "unseen" for the default models
until a run includes the lab or flooding dataset.

## PCAP captures (`data/pcaps/`), shown on the PCAP Analysis page

| File | Packets | What it is |
|---|---:|---|
| `lab/lab_syn_30s.pcap` | first 30 s | Lab SYN flood (testbed, 10.0.0.x) |
| `lab/lab_lowrate_30s.pcap` | first 30 s | Lab low-rate SYN flood |
| `lab/lab_udp_30s.pcap` | first 30 s | Lab UDP flood |
| `lab/lab_icmp_30s.pcap` | first 30 s | Lab ICMP flood |
| `reflection/amp.TCP.reflection.SYNACK.pcap` | 8,000 | TCP SYN-ACK reflection |
| `reflection/amp.UDP.DNSANY.pcap` | 12,000 | DNS ANY amplification |
| `reflection/amp.UDP.isakmp.pcap` | 3,984 | ISAKMP amplification |
| `reflection/amp.UDP.memcached.ntp.cldap.pcap` | first 10,000 | Memcached / NTP / CLDAP amplification |
| `benign_control.pcap` | 357 | Benign control traffic (documentation addresses) |

The lab captures are the first 30 seconds of the test captures behind
`lab-ddos-captures/test.csv`; `editcap` trimmed them to keep each under 10 MB.
Captures contain no labels, so the PCAP page shows **model predictions only**.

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
- **Cloud DDoS (AIS)**, **Flooding-based DDoS multi-class**, **DDoS-SDN 2025** and the
  **amp.\*** reflection captures: public research datasets. Add their citations here
  before publishing results that use them.

The CIC datasets may be redistributed with a citation. The repository is private; check
each source's terms before making it public.
