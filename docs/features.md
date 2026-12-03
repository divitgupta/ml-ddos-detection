# Canonical flow-feature schema (v2, 28 features)

Every model in the registry (except the v1 threshold baseline) reads exactly these
28 features, in this order. The list lives in one place,
`ddos.features.FEATURE_COLUMNS_V2`, and a test checks that it has 28 entries.
The dashboard reads the names, units and order from `/api/schema`, so nothing
else hard-codes them.

A **flow** is one conversation between two endpoints: the bidirectional
5-tuple (source IP, destination IP, source port, destination port, protocol).
The first packet seen decides the direction: its sender is the *forward* side
and the replies are *backward*.

Units are seconds (s) and bytes (B). **Packet lengths are payload bytes**
(TCP/UDP payload, not the whole frame), which matches CICFlowMeter. ICMP and
other protocols count **0 payload bytes**, also as in CICFlowMeter (its export of
the lab captures has 0 bytes for every ICMP flow).

## The 28 features

| # | Group | Feature | Unit | Definition |
|---|---|---|---|---|
| 1 | Flow | `flow_duration` | s | Time from the first to the last packet of the flow |
| 2 | Flow | `flow_packets_per_s` | pkt/s | All packets in both directions / duration |
| 3 | Flow | `flow_bytes_per_s` | B/s | All payload bytes in both directions / duration |
| 4 | Flow | `fwd_packets` | pkt | Packets sent by the flow initiator |
| 5 | Flow | `bwd_packets` | pkt | Packets sent back to the initiator |
| 6 | Flow | `fwd_bytes_total` | B | Payload bytes from the initiator |
| 7 | Flow | `bwd_bytes_total` | B | Payload bytes back to the initiator |
| 8 | Packet | `pkt_len_mean` | B | Mean payload length over all packets |
| 9 | Packet | `pkt_len_std` | B | Sample standard deviation of payload length |
| 10 | Packet | `pkt_len_max` | B | Largest payload in the flow |
| 11 | Packet | `pkt_len_min` | B | Smallest payload in the flow |
| 12 | Packet | `avg_packet_size` | B | Total payload bytes / total packets |
| 13 | TCP flags | `syn_count` | count | Packets with the TCP SYN flag |
| 14 | TCP flags | `ack_count` | count | Packets with the TCP ACK flag |
| 15 | TCP flags | `fin_count` | count | Packets with the TCP FIN flag |
| 16 | TCP flags | `rst_count` | count | Packets with the TCP RST flag |
| 17 | TCP flags | `psh_count` | count | Packets with the TCP PSH flag |
| 18 | UDP | `udp_packet_count` | pkt | Packets in the flow if it is UDP, else 0 |
| 19 | UDP | `udp_byte_rate` | B/s | Flow bytes/s if the flow is UDP, else 0 |
| 20 | Timing | `flow_iat_mean` | s | Mean gap between consecutive packets (inter-arrival time) |
| 21 | Timing | `flow_iat_std` | s | Sample standard deviation of the gaps |
| 22 | Timing | `flow_iat_max` | s | Longest gap between consecutive packets |
| 23 | Timing | `flow_iat_min` | s | Shortest gap between consecutive packets |
| 24 | Rates | `fwd_packets_per_s` | pkt/s | Forward packets / duration |
| 25 | Rates | `bwd_packets_per_s` | pkt/s | Backward packets / duration |
| 26 | Protocol | `is_tcp` | 0/1 | IP protocol number 6 |
| 27 | Protocol | `is_udp` | 0/1 | IP protocol number 17 |
| 28 | Protocol | `is_icmp` | 0/1 | IP protocol number 1 |

Group sizes: Flow 7 + Packet 5 + TCP flags 5 + UDP 2 + Timing 4 + Rates 2 + Protocol 3 = **28**.

### What is deliberately *not* a feature

- **IP addresses and ports.** They are kept with each flow as metadata (for the
  alerts table and for naming the service: port 443 → HTTPS), but a model never
  sees them. Otherwise a model could learn "attacks come from 203.0.113.x" or
  "port 9443 is the UPI API", which says nothing about the traffic itself.
- **Industry profile, service name and flow origin** (`synthetic-normal`,
  `injected-attack`, `captured`, `pcap`). These are labels for the dashboard only.
- **Active connections** and anything else that needs state across windows.
  CIC-DDoS2019 has no column to train it from.

## Protocol encoding

Every source is converted to the **IANA protocol number** first, and only then
one-hot encoded:

| Source | Raw value | Converted to |
|---|---|---|
| CICFlowMeter (2017 / 2018 / 2019) | `6`, `17`, `1` | 6, 17, 1 (already IANA) |
| UNSW-NB15 | `tcp`, `udp`, `icmp` | 6, 17, 1 |
| TShark (live capture, PCAP) | `ip.proto` (IPv4) or `ipv6.nxt` (IPv6) | already IANA |

Then `is_tcp = (protocol == 6)`, `is_udp = (protocol == 17)` and
`is_icmp = (protocol == 1)`. Anything else, such as `0` (HOPOPT), `58`
(ICMPv6) or UNSW's `arp`, sets all three to 0 and is counted as "other".

`ddos.features.to_iana_protocol` and `protocol_one_hot` do this, and the tests
cover 6, 17, 1, 0, 58 and the UNSW strings. The Dataset Manager shows the raw
protocol values found in each file, so an unexpected encoding is visible before
training. The CIC-DDoS2019 sample contains TCP (6), UDP (17) and 282 rows of
`0`. It has **no ICMP rows**; the lab captures supply the ICMP floods in the
default training mix.

## Availability per dataset

Datasets are mapped into this schema **before** they are combined. Each
adapter marks every feature as one of:

- **native**: the dataset has the same measurement;
- **derived**: computed exactly from other columns (e.g. packets / duration);
- **approximate**: close but not identical (e.g. byte counts that include headers);
- **unavailable**: cannot be computed; left as missing.

| Feature | CIC-DDoS2019 / CICIDS2017 / CSE-CIC-IDS2018 | UNSW-NB15 |
|---|---|---|
| `flow_duration` | native | native (`dur`) |
| `flow_packets_per_s` | native | derived |
| `flow_bytes_per_s` | native | approximate (bytes include headers) |
| `fwd_packets`, `bwd_packets` | native | native (`spkts`, `dpkts`) |
| `fwd_bytes_total`, `bwd_bytes_total` | native | approximate (`sbytes`, `dbytes` include headers) |
| `pkt_len_mean` | native | approximate (packet-weighted `smean`/`dmean`) |
| `pkt_len_std`, `pkt_len_max`, `pkt_len_min` | native | unavailable |
| `avg_packet_size` | derived (total payload / total packets) | approximate |
| TCP flag counts (5) | approximate: stored as 0/1 presence | unavailable |
| `udp_packet_count` | derived from protocol | derived |
| `udp_byte_rate` | derived from protocol | approximate |
| `flow_iat_mean` | native (µs → s) | approximate (packet-weighted `sinpkt`/`dinpkt`, ms → s) |
| `flow_iat_std` | native (µs → s) | approximate (jitter `sjit`/`djit` as a spread estimate) |
| `flow_iat_max`, `flow_iat_min` | native (µs → s) | unavailable |
| `fwd_packets_per_s`, `bwd_packets_per_s` | native | derived |
| `is_tcp`, `is_udp`, `is_icmp` | native | native (`proto` string → IANA) |

CICFlowMeter column names differ between releases (`Total Fwd Packets` in
2017/2019, `Tot Fwd Pkts` in 2018). `feature_extractor.CICFLOWMETER_ALIASES`
maps every spelling, and CICFlowMeter times are converted from microseconds to
seconds.

### Combining datasets

In **Dataset Manager → Combine** (or `combine_strategy` in `config/training.yaml`):

- **Canonical intersection** (default) keeps only the features that are native
  or derived in *every* selected dataset. Combining CIC-DDoS2019 with UNSW-NB15
  therefore keeps far fewer than 28.
- **Impute + missing indicators** keeps more features: missing values are filled
  with the training median and a 0/1 "was missing" column is added. The page
  warns that these indicator columns reveal which dataset a row came from, so a
  model can learn the *source* instead of the attack.

A `__dataset` column records each row's origin. It is used for auditing and for
cross-dataset splits, never as a feature.

## Same features offline and online

| Step | Offline (training) | Online (live / PCAP / synthetic) |
|---|---|---|
| Source | CICFlowMeter / UNSW CSV | TShark packets (`capture.py`, `pcap_processor.py`) or real hold-out flows (`traffic_profiles.py`) |
| Flow building | done by CICFlowMeter | `feature_extractor.flows_from_packets`: bidirectional 5-tuple, first packet = forward |
| Units | µs → s | seconds from packet timestamps |
| Minimum duration | CICFlowMeter's 1 µs resolution | the same 1 µs floor (`MIN_DURATION_S`) |
| TCP flags | 0/1 presence | packet counts, converted to 0/1 presence for models trained on presence (`harmonize`). When datasets that count flags (CIC-IDS2017, the lab captures) are combined with CIC-DDoS2019, their counts are converted to presence too, so all 28 features are kept |

Two differences remain, and both are listed as limitations:

1. **Flows are cut at the window edge.** A live window is one second long, a PCAP
   window 1 s by default (2, 5 or 10 s optional). CICFlowMeter only closes a flow
   after a 120 s timeout or a FIN. A long
   benign connection therefore looks shorter and faster live than it did in
   training.
2. **Single-packet flows are skipped** (`MIN_PACKETS = 2`), because they have no
   duration, rate or inter-arrival time. CIC-DDoS2019 rows with fewer than 2
   packets are dropped before training for the same reason, and the PCAP
   summary reports how many flows were skipped.

## Legacy schema (v1, 14 features)

The first pipeline used the older 14-feature schema `ddos.features.FEATURE_COLUMNS`
(9 kept after feature selection). Only its rule-based **Threshold baseline**
(version `v1-legacy`) is still in the registry, so the fixed rules can be run
live next to the ML models. The v1 Random Forest, XGBoost and Isolation Forest
are not offered any more; the 28-feature models replace them.
