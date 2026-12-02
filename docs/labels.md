# Label normalisation

Generated from `LABEL_TABLE` in `src/ddos/dataset_preprocessor.py`.
Matching ignores case, spaces and punctuation. A label that is not in this table
becomes **Unknown**, is listed in the dataset profile, and is excluded from
training until it is added here — it is never merged silently.

| Original label | Common class | Attack family | Dataset |
|---|---|---|---|
| BENIGN / Benign | BENIGN | Benign | CIC datasets |
| Normal | BENIGN | Benign | UNSW-NB15 |
| Syn | DDoS | SYN flood | CIC-DDoS2019 |
| UDP | DDoS | UDP flood | CIC-DDoS2019 |
| DrDoS_UDP | DDoS | UDP flood | CIC-DDoS2019 |
| UDP-lag / UDPLag | DDoS | UDP-lag | CIC-DDoS2019 |
| DrDoS_NTP / NTP | DDoS | Reflection: NTP | CIC-DDoS2019 |
| DrDoS_DNS / DNS | DDoS | Reflection: DNS | CIC-DDoS2019 |
| DrDoS_LDAP / LDAP | DDoS | Reflection: LDAP | CIC-DDoS2019 |
| DrDoS_MSSQL / MSSQL | DDoS | Reflection: MSSQL | CIC-DDoS2019 |
| DrDoS_NetBIOS / NetBIOS | DDoS | Reflection: NetBIOS | CIC-DDoS2019 |
| DrDoS_SNMP / SNMP | DDoS | Reflection: SNMP | CIC-DDoS2019 |
| DrDoS_SSDP / SSDP | DDoS | Reflection: SSDP | CIC-DDoS2019 |
| TFTP | DDoS | Reflection: TFTP | CIC-DDoS2019 |
| Portmap | DDoS | Reflection: Portmap | CIC-DDoS2019 |
| WebDDoS | DDoS | HTTP flood | CIC-DDoS2019 |
| DDoS | DDoS | HTTP flood | CIC-IDS2017 (LOIC) |
| DoS Hulk | DoS | HTTP flood | CIC-IDS2017 |
| DoS GoldenEye | DoS | HTTP flood | CIC-IDS2017 |
| DoS slowloris | DoS | Slow HTTP | CIC-IDS2017 |
| DoS Slowhttptest | DoS | Slow HTTP | CIC-IDS2017 |
| PortScan | Other Attack | Port scan | CIC-IDS2017 |
| Infiltration - Portscan | Other Attack | Port scan | CIC-IDS2017 (corrected, Engelen et al.) |
| Bot / Botnet | Other Attack | Botnet | CIC-IDS2017 / CSE-CIC-IDS2018 |
| Infiltration | Other Attack | Infiltration | CIC-IDS2017 |
| Heartbleed | Other Attack | Heartbleed | CIC-IDS2017 |
| FTP-Patator | Other Attack | Brute force | CIC-IDS2017 |
| SSH-Patator | Other Attack | Brute force | CIC-IDS2017 |
| Web Attack – Brute Force | Other Attack | Web attack | CIC-IDS2017 |
| Web Attack – XSS | Other Attack | Web attack | CIC-IDS2017 |
| Web Attack – Sql Injection | Other Attack | Web attack | CIC-IDS2017 |
| DDoS attacks-LOIC-HTTP | DDoS | HTTP flood | CSE-CIC-IDS2018 |
| DDOS attack-HOIC | DDoS | HTTP flood | CSE-CIC-IDS2018 |
| DDOS attack-LOIC-UDP | DDoS | UDP flood | CSE-CIC-IDS2018 |
| DoS attacks-Hulk | DoS | HTTP flood | CSE-CIC-IDS2018 |
| DoS attacks-GoldenEye | DoS | HTTP flood | CSE-CIC-IDS2018 |
| DoS attacks-Slowloris | DoS | Slow HTTP | CSE-CIC-IDS2018 |
| DoS attacks-SlowHTTPTest | DoS | Slow HTTP | CSE-CIC-IDS2018 |
| Brute Force -Web | Other Attack | Web attack | CSE-CIC-IDS2018 |
| Brute Force -XSS | Other Attack | Web attack | CSE-CIC-IDS2018 |
| SQL Injection | Other Attack | Web attack | CSE-CIC-IDS2018 |
| FTP-BruteForce | Other Attack | Brute force | CSE-CIC-IDS2018 |
| SSH-Bruteforce | Other Attack | Brute force | CSE-CIC-IDS2018 |
| Infilteration | Other Attack | Infiltration | CSE-CIC-IDS2018 |
| DoS | DoS | DoS | UNSW-NB15 |
| Exploits | Other Attack | Exploits | UNSW-NB15 |
| Fuzzers | Other Attack | Fuzzers | UNSW-NB15 |
| Generic | Other Attack | Generic | UNSW-NB15 |
| Reconnaissance | Other Attack | Reconnaissance | UNSW-NB15 |
| Backdoor / Backdoors | Other Attack | Backdoor | UNSW-NB15 |
| Analysis | Other Attack | Analysis | UNSW-NB15 |
| Shellcode | Other Attack | Shellcode | UNSW-NB15 |
| Worms | Other Attack | Worms | UNSW-NB15 |
| UDP Flooding | DDoS | UDP flood | Flooding-based DDoS |
| SYN Flooding | DDoS | SYN flood | Flooding-based DDoS |
| ACK Flooding | DDoS | ACK flood | Flooding-based DDoS |
| HTTP Flooding | DDoS | HTTP flood | Flooding-based DDoS |
| ICMP Flooding | DDoS | ICMP flood | Flooding-based DDoS |
| DDoS-SYN | DDoS | SYN flood | Lab DDoS captures |
| DDoS-SYN-LowRate | DDoS | Low-rate SYN flood | Lab DDoS captures |
| DDoS-UDP | DDoS | UDP flood | Lab DDoS captures |
| DDoS-ICMP | DDoS | ICMP flood | Lab DDoS captures |
| Binary label 0 | BENIGN | Benign | binary-labelled datasets |
| Binary label 1 | DDoS | DDoS (unspecified) | binary-labelled datasets |

UNSW-NB15: `attack_cat` is used; an empty `attack_cat` with `label = 0` means Normal.
CIC-DDoS2019 Kaggle export: the fine-grained `Label` is used, not the binary `Class`.
