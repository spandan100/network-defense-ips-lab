# Network Defense & Snort-Style IPS Lab

A lightweight Python network traffic analyzer and Intrusion Prevention System (IPS) rule engine paired with commented **Snort 3** and **WireGuard VPN** lab configurations. Built for home-lab network defense practice and portfolio demonstration.

## What It Demonstrates

- **Signature & Threshold Detection**: Detects TCP port scans, SYN flood bursts, suspicious outbound C2/legacy ports (Telnet, SMB, IRC), and cleartext credential leaks in HTTP payloads.
- **Automated Firewall Blocking**: Generates ready-to-review `ufw` and `iptables` block commands for offending source IPs.
- **Authentic Lab Configs**: Includes starter `snort3_local.rules` and `wireguard_wg0.conf.example` templates for a segmented Ubuntu/Kali/pfSense home lab.

## Project Structure

```text
01-network-defense-ips-lab/
├── configs/
│   ├── snort3_local.rules
│   └── wireguard_wg0.conf.example
├── data/
│   └── sample_traffic.csv
├── rules/
│   └── ips_rules.json
├── src/
│   └── packet_ips_analyzer.py
└── tests/
    └── test_ips_analyzer.py
```

## Quick Start

Requires **Python 3.10+** (standard library only, no `pip install` needed).

```bash
python3 src/packet_ips_analyzer.py --input data/sample_traffic.csv --rules rules/ips_rules.json --out reports/ips_report.md
```

Run the automated test suite:

```bash
python3 -m unittest discover -s tests -v
```

## Author

**Spandan Thorat** · MIT ADT University (2023–2027) · [spandanthorat10@gmail.com](mailto:spandanthorat10@gmail.com)
