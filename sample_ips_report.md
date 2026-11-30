# Network IPS Analysis Report

- **Total Flows Analyzed:** 10
- **Alerts Triggered:** 6
- **IPs Flagged for Containment:** 3

## Triggered Alerts

| Severity | Rule | Source IP | Destination | Details |
|---|---|---|---|---|
| **HIGH** | `BLOCKED_PORT_ACCESS` | `192.168.56.99` | `192.168.56.20` | Traffic targeting restricted port 23 (TCP) |
| **HIGH** | `BLOCKED_PORT_ACCESS` | `192.168.56.99` | `192.168.56.20` | Traffic targeting restricted port 445 (TCP) |
| **CRITICAL** | `CLEARTEXT_CREDENTIAL_EXPOSURE` | `192.168.56.35` | `192.168.56.20` | Matched cleartext secret indicator 'password=' on port 80 |
| **HIGH** | `BLOCKED_PORT_ACCESS` | `192.168.56.42` | `198.51.100.77` | Traffic targeting restricted port 4444 (TCP) |
| **HIGH** | `HORIZONTAL_OR_VERTICAL_PORT_SCAN` | `192.168.56.99` | `multiple/target` | Probed 6 distinct destination ports: [21, 22, 23, 80, 443, 445] |
| **MEDIUM** | `SYN_BURST_ANOMALY` | `192.168.56.99` | `target` | Sent 6 unsolicited SYN packets in capture window |

## Suggested Firewall Containment Commands

```bash
sudo ufw deny from 192.168.56.35 to any
sudo iptables -I INPUT -s 192.168.56.35 -j DROP
sudo ufw deny from 192.168.56.42 to any
sudo iptables -I INPUT -s 192.168.56.42 -j DROP
sudo ufw deny from 192.168.56.99 to any
sudo iptables -I INPUT -s 192.168.56.99 -j DROP
```
