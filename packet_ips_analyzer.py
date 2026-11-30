#!/usr/bin/env python3
"""Packet/Flow IPS Analyzer and Firewall Blocklist Generator."""

import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
from typing import Any


def load_rules(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def analyze_traffic(csv_path: Path, rules: dict[str, Any]) -> dict[str, Any]:
    alerts: list[dict[str, Any]] = []
    ports_by_src: dict[str, set[int]] = defaultdict(set)
    syn_count_by_src: dict[str, int] = defaultdict(int)
    total_flows = 0

    blocked_ports = set(rules.get("blocked_ports", []))
    cleartext_patterns = [p.lower() for p in rules.get("cleartext_patterns", [])]
    port_scan_threshold = int(rules.get("port_scan_threshold", 5))
    syn_burst_threshold = int(rules.get("syn_burst_threshold", 6))

    with csv_path.open("r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            total_flows += 1
            src = row["src_ip"].strip()
            dst = row["dst_ip"].strip()
            port = int(row["dst_port"])
            flags = row.get("flags", "").strip().upper()
            payload = row.get("payload_snippet", "")

            ports_by_src[src].add(port)
            if "SYN" in flags and "ACK" not in flags:
                syn_count_by_src[src] += 1

            if port in blocked_ports:
                alerts.append({
                    "severity": "HIGH",
                    "rule": "BLOCKED_PORT_ACCESS",
                    "src_ip": src,
                    "dst_ip": dst,
                    "detail": f"Traffic targeting restricted port {port} ({row['protocol']})",
                    "timestamp": row["timestamp"],
                })

            lower_payload = payload.lower()
            for pattern in cleartext_patterns:
                if pattern in lower_payload:
                    alerts.append({
                        "severity": "CRITICAL",
                        "rule": "CLEARTEXT_CREDENTIAL_EXPOSURE",
                        "src_ip": src,
                        "dst_ip": dst,
                        "detail": f"Matched cleartext secret indicator '{pattern}' on port {port}",
                        "timestamp": row["timestamp"],
                    })
                    break

    for src, ports in ports_by_src.items():
        if len(ports) >= port_scan_threshold:
            alerts.append({
                "severity": "HIGH",
                "rule": "HORIZONTAL_OR_VERTICAL_PORT_SCAN",
                "src_ip": src,
                "dst_ip": "multiple/target",
                "detail": f"Probed {len(ports)} distinct destination ports: {sorted(ports)}",
                "timestamp": "aggregated",
            })

    for src, count in syn_count_by_src.items():
        if count >= syn_burst_threshold:
            alerts.append({
                "severity": "MEDIUM",
                "rule": "SYN_BURST_ANOMALY",
                "src_ip": src,
                "dst_ip": "target",
                "detail": f"Sent {count} unsolicited SYN packets in capture window",
                "timestamp": "aggregated",
            })

    block_ips = sorted({a["src_ip"] for a in alerts if a["severity"] in {"HIGH", "CRITICAL"}})
    return {
        "total_flows": total_flows,
        "alert_count": len(alerts),
        "alerts": alerts,
        "recommended_block_ips": block_ips,
    }


def render_markdown(result: dict[str, Any]) -> str:
    lines = [
        "# Network IPS Analysis Report",
        "",
        f"- **Total Flows Analyzed:** {result['total_flows']}",
        f"- **Alerts Triggered:** {result['alert_count']}",
        f"- **IPs Flagged for Containment:** {len(result['recommended_block_ips'])}",
        "",
        "## Triggered Alerts",
        "",
        "| Severity | Rule | Source IP | Destination | Details |",
        "|---|---|---|---|---|",
    ]
    for a in result["alerts"]:
        lines.append(
            f"| **{a['severity']}** | `{a['rule']}` | `{a['src_ip']}` | `{a['dst_ip']}` | {a['detail']} |"
        )

    lines.extend(["", "## Suggested Firewall Containment Commands", "", "```bash"])
    for ip in result["recommended_block_ips"]:
        lines.append(f"sudo ufw deny from {ip} to any")
        lines.append(f"sudo iptables -I INPUT -s {ip} -j DROP")
    lines.append("```")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze network flow CSV against Snort-style IPS rules.")
    parser.add_argument("--input", required=True, type=Path, help="Path to traffic CSV")
    parser.add_argument("--rules", required=True, type=Path, help="Path to IPS JSON rules")
    parser.add_argument("--out", type=Path, help="Optional Markdown report output path")
    args = parser.parse_args()

    rules = load_rules(args.rules)
    result = analyze_traffic(args.input, rules)
    report = render_markdown(result)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")
        print(f"Wrote IPS report to {args.out} ({result['alert_count']} alerts).")
    else:
        print(report)


if __name__ == "__main__":
    main()
