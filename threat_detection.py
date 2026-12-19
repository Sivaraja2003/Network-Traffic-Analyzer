import csv
import os
from collections import defaultdict

CSV_FILE = "data/traffic.csv"
PORT_SCAN_THRESHOLD = 10
BURST_THRESHOLD = 20
SUSPICIOUS_PORTS = {21, 22, 23, 25, 3389, 4444}


def detect_threats(csv_file=CSV_FILE):
    if not os.path.exists(csv_file):
        print(f"Traffic file not found: {csv_file}")
        return

    ip_packet_counts = defaultdict(int)
    ip_dest_ports = defaultdict(set)
    suspicious_connections = []

    with open(csv_file, "r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            src_ip = (row.get("Source IP") or "UNKNOWN").strip()
            dst_ip = (row.get("Destination IP") or "UNKNOWN").strip()
            proto = (row.get("Protocol") or "UNKNOWN").strip()
            dst_port_raw = (row.get("Destination Port") or "").strip()

            ip_packet_counts[src_ip] += 1

            try:
                dst_port = int(dst_port_raw)
                ip_dest_ports[src_ip].add(dst_port)
                if dst_port in SUSPICIOUS_PORTS:
                    suspicious_connections.append((src_ip, dst_ip, proto, dst_port))
            except ValueError:
                pass

    alerts = []

    for ip, ports in ip_dest_ports.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            alerts.append(f"[PORT SCAN] {ip} contacted {len(ports)} destination ports")

    for ip, count in ip_packet_counts.items():
        if count >= BURST_THRESHOLD:
            alerts.append(f"[HIGH VOLUME] {ip} sent {count} packets")

    for src_ip, dst_ip, proto, port in suspicious_connections:
        alerts.append(f"[SUSPICIOUS PORT] {src_ip} -> {dst_ip} ({proto}:{port})")

    print("=== Threat Detection Report ===")
    if not alerts:
        print("No obvious threats detected in current capture.")
    else:
        for alert in sorted(set(alerts)):
            print(alert)


if __name__ == "__main__":
    detect_threats()
