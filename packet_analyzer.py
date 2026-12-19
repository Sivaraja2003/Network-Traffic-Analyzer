import csv
import os
from collections import Counter

CSV_FILE = "data/traffic.csv"


def analyze_traffic(csv_file=CSV_FILE):
    if not os.path.exists(csv_file):
        print(f"Traffic file not found: {csv_file}")
        return

    total_packets = 0
    total_size = 0
    protocols = Counter()
    source_ips = Counter()
    destination_ips = Counter()

    with open(csv_file, "r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            total_packets += 1

            proto = (row.get("Protocol") or "UNKNOWN").strip()
            src_ip = (row.get("Source IP") or "UNKNOWN").strip()
            dst_ip = (row.get("Destination IP") or "UNKNOWN").strip()
            size_raw = (row.get("Size") or "0").strip()

            try:
                total_size += int(float(size_raw))
            except ValueError:
                pass

            protocols[proto] += 1
            source_ips[src_ip] += 1
            destination_ips[dst_ip] += 1

    print("=== Traffic Summary ===")
    print(f"Total packets: {total_packets}")
    print(f"Total bytes:   {total_size}")

    print("\nProtocols:")
    for proto, count in protocols.most_common():
        print(f"  {proto}: {count}")

    print("\nTop Source IPs:")
    for ip, count in source_ips.most_common(5):
        print(f"  {ip}: {count}")

    print("\nTop Destination IPs:")
    for ip, count in destination_ips.most_common(5):
        print(f"  {ip}: {count}")


if __name__ == "__main__":
    analyze_traffic()