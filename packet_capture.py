
from scapy.all import sniff, IP, TCP, UDP, ICMP
import csv
import os
from datetime import datetime

# CSV output location
CSV_FILE = "data/traffic.csv"

# Create data directory if missing
os.makedirs("data", exist_ok=True)


def process_packet(packet):

    # Only process IPv4 packets
    if IP not in packet:
        return

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    protocol = "OTHER"
    source_port = ""
    destination_port = ""

    # Identify TCP
    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    # Identify UDP
    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    # Identify ICMP
    elif ICMP in packet:
        protocol = "ICMP"

    packet_size = len(packet)

    timestamp = datetime.now().isoformat()

    print(
        f"{source_ip} -> {destination_ip} | "
        f"{protocol} | {packet_size} bytes"
    )

    # Save packet information
    file_exists = os.path.exists(CSV_FILE)

    with open(CSV_FILE, "a", newline="") as file:

        writer = csv.writer(file)

        if not file_exists or os.path.getsize(CSV_FILE) == 0:
            writer.writerow([
                "Time",
                "Source IP",
                "Destination IP",
                "Protocol",
                "Source Port",
                "Destination Port",
                "Size"
            ])

        writer.writerow([
            timestamp,
            source_ip,
            destination_ip,
            protocol,
            source_port,
            destination_port,
            packet_size
        ])


def start_capture():

    print("================================")
    print(" NETWORK TRAFFIC ANALYZER")
    print("================================")
    print("Capturing 50 packets...")

    sniff(
        prn=process_packet,
        count=50,
        store=False
    )

    print("Packet capture completed!")
    print("Saved to:", CSV_FILE)


if __name__ == "__main__":
    start_capture()


