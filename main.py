import subprocess
import sys

from database import import_csv_and_alerts
from packet_analyzer import analyze_traffic
from threat_detection import detect_threats


def main():
    print("1. Capturing packets (packet_capture.py)...")
    result = subprocess.run([sys.executable, "packet_capture.py"], check=False)
    if result.returncode != 0:
        print("Capture exited with a non-zero status; continuing with existing CSV if present.")

    print("\n2. Analyzing traffic...")
    analyze_traffic()

    print("\n3. Detecting threats...")
    detect_threats()

    print("\n4. Importing into SQLite database...")
    import_csv_and_alerts()

    print("\nPipeline complete. Start the dashboard with: python dashboard.py")


if __name__ == "__main__":
    main()