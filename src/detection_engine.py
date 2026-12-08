
from scapy.all import rdpcap, IP, TCP
from collections import defaultdict, Counter
from pathlib import Path
from datetime import datetime
import json
import csv


# ==========================================
# PROJECT CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

PCAP_FILE = BASE_DIR / "captures" / "port_scan_investigation.pcapng"
REPORT_DIR = BASE_DIR / "reports"

ALERT_JSON = REPORT_DIR / "security_alerts.json"
ALERT_CSV = REPORT_DIR / "security_alerts.csv"
SUMMARY_JSON = REPORT_DIR / "scan_summary.json"
TIMELINE_JSON = REPORT_DIR / "traffic_timeline.json"

TIME_WINDOW = 10

LOW_THRESHOLD = 20
MEDIUM_THRESHOLD = 50
HIGH_THRESHOLD = 100


# ==========================================
# SEVERITY CLASSIFICATION
# ==========================================

def classify_severity(unique_ports):

    if unique_ports >= HIGH_THRESHOLD:
        return "HIGH"

    if unique_ports >= MEDIUM_THRESHOLD:
        return "MEDIUM"

    if unique_ports >= LOW_THRESHOLD:
        return "LOW"

    return None


# ==========================================
# TRAFFIC TIMELINE
# ==========================================

def generate_traffic_timeline(packets):

    timestamps = [
        float(packet.time)
        for packet in packets
        if packet.haslayer(IP)
        and packet.haslayer(TCP)
        and bool(int(packet[TCP].flags) & 0x02)
        and not bool(int(packet[TCP].flags) & 0x10)
    ]

    if not timestamps:
        timeline = []

    else:
        start_time = min(timestamps)
        end_time = max(timestamps)

        syn_counts = Counter(
            int(timestamp - start_time)
            for timestamp in timestamps
        )

        timeline = [
            {
                "time": f"+{second}s",
                "syn_packets": syn_counts.get(second, 0)
            }
            for second in range(int(end_time - start_time) + 1)
        ]

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    with open(TIMELINE_JSON, "w", encoding="utf-8") as file:
        json.dump(timeline, file, indent=4)

    print(f"Traffic timeline saved: {TIMELINE_JSON}")

    return timeline


# ==========================================
# SLIDING-WINDOW DETECTION
# ==========================================

def analyze_syn_records(syn_records):

    alerts = []

    for (source, destination), records in syn_records.items():

        records.sort(key=lambda item: item["timestamp"])

        left = 0
        port_counts = Counter()
        best_window = None

        for right, record in enumerate(records):

            port = record["port"]
            port_counts[port] += 1

            current_time = record["timestamp"]

            # Remove records outside the time window
            while (
                current_time - records[left]["timestamp"]
                > TIME_WINDOW
            ):
                old_port = records[left]["port"]
                port_counts[old_port] -= 1

                if port_counts[old_port] == 0:
                    del port_counts[old_port]

                left += 1

            unique_ports = len(port_counts)

            # Keep the window with the highest unique-port count
            if (
                best_window is None
                or unique_ports > best_window["unique_ports"]
            ):

                best_window = {
                    "start": records[left]["timestamp"],
                    "end": current_time,
                    "syn_packets": right - left + 1,
                    "unique_ports": unique_ports
                }

        if best_window is None:
            continue

        severity = classify_severity(
            best_window["unique_ports"]
        )

        if severity is None:
            continue

        alert = {
            "source_ip": source,
            "destination_ip": destination,

            "first_seen": datetime.fromtimestamp(
                best_window["start"]
            ).strftime("%Y-%m-%d %H:%M:%S"),

            "last_seen": datetime.fromtimestamp(
                best_window["end"]
            ).strftime("%Y-%m-%d %H:%M:%S"),

            "scan_duration": round(
                best_window["end"] - best_window["start"], 3
            ),

            "syn_packets": best_window["syn_packets"],
            "unique_ports": best_window["unique_ports"],
            "severity": severity
        }

        alerts.append(alert)

    return alerts


# ==========================================
# REPORT GENERATION
# ==========================================

def export_alerts(alerts):

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    with open(ALERT_JSON, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)

    fieldnames = [
        "source_ip",
        "destination_ip",
        "first_seen",
        "last_seen",
        "scan_duration",
        "syn_packets",
        "unique_ports",
        "severity"
    ]

    with open(
        ALERT_CSV,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(alerts)

    print("\nReports exported successfully:")
    print(f"JSON: {ALERT_JSON}")
    print(f"CSV: {ALERT_CSV}")


# ==========================================
# MAIN DETECTION ENGINE
# ==========================================

def detect_port_scan():

    print("\n" + "=" * 55)
    print("       NETGUARD PORT SCAN DETECTION ENGINE")
    print("=" * 55)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    if not PCAP_FILE.is_file():
        raise FileNotFoundError(
            f"PCAP file not found: {PCAP_FILE}"
        )

    try:
        packets = rdpcap(str(PCAP_FILE))

    except Exception as error:
        raise RuntimeError(
            f"Unable to read PCAP file: {error}"
        ) from error

    total_packets = len(packets)

    print(f"\nTotal packets loaded: {total_packets}")

    # Save packet summary
    summary = {
        "total_packets": total_packets,
        "capture_file": PCAP_FILE.name,
        "analysis_time": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    }

    with open(SUMMARY_JSON, "w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    # Generate timeline
    generate_traffic_timeline(packets)

    # Collect initial TCP SYN packets
    syn_records = defaultdict(list)

    for packet in packets:

        if IP in packet and TCP in packet:

            ip_layer = packet[IP]
            tcp_layer = packet[TCP]

            is_syn = bool(int(tcp_layer.flags) & 0x02)
            is_ack = bool(int(tcp_layer.flags) & 0x10)

            if is_syn and not is_ack:

                key = (ip_layer.src, ip_layer.dst)

                syn_records[key].append({
                    "timestamp": float(packet.time),
                    "port": int(tcp_layer.dport)
                })

    # Run detection
    print("\nAnalyzing TCP SYN activity...")

    alerts = analyze_syn_records(syn_records)

    # Display results
    print("\n" + "=" * 55)
    print("                 DETECTION RESULTS")
    print("=" * 55)

    if alerts:

        for number, alert in enumerate(alerts, start=1):

            print(f"\n[!] ALERT #{number}: POTENTIAL PORT SCAN")
            print("-" * 45)

            for key, value in alert.items():
                label = key.replace("_", " ").title()
                print(f"{label:20}: {value}")

    else:
        print("\nNo port scan activity detected.")

    print(f"\nTotal alerts generated: {len(alerts)}")

    export_alerts(alerts)

    print("\n" + "=" * 55)
    print("             ANALYSIS COMPLETED")
    print("=" * 55)

    return alerts


# ==========================================
# APPLICATION ENTRY POINT
# ==========================================

if __name__ == "__main__":

    try:
        detect_port_scan()

    except Exception as error:
        print(f"\nDETECTION ENGINE ERROR: {error}")
        raise SystemExit(1)
