
from scapy.all import rdpcap, IP, TCP
from collections import defaultdict
from pathlib import Path


# Project configuration
PCAP_FILE = Path("captures/port_scan_investigation.pcapng")


def analyze_packets():

    print("\n" + "=" * 50)
    print("       NETWORK PORT SCAN PACKET ANALYZER")
    print("=" * 50)

    # Check whether capture file exists
    if not PCAP_FILE.exists():
        print(f"\nERROR: Capture file not found: {PCAP_FILE}")
        return

    print("\nReading network capture...")

    try:
        packets = rdpcap(str(PCAP_FILE))
    except Exception as error:
        print(f"Error reading PCAP file: {error}")
        return

    print(f"Total packets captured: {len(packets)}")

    # Store TCP SYN packet information
    syn_records = defaultdict(list)

    for packet in packets:

        if IP in packet and TCP in packet:

            ip_layer = packet[IP]
            tcp_layer = packet[TCP]

            # Detect initial SYN packets (SYN=1, ACK=0)
            is_syn = bool(int(tcp_layer.flags) & 0x02)
            is_ack = bool(int(tcp_layer.flags) & 0x10)

            if is_syn and not is_ack:

                source_ip = ip_layer.src
                destination_ip = ip_layer.dst
                destination_port = tcp_layer.dport

                timestamp = float(packet.time)

                key = (source_ip, destination_ip)

                syn_records[key].append({
                    "port": destination_port,
                    "time": timestamp
                })

    print("\n" + "=" * 50)
    print("             TCP SYN ANALYSIS")
    print("=" * 50)

    if not syn_records:
        print("\nNo initial TCP SYN packets found.")
        return

    for (source, destination), records in syn_records.items():

        unique_ports = sorted({
            record["port"] for record in records
        })

        print(f"\nSource IP       : {source}")
        print(f"Destination IP  : {destination}")
        print(f"Total SYN packets: {len(records)}")
        print(f"Unique ports    : {len(unique_ports)}")
        print(f"Destination ports: {unique_ports}")

    print("\n" + "=" * 50)
    print("          PACKET ANALYSIS COMPLETED")
    print("=" * 50)


if __name__ == "__main__":
    analyze_packets()
