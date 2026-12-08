# NETGUARD – Network Traffic Analysis & Threat Detection Lab

**A Python-based network traffic analysis and port scan detection platform with a Flask security dashboard.**

NETGUARD is a cybersecurity project designed to analyze network traffic, identify suspicious TCP SYN activity, detect potential port scanning behavior, and generate security alerts.

The project combines Python, Scapy, Flask, and Chart.js to provide a visual interface for monitoring network activity and investigating detected threats.

## Project Overview

NETGUARD analyzes packet capture (PCAP) files and identifies potential TCP SYN port scans by monitoring the number of unique destination ports contacted by a source IP within a defined time window.

Detected activity is classified into three severity levels:

- **LOW:** 20 or more unique destination ports
- **MEDIUM:** 50 or more unique destination ports
- **HIGH:** 100 or more unique destination ports

These are configurable project-specific detection thresholds, not universal security standards.

## Key Features

- **Network Traffic Analysis:** Analyze PCAP files using Python and Scapy.
- **Port Scan Detection:** Identify suspicious TCP SYN scanning activity.
- **Severity Classification:** Categorize detected activity into LOW, MEDIUM, and HIGH.
- **Security Dashboard:** View packet statistics, alert counts, and traffic analytics.
- **Network Monitoring:** Monitor TCP SYN activity, unique destination ports, and traffic timelines.
- **Threat Detection:** Execute the detection engine from the web interface.
- **Security Alert Management:** Search, filter, and inspect detected alerts.
- **Report Generation:** Export security alerts in JSON and CSV formats.
- **Detection Testing:** Automated test cases covering normal traffic, scan behavior, severity thresholds, and multiple source IPs.

## Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| Packet Analysis | Scapy |
| Backend | Flask |
| Frontend | HTML, CSS, JavaScript |
| Data Visualization | Chart.js |
| Data Storage | JSON and CSV |
| Packet Analysis Tool | Wireshark |
| Testing | Python |

## Project Structure

```text
Network-Port-Scan-Detector/
│
├── captures/
│   └── port_scan_investigation.pcapng
│
├── reports/
│   ├── security_alerts.json
│   ├── security_alerts.csv
│   ├── scan_summary.json
│   └── traffic_timeline.json
│
├── src/
│   ├── packet_analyzer.py
│   ├── detection_engine.py
│   └── test_detection.py
│
├── templates/
│   ├── index.html
│   ├── alerts.html
│   ├── reports.html
│   ├── monitoring.html
│   ├── threat_detection.html
│   └── settings.html
│
├── static/
│   ├── css/
│   │   └── style.css
│   │
│   └── js/
│       ├── dashboard.js
│       ├── alerts.js
│       ├── monitoring.js
│       └── threat_detection.js
│
├── app.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Detection Methodology

NETGUARD uses TCP SYN packet analysis to identify potential port scanning activity.

The detection process follows these steps:

1. Load network packets from the PCAP capture file.
2. Identify IPv4 and TCP packets.
3. Extract initial TCP SYN packets (SYN = 1, ACK = 0).
4. Group packets by source and destination IP addresses.
5. Analyze packet activity within a 10-second sliding time window.
6. Count unique destination ports.
7. Classify suspicious activity based on configured thresholds.
8. Generate alerts and export reports.

### Detection Thresholds

| Unique Destination Ports | Severity |
|---|---|
| Fewer than 20 | No alert |
| 20–49 | LOW |
| 50–99 | MEDIUM |
| 100 or more | HIGH |

## Lab Investigation Results

The included PCAP file contains traffic from a controlled Nmap SYN scan against the localhost environment.

**Observed results:**

| Metric | Result |
|---|---:|
| Total Packets | 2,018 |
| TCP SYN Packets | 1,001 |
| Unique Destination Ports | 1,000 |
| Source IP | 127.0.0.1 |
| Destination IP | 127.0.0.1 |
| Scan Duration | 1.183 seconds |
| Generated Alerts | 1 |
| Detected Severity | HIGH |

The detection engine successfully identified the controlled port scan and generated JSON and CSV reports.

**Note:** This is a controlled localhost lab investigation, not a real external network attack.

## Installation and Setup

### 1. Clone the Repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd Network-Port-Scan-Detector
```

### 2. Create a Virtual Environment

Windows PowerShell:

```powershell
python -m venv venv
```

### 3. Activate the Virtual Environment

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```powershell
pip install -r requirements.txt
```

### 5. Run the Detection Engine

```powershell
python src/detection_engine.py
```

### 6. Start the Flask Application

```powershell
python app.py
```

Open the application in your browser:

```text
http://127.0.0.1:5000
```

## Running Detection Tests

Run the automated detection test suite:

```powershell
python src/test_detection.py
```

The test suite covers:

- Normal network traffic
- LOW severity port scans
- MEDIUM severity port scans
- HIGH severity port scans
- Repeated SYN packets
- Slow port scans
- 10-second detection window boundary
- Multiple source IP detection
- Severity classification thresholds

**Latest test result: 12/12 tests passed.**

## Generated Reports

NETGUARD generates the following reports inside the `reports/` directory:

| Report | Description |
|---|---|
| security_alerts.json | Detected security alerts in JSON format |
| security_alerts.csv | Exportable security alert records |
| scan_summary.json | Packet and scan analysis summary |
| traffic_timeline.json | Time-based SYN traffic statistics |

## Project Limitations

- Current detection is focused on TCP SYN-based port scanning.
- Analysis is based on PCAP files rather than continuous live network capture.
- Detection thresholds are configured for this project and may require tuning for different network environments.
- The current lab uses controlled localhost traffic.
- This project is intended for educational and portfolio demonstration purposes, not as a production-grade intrusion detection system.

## Future Improvements

- Live network packet capture and monitoring.
- Additional detection for UDP scans and other suspicious traffic patterns.
- Integration with a SIEM platform such as Splunk.
- IP reputation and threat intelligence integration.
- User authentication and role-based access control.
- Advanced detection rules and configurable thresholds.
- Improved alert correlation and investigation workflows.

## Author

**Cybersecurity Project – NETGUARD**

Developed as a practical network security monitoring and threat detection lab to demonstrate skills in Python programming, packet analysis, network security, and security alert investigation.