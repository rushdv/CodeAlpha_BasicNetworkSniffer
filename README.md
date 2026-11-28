# CodeAlpha - Basic Network Sniffer

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Security Tool](https://img.shields.io/badge/domain-Network%20Security%20%7C%20NIDS-red.svg)]()
[![CodeAlpha Internship](https://img.shields.io/badge/CodeAlpha-Cybersecurity%20Task%201-orange.svg)]()

A modular, extensible, and high-performance **Basic Network Sniffer & Passive Threat Analyzer** implemented in Python using [Scapy](https://scapy.net/), Linux Raw Sockets (`AF_PACKET`), and [Rich](https://github.com/Textualize/rich). Developed as part of the **CodeAlpha Cybersecurity Internship Program (Task 1)**.

This utility captures live network frames, dissects packet headers across multiple protocol layers (Data Link, Network, Transport, and Application), decodes raw payloads in real time with synchronized Hex/ASCII dumps, detects passive security threats (port scans, unencrypted credential leaks), supports Berkeley Packet Filters (BPF), and exports captured sessions to **PCAP (Wireshark)**, **JSON**, and **CSV** formats.

---

## Table of Contents
- [Key Features](#key-features)
- [Protocol Support & Analysis](#protocol-support--analysis)
- [Dual Capturing Engines](#dual-capturing-engines)
- [Passive Security Threat Detection](#passive-security-threat-detection)
- [System Architecture](#system-architecture)
- [Prerequisites & Permissions](#prerequisites--permissions)
- [Installation & Setup](#installation--setup)
- [Usage Guide & CLI Reference](#usage-guide--cli-reference)
  - [1. Continuous Sniffing (Scapy Engine)](#1-continuous-sniffing-scapy-engine)
  - [2. Low-Level Linux Raw Socket Engine (`struct.unpack`)](#2-low-level-linux-raw-socket-engine-structunpack)
  - [3. Filtering Traffic with BPF](#3-filtering-traffic-with-bpf)
  - [4. Targeted Payload Pattern Search](#4-targeted-payload-pattern-search)
  - [5. Exporting to PCAP, JSON, and CSV](#5-exporting-to-pcap-json-and-csv)
  - [6. Listing Detected Network Interfaces](#6-listing-detected-network-interfaces)
- [Automated Traffic Simulation Suite](#automated-traffic-simulation-suite)
- [Session Summary & Analytics](#session-summary--analytics)
- [Running Automated Tests](#running-automated-tests)
- [In-Depth Learning Report](#in-depth-learning-report)
- [Ethical & Legal Disclaimer](#ethical--legal-disclaimer)

---

## Key Features

- **Dual Capturing Engine Architecture:** Switch seamlessly between **Scapy** (high-level with BPF support) and **Raw Socket** (pure C-style binary header unpacking using `struct.unpack`).
- **Multi-Layer Protocol Dissection:** Extracts IP addresses, MAC addresses, port numbers, flags, sequence numbers, ICMP codes, and payload bytes.
- **Passive Cyber Threat Engine:** Identifies TCP port scans, plaintext credential exposure (`password=`, `Authorization: Basic`, `Bearer`), and ICMP tunneling anomalies in real time.
- **Targeted Payload Search (`--search`):** Real-time pattern matching for strings, tokens, and IOCs inside live packet payloads.
- **Payload Hex & ASCII Inspection:** Generates Wireshark-style 16-byte dual hex/ASCII dumps with non-printable character sanitization.
- **Multi-Format Export Pipeline:** Export captured traffic to `.pcap` (Wireshark), structured `.json`, and tabular `.csv` files.
- **Berkeley Packet Filter (BPF) Syntax:** Filter traffic directly in the kernel (e.g., `tcp port 80`, `icmp`, `udp port 53`).
- **Real-Time Visual Stream:** Color-coded protocol badges, source/destination endpoints, and instant payload previews.
- **Session Metrics & Statistics:** Calculates packet distribution by protocol, transfer volume, duration, threat summary, and Top 5 Talkers.

---

## Protocol Support & Analysis

| Layer | Protocol | Extracted Metadata |
| :--- | :--- | :--- |
| **Data Link (L2)** | **Ethernet** | Source MAC, Destination MAC, Protocol Type |
| **Network (L3)** | **IPv4 / IPv6** | Source IP, Destination IP, TTL / Hop Limit, Header Protocol |
| | **ARP** | Operation (`who-has`, `is-at`), Source MAC/IP, Target MAC/IP |
| **Transport (L4)** | **TCP** | Source/Destination Port, Flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`), Sequence & Ack Numbers |
| | **UDP** | Source/Destination Port, Length, Checksum |
| | **ICMP** | Type, Code, Description (Echo Request, Echo Reply, Destination Unreachable, etc.) |
| **Application (L7)**| **DNS** | Queried Domain Names (`qname`) |
| | **Raw Payload** | Byte length, ASCII printable string, 16-byte aligned Hex Dump |

---

## Dual Capturing Engines

1. **Scapy Backend (`--engine scapy` - Default):**
   - High-level packet manipulation library.
   - Supports kernel-level Berkeley Packet Filter (BPF) syntax.
   - Generates industry-standard `.pcap` files for Wireshark inspection.

2. **Raw Socket Backend (`--engine socket`):**
   - Low-level direct socket access using Linux `socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))`.
   - Dissects binary frames byte-by-byte using Python's standard `struct.unpack` module.
   - Demonstrates fundamental network stack mechanics without external protocol parsers.

---

## Passive Security Threat Detection

The sniffer includes passive intrusion detection heuristics:
- **Port Scan Detection (`PORT_SCAN`):** Flags source IPs making consecutive TCP SYN requests to $\ge 5$ different destination ports within a sliding window.
- **Plaintext Credential Exposure (`CREDENTIAL_LEAK`):** Scans unencrypted application payloads (HTTP POST, Basic Auth, FTP, POP3) for credential patterns (`password=`, `pwd=`, `Authorization: Basic`, `Bearer token`).
- **ICMP Anomaly (`ICMP_ANOMALY`):** Detects ICMP Echo packets with abnormally large payloads ($> 800$ bytes), indicating potential ICMP tunneling or covert data exfiltration.

---

## System Architecture

```text
CodeAlpha_BasicNetworkSniffer/
├── sniffer.py              # CLI entrypoint and argument parser
├── requirements.txt        # Runtime dependencies (scapy, rich)
├── README.md               # Complete project documentation
├── LEARNING_REPORT.md      # Comprehensive technical report on network protocols
├── core/
│   ├── __init__.py         # Package exports
│   ├── sniffer_engine.py   # Scapy capture loop, interface resolution, PCAP export
│   ├── raw_socket_engine.py# Low-level Linux raw AF_PACKET engine with struct unpacking
│   ├── threat_detector.py  # Passive security analyzer (port scans, credential leaks)
│   ├── exporter.py         # Multi-format data exporter (JSON & CSV)
│   ├── packet_parser.py    # Multi-layer protocol dissection into ParsedPacket objects
│   ├── formatter.py        # Terminal rendering with Rich (stream & verbose views)
│   └── stats.py            # Real-time traffic statistics and threat summary tables
├── scripts/
│   └── simulate_traffic.py # Benign traffic generator for instant evaluation
└── tests/
    ├── test_parser.py      # Unit tests for multi-layer protocol dissection
    ├── test_raw_socket.py  # Unit tests for raw struct unpacking routines
    ├── test_threats.py     # Unit tests for port scan and credential leak detection
    ├── test_exporter.py    # Unit tests for JSON and CSV exports
    └── test_stats.py       # Unit tests for metrics accumulation and formatting
```

---

## Prerequisites & Permissions

Network packet sniffing operates at the Data Link/Network layer through raw sockets. On Linux and macOS systems, capturing raw packets requires administrative privileges (`root` or `sudo`).

- **Operating System:** Linux (Debian, Ubuntu, Kali, Arch, Fedora) or macOS
- **Python:** Version 3.8 or higher
- **Privileges:** `sudo` access or `CAP_NET_RAW` Linux capability

---

## Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/rushdv/CodeAlpha_BasicNetworkSniffer.git
   cd CodeAlpha_BasicNetworkSniffer
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install required dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage Guide & CLI Reference

### Command-Line Arguments

```text
usage: sniffer.py [-h] [-i INTERFACE] [--engine {scapy,socket}] [-f FILTER]
                  [-c COUNT] [-w PCAP_PATH] [--json JSON_PATH] [--csv CSV_PATH]
                  [-v] [--no-payload] [-s SEARCH_QUERY] [--no-threats] [-l]

Options:
  -h, --help            Show this help message and exit.
  -i, --interface IFACE Network interface to sniff on (e.g., eth0, wlan0, lo).
  --engine {scapy,socket}
                        Sniffing engine: 'scapy' (default) or 'socket' (low-level raw AF_PACKET).
  -f, --filter FILTER   BPF filter expression (e.g., "tcp", "udp port 53", "icmp").
  -c, --count COUNT     Number of packets to capture before stopping (0 = continuous).
  -w, --write PCAP      Save captured packets to a .pcap file.
  --json JSON_PATH      Export parsed packets and security alerts to structured JSON.
  --csv CSV_PATH        Export tabular packet records and alerts to CSV.
  -v, --verbose         Display comprehensive multi-layer inspection with full hex dump.
  --no-payload          Omit payload string in stream mode for a compact view.
  -s, --search QUERY    Search and highlight specific text/token within packet payloads.
  --no-threats          Disable passive threat and anomaly detection alerts.
  -l, --list-interfaces List detected network interfaces on the host and exit.
```

---

### Examples

#### 1. Continuous Sniffing (Scapy Engine)
Sniffs traffic on the default network interface until interrupted (`Ctrl+C`):
```bash
sudo ./venv/bin/python3 sniffer.py
```

#### 2. Low-Level Linux Raw Socket Engine (`struct.unpack`)
Run pure C-style low-level frame dissection on `lo`:
```bash
sudo ./venv/bin/python3 sniffer.py --engine socket -i lo -c 20
```

#### 3. Filtering Traffic with BPF
Sniff only DNS queries and responses:
```bash
sudo ./venv/bin/python3 sniffer.py -f "udp port 53"
```

Sniff only ICMP (ping) packets on loopback:
```bash
sudo ./venv/bin/python3 sniffer.py -i lo -f "icmp"
```

#### 4. Targeted Payload Pattern Search
Search live packets for sensitive keywords or tokens (e.g., `admin`, `api_key`):
```bash
sudo ./venv/bin/python3 sniffer.py -s "admin"
```

#### 5. Exporting to PCAP, JSON, and CSV
Capture 50 packets and simultaneously export to PCAP, JSON, and CSV:
```bash
sudo ./venv/bin/python3 sniffer.py -c 50 -w capture.pcap --json packets.json --csv packets.csv
```

#### 6. Listing Detected Network Interfaces
List all network adapters available on the host (does not require root):
```bash
./venv/bin/python3 sniffer.py -l
```

---

## Automated Traffic Simulation Suite

To demonstrate all features effortlessly without requiring external network traffic, a dedicated traffic generator is included:

1. **In Terminal 1**, start the sniffer on the loopback interface:
   ```bash
   sudo ./venv/bin/python3 sniffer.py -i lo -v
   ```

2. **In Terminal 2**, run the traffic simulation script:
   ```bash
   sudo ./venv/bin/python3 scripts/simulate_traffic.py
   ```

**What the simulation generates:**
- ICMP Echo Request/Reply packets.
- Simulated DNS queries (UDP 53).
- Benign HTTP GET traffic.
- Plaintext credential leak (triggers `CREDENTIAL_LEAK` alert).
- Rapid TCP SYN probes across 6 ports (triggers `PORT_SCAN` alert).

---

## Session Summary & Analytics

Upon capturing the designated packet count or upon `Ctrl+C`, the sniffer outputs a comprehensive session dashboard:

```text
======================================================================
            CAPTURE SESSION SUMMARY & STATISTICS
======================================================================
Session Overview
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━┓
┃ Metric                     ┃ Value          ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━┩
│ Duration                   │ 12.45 seconds  │
│ Total Packets Captured     │ 84             │
│ Total Data Captured        │ 14.82 KB       │
│ Average Capture Rate       │ 6.75 pkts/sec  │
│ Security Alerts Triggered  │ 2 (Alerts!)    │
└────────────────────────────┴────────────────┘

🚨 Security Threats & Anomalies Detected
┏━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Threat Type     ┃ Detections ┃ Latest Example / Target                        ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ PORT_SCAN       │          1 │ Potential TCP port scan: probed 6 ports in 5.0s│
│ CREDENTIAL_LEAK │          1 │ Plaintext credential detected: password=Secret │
└─────────────────┴────────────┴────────────────────────────────━━━━━━━━━━━━━━━━┘

Protocol Breakdown
┏━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ Protocol ┃ Packet Count ┃ Percentage ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━┩
│ TCP      │           52 │      61.9% │
│ UDP      │           24 │      28.6% │
│ ICMP     │            8 │       9.5% │
└──────────┴──────────────┴────────────┘

Top Network Endpoints (Top 5)
┏━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┓
┃ Top Source IPs  ┃ Packets Sent ┃ Top Destination IPs┃ Packets Received ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━┩
│ 192.168.1.100   │           48 │ 1.1.1.1            │               24 │
│ 1.1.1.1         │           24 │ 192.168.1.100      │               36 │
└─────────────────┴──────────────┴────────────────────┴──────────────────┘
======================================================================
```

---

## Running Automated Tests

Run the complete test suite covering protocol dissection, raw socket unpack routines, security threat heuristics, and multi-format exporters:

```bash
./venv/bin/python3 -m unittest discover -s tests
```

---

## In-Depth Learning Report

For detailed academic analysis covering the **OSI 7-Layer Model**, packet encapsulation, TCP handshakes, promiscuous mode, and low-level binary struct unpacking, refer to the formal [LEARNING_REPORT.md](LEARNING_REPORT.md).

---

## Ethical & Legal Disclaimer

> **IMPORTANT:** This software is developed strictly for **educational, defensive, and authorized diagnostic purposes** as part of cybersecurity training.
> 
> Unauthorized interception of network communications may violate federal, state, and international cyber laws (including the **Computer Fraud and Abuse Act (CFAA)** and **Electronic Communications Privacy Act (ECPA)**). Always ensure you have **explicit, written authorization** from the network owner before monitoring network traffic. The authors assume no liability for misuse of this utility.