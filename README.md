# CodeAlpha - Basic Network Sniffer

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Security Tool](https://img.shields.io/badge/domain-Network%20Security-red.svg)]()
[![CodeAlpha Internship](https://img.shields.io/badge/CodeAlpha-Cybersecurity%20Task%201-orange.svg)]()

A modular, extensible, and high-performance **Basic Network Sniffer** implemented in Python using [Scapy](https://scapy.net/) and [Rich](https://github.com/Textualize/rich). Developed as part of the **CodeAlpha Cybersecurity Internship Program (Task 1)**.

This utility captures live network frames, dissects packet headers across multiple protocol layers (Data Link, Network, Transport, and Application), decodes raw payloads in real time with synchronized Hex/ASCII dumps, supports Berkeley Packet Filters (BPF), and exports captured sessions to industry-standard `.pcap` files for further inspection in Wireshark.

---

## Table of Contents
- [Key Features](#key-features)
- [Protocol Support & Analysis](#protocol-support--analysis)
- [System Architecture](#system-architecture)
- [Prerequisites & Permissions](#prerequisites--permissions)
- [Installation & Setup](#installation--setup)
- [Usage Guide & CLI Reference](#usage-guide--cli-reference)
  - [1. Basic Continuous Sniffing](#1-basic-continuous-sniffing)
  - [2. Filtering Traffic with BPF](#2-filtering-traffic-with-bpf)
  - [3. Verbose Mode & Payload Hex Dumps](#3-verbose-mode--payload-hex-dumps)
  - [4. Packet Limit & PCAP Export](#4-packet-limit--pcap-export)
  - [5. Listing Detected Network Interfaces](#5-listing-detected-network-interfaces)
- [Session Summary & Analytics](#session-summary--analytics)
- [Running Automated Tests](#running-automated-tests)
- [Ethical & Legal Disclaimer](#ethical--legal-disclaimer)

---

## Key Features

- **Multi-Layer Protocol Dissection:** Extracts IP addresses, MAC addresses, port numbers, flags, sequence numbers, ICMP codes, and payload bytes.
- **Payload Hex & ASCII Inspection:** Generates Wireshark-style 16-byte dual hex/ASCII dumps with non-printable character sanitization.
- **Berkeley Packet Filter (BPF) Syntax:** Filter traffic on the wire (e.g., `tcp port 80`, `icmp`, `udp and port 53`, `host 192.168.1.1`).
- **Real-Time Visual Stream:** Color-coded protocol badges, source/destination endpoints, and instant payload previews.
- **Session Metrics & Statistics:** Calculates packet distribution by protocol, transfer volume, duration, and top communicating endpoints (Top Talkers).
- **Wireshark Compatibility:** Exports captured frames directly to standard `.pcap` files.
- **Graceful Lifecycle Management:** Handles `Ctrl+C` cleanly to display final statistics without data loss.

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

## System Architecture

```text
CodeAlpha_BasicNetworkSniffer/
├── sniffer.py              # Command-line entrypoint and argument parser
├── requirements.txt        # Runtime dependencies (scapy, rich)
├── README.md               # Complete project documentation
├── core/
│   ├── __init__.py         # Package exports
│   ├── sniffer_engine.py   # Capture loop, interface detection, privilege validation, PCAP export
│   ├── packet_parser.py    # Dissects frames into structured ParsedPacket objects
│   ├── formatter.py        # Terminal rendering with Rich (stream and verbose views)
│   └── stats.py            # Real-time traffic aggregation and summary tables
└── tests/
    ├── test_parser.py      # Unit tests for multi-layer protocol dissection
    └── test_stats.py       # Unit tests for metrics accumulation and formatting
```

---

## Prerequisites & Permissions

Network packet sniffing operates at the Data Link/Network layer through raw sockets. On Linux and macOS systems, capturing raw packets requires administrative privileges (`root` or `sudo`).

- **Operating System:** Linux (Debian, Ubuntu, Kali, Arch, Fedora) or macOS
- **Python:** Version 3.8 or higher
- **Privileges:** `sudo` access to open raw socket descriptors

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
usage: sniffer.py [-h] [-i INTERFACE] [-f FILTER] [-c COUNT] [-w PCAP_PATH]
                  [-v] [--no-payload] [-l]

Options:
  -h, --help            Show this help message and exit.
  -i, --interface IFACE Network interface to sniff on (e.g., eth0, wlan0, lo).
  -f, --filter FILTER   BPF filter expression (e.g., "tcp", "udp port 53", "icmp").
  -c, --count COUNT     Number of packets to capture before stopping (0 = continuous).
  -w, --write PCAP      Save captured packets to a .pcap file.
  -v, --verbose         Display comprehensive multi-layer inspection with full hex dump.
  --no-payload          Omit payload string in stream mode for a compact view.
  -l, --list-interfaces List detected network interfaces on the system and exit.
```

---

### Examples

#### 1. Basic Continuous Sniffing
Sniffs traffic on the default network interface until interrupted (`Ctrl+C`):
```bash
sudo ./venv/bin/python3 sniffer.py
```

#### 2. Filtering Traffic with BPF
Sniff only DNS queries and responses on `eth0`:
```bash
sudo ./venv/bin/python3 sniffer.py -i eth0 -f "udp port 53"
```

Sniff only HTTP/HTTPS traffic:
```bash
sudo ./venv/bin/python3 sniffer.py -f "tcp port 80 or tcp port 443"
```

Sniff only ICMP (ping) packets:
```bash
sudo ./venv/bin/python3 sniffer.py -i lo -f "icmp"
```

#### 3. Verbose Mode & Payload Hex Dumps
Inspect complete packet headers and dual Hex/ASCII payload representations:
```bash
sudo ./venv/bin/python3 sniffer.py -i lo -c 5 -v
```

#### 4. Packet Limit & PCAP Export
Capture 100 packets and save them to `capture.pcap` for Wireshark analysis:
```bash
sudo ./venv/bin/python3 sniffer.py -c 100 -w capture.pcap
```

#### 5. Listing Detected Network Interfaces
List all network adapters available on the host (does not require root):
```bash
./venv/bin/python3 sniffer.py -l
```

---

## Session Summary & Analytics

Upon capturing the designated number of packets or when terminated via `Ctrl+C`, the sniffer outputs a comprehensive session report:

```text
======================================================================
            CAPTURE SESSION SUMMARY & STATISTICS
======================================================================
Session Overview
┏━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━┓
┃ Metric                 ┃ Value          ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━┩
│ Duration               │ 12.45 seconds  │
│ Total Packets Captured │ 84             │
│ Total Data Captured    │ 14.82 KB       │
│ Average Capture Rate   │ 6.75 pkts/sec  │
└────────────────────────┴────────────────┘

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
│ 192.168.1.1     │           12 │ 224.0.0.251        │               24 │
└─────────────────┴──────────────┴────────────────────┴──────────────────┘
======================================================================
```

---

## Running Automated Tests

A dedicated unit test suite tests packet decoding, layer dissection, and statistical calculations without requiring root privileges:

```bash
./venv/bin/python3 -m unittest discover -s tests
```

---

## Ethical & Legal Disclaimer

> **IMPORTANT:** This software is developed strictly for **educational, defensive, and authorized diagnostic purposes** as part of cybersecurity training.
> 
> Unauthorized interception of network communications may violate federal, state, and international cyber laws (including the **Computer Fraud and Abuse Act (CFAA)** and **Electronic Communications Privacy Act (ECPA)**). Always ensure you have **explicit, written authorization** from the network owner before monitoring network traffic. The authors assume no liability for misuse of this utility.