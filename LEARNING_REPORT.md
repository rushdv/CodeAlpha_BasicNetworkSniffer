# Technical Report: Network Protocol Analysis & Sniffer Architecture

**Internship:** CodeAlpha Cybersecurity Internship  
**Task 1:** Basic Network Sniffer  
**Author:** Shihab Shahriar Rashu  
**Date:** November 2026  

---

## Executive Summary

The objective of this project was to design, implement, and verify a production-grade, modular network traffic inspection tool in Python capable of capturing live network packets, dissecting headers across the OSI reference model, analyzing protocol behavior, and detecting passive security anomalies. 

This report documents the architectural principles, packet parsing mechanics, low-level binary struct decoding, and defensive cybersecurity insights established during the implementation.

---

## 1. Network Communication & The OSI 7-Layer Model

Network traffic travels through a layered protocol stack where each layer wraps data received from the higher layer with its own headers (encapsulation):

```
+-------------------------------------------------------------------------+
| Layer 7: Application Layer (HTTP / DNS / Plaintext Payload)             |
+-------------------------------------------------------------------------+
| Layer 4: Transport Layer   (TCP / UDP / ICMP)                           |
+-------------------------------------------------------------------------+
| Layer 3: Network Layer     (IPv4 / IPv6 / ARP)                          |
+-------------------------------------------------------------------------+
| Layer 2: Data Link Layer   (Ethernet Frames, Source & Destination MAC)  |
+-------------------------------------------------------------------------+
| Layer 1: Physical Layer    (Bits, Network Interface Card PHY)           |
+-------------------------------------------------------------------------+
```

### Layer 2: Data Link Layer (Ethernet II)
- **Ethernet Header (14 bytes):**
  - **Destination MAC (6 bytes):** Hardware address of the next-hop interface.
  - **Source MAC (6 bytes):** Hardware address of the sending network adapter.
  - **EtherType (2 bytes):** Designates the payload protocol (`0x0800` for IPv4, `0x0806` for ARP, `0x86DD` for IPv6).

### Layer 3: Network Layer (IPv4)
- **IPv4 Header (20 bytes standard, up to 60 bytes with options):**
  - **Version & IHL (1 byte):** 4-bit version (`4`) and 4-bit Internet Header Length (measured in 32-bit words).
  - **Total Length (2 bytes):** Size of the entire datagram (header + payload).
  - **Time to Live (TTL) (1 byte):** Hop counter decremented by each router. Prevents infinite packet loops.
  - **Protocol (1 byte):** Identifies the L4 transport layer (`1` = ICMP, `6` = TCP, `17` = UDP).
  - **Source & Destination IP Addresses (4 bytes each):** 32-bit logical endpoints.

### Layer 4: Transport Layer (TCP vs. UDP vs. ICMP)
- **Transmission Control Protocol (TCP):** Connection-oriented, reliable byte stream.
  - **3-Way Handshake:** Connection established via `SYN` $\rightarrow$ `SYN-ACK` $\rightarrow$ `ACK`.
  - **Control Flags:** 
    - `SYN` (Synchronize sequence numbers)
    - `ACK` (Acknowledge received segment)
    - `FIN` (Graceful connection teardown)
    - `RST` (Immediate connection abort)
    - `PSH` (Push buffered data to receiving application)
    - `URG` (Urgent pointer field significant)
  - **Sequence & Acknowledgment Numbers (32 bits each):** Guarantees in-order delivery and packet loss retransmission.
- **User Datagram Protocol (UDP):** Connectionless, lightweight transport without handshakes or retransmission. Header is only 8 bytes (`Source Port`, `Destination Port`, `Length`, `Checksum`).
- **Internet Control Message Protocol (ICMP):** Network diagnostics and error reporting. Employs `Type` and `Code` fields (e.g., Type 8 = Echo Request, Type 0 = Echo Reply).

---

## 2. Mechanics of Packet Sniffing

### Promiscuous Mode vs. Non-Promiscuous Mode
By default, a Network Interface Card (NIC) silently discards any incoming frame whose destination MAC address does not match its own hardware address or a broadcast address. When put into **Promiscuous Mode**, the NIC driver passes *every* frame received on the physical medium up to the OS kernel, enabling network monitoring and diagnostic visibility.

### Low-Level Raw Sockets (`AF_PACKET`)
On Linux systems, standard sockets (`AF_INET`) automatically strip L2 and L3 headers before handing payload bytes to user space. To inspect raw frames, our implementation accesses Linux `AF_PACKET` sockets (`socket.SOCK_RAW, socket.ntohs(ETH_P_ALL)`), receiving complete Ethernet frames directly from the device driver queue.

### Berkeley Packet Filters (BPF)
BPF allows the user to define a filter expression (e.g., `tcp port 80`) that is compiled into bytecode and executed inside the kernel. Unmatched packets are dropped in kernel space, saving high context-switching and memory-copy overhead between kernel and user space.

---

## 3. Engineering Implementation & Architectural Design

### Dual Capturing Engines
To provide both flexibility and deep conceptual rigor, the project implements two interchangeable capture backends:
1. **Scapy Engine (`core/sniffer_engine.py`):** High-level capture supporting Berkeley Packet Filter syntax, packet reconstruction, and PCAP export (`wrpcap`).
2. **Raw Socket Engine (`core/raw_socket_engine.py`):** Pure Python low-level frame dissection using standard library `struct.unpack`. Demonstrates manual binary header parsing without external protocol decoders:
   - Ethernet: `struct.unpack('!6s6sH', raw_frame[:14])`
   - IPv4: `struct.unpack('!BBHHHBBH4s4s', l3_data[:20])`
   - TCP: `struct.unpack('!HHLLBBHHH', l4_data[:20])`

### Payload Hex & ASCII Synchronization
To inspect unencrypted application payloads safely, the tool provides a dual-column Wireshark-style dump:
- Offset address (`0000`, `0010`, etc.)
- 16-byte hex representation (`48 65 6c 6c 6f ...`)
- Printable ASCII representation where non-printable binary bytes ($< 32$ or $> 126$) are sanitized to dots (`.`), preventing terminal escape code corruption.

---

## 4. Passive Cyber Threat Detection Engine

In cybersecurity operations, a sniffer serves as the foundation for Network Intrusion Detection Systems (NIDS). This project integrates real-time passive detection rules:

| Detection Rule | Mechanism | Security Objective |
| :--- | :--- | :--- |
| **Port Scan Detection** | Sliding time-window tracking of consecutive TCP `SYN` packets without `ACK` across $\ge 5$ distinct destination ports. | Identifies adversary network reconnaissance (e.g., Nmap SYN scans). |
| **Plaintext Credential Exposure** | Regex pattern matching for unencrypted authentication keywords (`password=`, `Authorization: Basic`, `Bearer`, `USER`/`PASS`). | Highlights compliance violations and insecure transmission of credentials. |
| **ICMP Anomaly / Tunneling** | Flagging ICMP Echo packets with abnormally large payload volumes ($> 800$ bytes). | Detects covert channels, data exfiltration, or ICMP tunnel backdoors. |
| **Targeted Pattern Search** | User-defined byte-level substring matching across live streams (`--search`). | Enables SOC analysts to trace specific IOCs, API keys, or malicious indicators in real time. |

---

## 5. Session Metrics & SIEM Log Export

For security analytics and audit trails, the sniffer implements:
- **Real-Time Statistical Counters:** Accumulates duration, packet velocity, volume, protocol percentage distribution, and top communicating endpoints (Top Talkers).
- **Multi-Format Export Pipeline:**
  - **PCAP Export (`.pcap`):** Fully compatible with Wireshark, Zeek, and NetworkMiner.
  - **Structured JSON (`--json`):** Machine-readable hierarchical log format for SIEM ingestion (Elasticsearch/Splunk).
  - **Tabular CSV (`--csv`):** Standard tabular format for incident triage and spreadsheet reporting.

---

## 6. Conclusion & Takeaways

Developing this Basic Network Sniffer provided practical mastery over:
1. Low-level networking protocols and binary frame structures.
2. The nuances between kernel-space BPF filtering and manual socket frame decoding.
3. Building robust, defensive cybersecurity capabilities (NIDS heuristics, plaintext data leak monitoring).
4. Adhering to professional software engineering standards with modular architectures, unit tests, and comprehensive technical documentation.
