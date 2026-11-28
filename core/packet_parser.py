"""
Packet Parser Module.
Responsible for dissecting and extracting information from network packets across layers.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, List, Dict, Any
from scapy.packet import Packet
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS


@dataclass
class ParsedPacket:
    """Structured representation of a dissected network packet."""
    timestamp: str
    length: int
    summary: str

    # Layer 2 - Data Link
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    eth_type: Optional[str] = None

    # Layer 3 - Network
    ip_version: Optional[int] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ttl: Optional[int] = None
    ip_proto_name: Optional[str] = None

    # Layer 4 - Transport
    l4_proto: str = "OTHER"
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: List[str] = field(default_factory=list)
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    icmp_desc: Optional[str] = None

    # ARP Specific
    arp_op: Optional[str] = None
    arp_src_mac: Optional[str] = None
    arp_dst_mac: Optional[str] = None
    arp_src_ip: Optional[str] = None
    arp_dst_ip: Optional[str] = None

    # DNS Info
    dns_query: Optional[str] = None

    # Layer 7 / Payload
    payload_len: int = 0
    payload_preview: Optional[str] = None
    payload_hex_dump: Optional[str] = None
    raw_payload: bytes = b""

    # Security & Threat Alerts
    threat_alerts: List[Any] = field(default_factory=list)


class PacketParser:
    """Dissects Scapy packet objects into structured ParsedPacket records."""

    ICMP_TYPE_MAP = {
        0: "Echo Reply",
        3: "Destination Unreachable",
        5: "Redirect",
        8: "Echo Request",
        11: "Time Exceeded",
        12: "Parameter Problem",
        13: "Timestamp Request",
        14: "Timestamp Reply",
    }

    TCP_FLAG_MAP = {
        "F": "FIN",
        "S": "SYN",
        "R": "RST",
        "P": "PSH",
        "A": "ACK",
        "U": "URG",
        "E": "ECE",
        "C": "CWR",
    }

    @classmethod
    def parse(cls, packet: Packet) -> ParsedPacket:
        """Parses a Scapy packet and extracts multi-layer metadata."""
        now = datetime.fromtimestamp(float(packet.time)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        parsed = ParsedPacket(
            timestamp=now,
            length=len(packet),
            summary=packet.summary(),
        )

        # 1. Parse Layer 2 (Ethernet)
        if packet.haslayer(Ether):
            eth = packet[Ether]
            parsed.src_mac = eth.src
            parsed.dst_mac = eth.dst
            parsed.eth_type = hex(eth.type)

        # 2. Parse Layer 3 (IPv4 / IPv6 / ARP)
        if packet.haslayer(IP):
            ip = packet[IP]
            parsed.ip_version = 4
            parsed.src_ip = ip.src
            parsed.dst_ip = ip.dst
            parsed.ttl = ip.ttl
            parsed.ip_proto_name = ip.sprintf("%IP.proto%")
        elif packet.haslayer(IPv6):
            ip6 = packet[IPv6]
            parsed.ip_version = 6
            parsed.src_ip = ip6.src
            parsed.dst_ip = ip6.dst
            parsed.ttl = ip6.hlim
            parsed.ip_proto_name = ip6.sprintf("%IPv6.nh%")
        elif packet.haslayer(ARP):
            arp = packet[ARP]
            parsed.l4_proto = "ARP"
            op_code = arp.op
            parsed.arp_op = "who-has" if op_code == 1 else "is-at" if op_code == 2 else f"op-{op_code}"
            parsed.arp_src_mac = arp.hwsrc
            parsed.arp_dst_mac = arp.hwdst
            parsed.arp_src_ip = arp.psrc
            parsed.arp_dst_ip = arp.pdst
            parsed.src_ip = arp.psrc
            parsed.dst_ip = arp.pdst

        # 3. Parse Layer 4 (TCP / UDP / ICMP)
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            parsed.l4_proto = "TCP"
            parsed.src_port = tcp.sport
            parsed.dst_port = tcp.dport
            parsed.tcp_seq = tcp.seq
            parsed.tcp_ack = tcp.ack
            parsed.tcp_flags = [
                cls.TCP_FLAG_MAP.get(flag_char, flag_char)
                for flag_char in str(tcp.flags)
            ]
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            parsed.l4_proto = "UDP"
            parsed.src_port = udp.sport
            parsed.dst_port = udp.dport
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            parsed.l4_proto = "ICMP"
            parsed.icmp_type = icmp.type
            parsed.icmp_code = icmp.code
            parsed.icmp_desc = cls.ICMP_TYPE_MAP.get(icmp.type, f"Type {icmp.type}")

        # 4. Check for Application Protocols (e.g., DNS)
        if packet.haslayer(DNS):
            dns = packet[DNS]
            if dns.qd:
                try:
                    parsed.dns_query = dns.qd.qname.decode("utf-8", errors="replace").rstrip(".")
                except Exception:
                    pass

        # 5. Extract Payload & Generate Dumps
        raw_payload = bytes(packet.payload.payload.payload) if hasattr(packet.payload, "payload") else b""
        if not raw_payload and hasattr(packet, "load"):
            raw_payload = bytes(packet.load)

        if raw_payload:
            parsed.raw_payload = raw_payload
            parsed.payload_len = len(raw_payload)
            parsed.payload_preview = cls._sanitize_ascii(raw_payload[:64])
            parsed.payload_hex_dump = cls._generate_hex_dump(raw_payload)

        return parsed

    @staticmethod
    def _sanitize_ascii(data: bytes) -> str:
        """Converts bytes to printable ASCII string, replacing non-printable bytes with '.'."""
        return "".join(chr(b) if 32 <= b <= 126 else "." for b in data)

    @classmethod
    def _generate_hex_dump(cls, data: bytes, max_bytes: int = 256) -> str:
        """
        Generates a standard dual Hex and ASCII dump (Wireshark/hexdump style).
        Formatted in 16-byte lines: OFFSET | HEX VALUES | ASCII REPRESENTATION.
        """
        lines = []
        truncated = len(data) > max_bytes
        view_data = data[:max_bytes]

        for offset in range(0, len(view_data), 16):
            chunk = view_data[offset:offset + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            hex_part = hex_part.ljust(48)  # 16 bytes * 3 chars - 1 trailing space = 47 -> pad 48
            ascii_part = cls._sanitize_ascii(chunk)
            lines.append(f"{offset:04x}   {hex_part}  |{ascii_part}|")

        if truncated:
            lines.append(f"... [Truncated: displaying {max_bytes} of {len(data)} total payload bytes]")

        return "\n".join(lines)
