"""
Raw Socket Sniffer Engine.
Captures network frames directly via Linux AF_PACKET raw sockets and unpacks binary headers using struct.
"""

import os
import sys
import socket
import struct
from datetime import datetime
from typing import Optional, List, Tuple
from rich.console import Console

from .packet_parser import ParsedPacket, PacketParser
from .formatter import OutputFormatter
from .stats import TrafficStatistics
from .threat_detector import ThreatDetector
from .exporter import DataExporter


class RawSocketEngine:
    """Low-level raw socket sniffer utilizing struct unpacking."""

    ETH_P_ALL = 0x0003  # Capture all network layer protocols

    def __init__(
        self,
        interface: Optional[str] = None,
        count: int = 0,
        verbose: bool = False,
        show_payload: bool = True,
        detect_threats: bool = True,
        search_query: Optional[str] = None,
        json_path: Optional[str] = None,
        csv_path: Optional[str] = None,
        console: Optional[Console] = None,
    ):
        self.interface = interface or "lo"
        self.count = count
        self.verbose = verbose
        self.show_payload = show_payload
        self.console = console or Console()

        self.formatter = OutputFormatter(self.console)
        self.stats = TrafficStatistics()
        self.threat_detector = ThreatDetector(search_query=search_query) if detect_threats else None
        self.exporter = DataExporter(json_path=json_path, csv_path=csv_path)
        self.packet_counter = 0

    @staticmethod
    def format_mac(raw_mac: bytes) -> str:
        """Formats 6 raw bytes into a human-readable MAC address (XX:XX:XX:XX:XX:XX)."""
        return ":".join(f"{b:02x}" for b in raw_mac)

    def unpack_ethernet(self, raw_data: bytes) -> Tuple[str, str, int, bytes]:
        """Unpacks 14-byte Ethernet frame header."""
        dst_mac, src_mac, eth_proto = struct.unpack("!6s6sH", raw_data[:14])
        return self.format_mac(dst_mac), self.format_mac(src_mac), socket.ntohs(eth_proto), raw_data[14:]

    def unpack_ipv4(self, payload: bytes) -> Optional[Tuple[int, int, int, str, str, bytes]]:
        """Unpacks IPv4 header: returns (version, ihl, protocol, src_ip, dst_ip, data)."""
        if len(payload) < 20:
            return None
        version_ihl = payload[0]
        version = version_ihl >> 4
        ihl = (version_ihl & 0x0F) * 4
        if len(payload) < ihl:
            return None

        ttl, proto, src, dst = struct.unpack("!8xBB2x4s4s", payload[:20])
        src_ip = socket.inet_ntoa(src)
        dst_ip = socket.inet_ntoa(dst)
        return version, ihl, proto, src_ip, dst_ip, payload[ihl:]

    def unpack_tcp(self, data: bytes) -> Optional[Tuple[int, int, int, int, List[str], bytes]]:
        """Unpacks TCP header: returns (sport, dport, seq, ack, flags, payload)."""
        if len(data) < 20:
            return None
        sport, dport, seq, ack, offset_reserved, flags_byte = struct.unpack("!HHLLBB", data[:14])
        offset = (offset_reserved >> 4) * 4
        if len(data) < offset:
            return None

        flags = []
        if flags_byte & 0x01:
            flags.append("FIN")
        if flags_byte & 0x02:
            flags.append("SYN")
        if flags_byte & 0x04:
            flags.append("RST")
        if flags_byte & 0x08:
            flags.append("PSH")
        if flags_byte & 0x10:
            flags.append("ACK")
        if flags_byte & 0x20:
            flags.append("URG")

        return sport, dport, seq, ack, flags, data[offset:]

    def unpack_udp(self, data: bytes) -> Optional[Tuple[int, int, int, bytes]]:
        """Unpacks UDP header: returns (sport, dport, length, payload)."""
        if len(data) < 8:
            return None
        sport, dport, length, _ = struct.unpack("!HHHH", data[:8])
        return sport, dport, length, data[8:]

    def unpack_icmp(self, data: bytes) -> Optional[Tuple[int, int, bytes]]:
        """Unpacks ICMP header: returns (type, code, payload)."""
        if len(data) < 4:
            return None
        icmp_type, icmp_code, _ = struct.unpack("!BBH", data[:4])
        return icmp_type, icmp_code, data[4:]

    def unpack_arp(self, data: bytes) -> Optional[Tuple[str, str, str, str, str]]:
        """Unpacks ARP header: returns (op, src_mac, src_ip, dst_mac, dst_ip)."""
        if len(data) < 28:
            return None
        op_code, src_mac, src_ip, dst_mac, dst_ip = struct.unpack("!6xH6s4s6s4s", data[:28])
        op_str = "who-has" if op_code == 1 else "is-at" if op_code == 2 else f"op-{op_code}"
        return (
            op_str,
            self.format_mac(src_mac),
            socket.inet_ntoa(src_ip),
            self.format_mac(dst_mac),
            socket.inet_ntoa(dst_ip),
        )

    def dissect_frame(self, raw_frame: bytes) -> ParsedPacket:
        """Dissects a raw network frame into a structured ParsedPacket object."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        total_len = len(raw_frame)

        if len(raw_frame) < 14:
            return ParsedPacket(timestamp=now, length=total_len, summary="Truncated frame")

        dst_mac, src_mac, eth_proto, l3_data = self.unpack_ethernet(raw_frame)
        parsed = ParsedPacket(
            timestamp=now,
            length=total_len,
            summary=f"Ethernet Frame ({src_mac} -> {dst_mac})",
            src_mac=src_mac,
            dst_mac=dst_mac,
            eth_type=hex(eth_proto),
        )

        # 0x0800 = IPv4 (after socket.ntohs)
        if eth_proto == 8 or eth_proto == 0x0800:
            ipv4_info = self.unpack_ipv4(l3_data)
            if ipv4_info:
                version, ihl, proto_num, src_ip, dst_ip, l4_data = ipv4_info
                parsed.ip_version = version
                parsed.src_ip = src_ip
                parsed.dst_ip = dst_ip

                if proto_num == 6:  # TCP
                    parsed.l4_proto = "TCP"
                    tcp_info = self.unpack_tcp(l4_data)
                    if tcp_info:
                        sport, dport, seq, ack, flags, payload = tcp_info
                        parsed.src_port = sport
                        parsed.dst_port = dport
                        parsed.tcp_seq = seq
                        parsed.tcp_ack = ack
                        parsed.tcp_flags = flags
                        self._attach_payload(parsed, payload)
                elif proto_num == 17:  # UDP
                    parsed.l4_proto = "UDP"
                    udp_info = self.unpack_udp(l4_data)
                    if udp_info:
                        sport, dport, _, payload = udp_info
                        parsed.src_port = sport
                        parsed.dst_port = dport
                        self._attach_payload(parsed, payload)
                elif proto_num == 1:  # ICMP
                    parsed.l4_proto = "ICMP"
                    icmp_info = self.unpack_icmp(l4_data)
                    if icmp_info:
                        itype, icode, payload = icmp_info
                        parsed.icmp_type = itype
                        parsed.icmp_code = icode
                        parsed.icmp_desc = PacketParser.ICMP_TYPE_MAP.get(itype, f"Type {itype}")
                        self._attach_payload(parsed, payload)
                else:
                    parsed.l4_proto = f"IP-{proto_num}"
                    self._attach_payload(parsed, l4_data)

        # 0x0806 = ARP
        elif eth_proto == 1544 or eth_proto == 0x0806:
            parsed.l4_proto = "ARP"
            arp_info = self.unpack_arp(l3_data)
            if arp_info:
                op_str, s_mac, s_ip, d_mac, d_ip = arp_info
                parsed.arp_op = op_str
                parsed.arp_src_mac = s_mac
                parsed.arp_src_ip = s_ip
                parsed.arp_dst_mac = d_mac
                parsed.arp_dst_ip = d_ip
                parsed.src_ip = s_ip
                parsed.dst_ip = d_ip

        return parsed

    @staticmethod
    def _attach_payload(parsed: ParsedPacket, payload: bytes):
        """Attaches sanitized payload preview and hex dump to parsed packet."""
        if payload:
            parsed.raw_payload = payload
            parsed.payload_len = len(payload)
            parsed.payload_preview = PacketParser._sanitize_ascii(payload[:64])
            parsed.payload_hex_dump = PacketParser._generate_hex_dump(payload)

    def start(self):
        """Executes raw socket capture loop."""
        if os.name != "posix":
            self.console.print("[bold red]Error: Raw socket AF_PACKET is only supported on Linux.[/bold red]")
            sys.exit(1)

        self.formatter.print_banner(
            interface=f"{self.interface} (Raw Socket AF_PACKET Engine)",
            bpf_filter="None (Raw Socket Mode)",
            count=self.count,
            pcap_path=None,
        )

        try:
            # Create raw socket listening to all network protocols (ETH_P_ALL)
            raw_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(self.ETH_P_ALL))
            if self.interface:
                try:
                    raw_socket.bind((self.interface, 0))
                except OSError:
                    pass  # If bind fails on lo or any, continue listening generally
        except (PermissionError, OSError) as err:
            self.console.print(
                f"\n[bold red]Socket Error (Permission Denied):[/bold red] {err}\n"
                "[yellow]Raw socket creation requires administrator privileges.[/yellow]\n"
                "Run with: [bold]sudo ./venv/bin/python3 sniffer.py --engine socket[/bold]"
            )
            sys.exit(1)

        try:
            while True:
                raw_data, _ = raw_socket.recvfrom(65535)
                self.packet_counter += 1

                parsed = self.dissect_frame(raw_data)
                if self.threat_detector:
                    parsed.threat_alerts = self.threat_detector.analyze(
                        src_ip=parsed.src_ip,
                        dst_ip=parsed.dst_ip,
                        l4_proto=parsed.l4_proto,
                        dst_port=parsed.dst_port,
                        tcp_flags=parsed.tcp_flags,
                        raw_payload=parsed.raw_payload,
                    )
                self.stats.update(parsed)
                self.exporter.add_packet(parsed)

                if self.verbose:
                    self.formatter.format_packet_verbose(parsed, self.packet_counter)
                else:
                    self.formatter.format_packet_stream(parsed, show_payload_preview=self.show_payload)

                if 0 < self.count <= self.packet_counter:
                    break
        except KeyboardInterrupt:
            self.console.print("\n[yellow]Capture interrupted by user (Ctrl+C).[/yellow]")
        finally:
            try:
                raw_socket.close()
            except Exception:
                pass
            self.stats.finalize()
            self.stats.display_summary(self.console)
            saved_exports = self.exporter.finalize()
            for exp in saved_exports:
                self.console.print(f"[bold green]Successfully exported session data to:[/bold green] [cyan]{exp}[/cyan]")
