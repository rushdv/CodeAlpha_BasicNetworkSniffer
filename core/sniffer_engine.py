"""
Sniffer Engine Module.
Coordinates low-level packet capture, interface detection, callback handling, and PCAP writing.
"""

import os
import sys
from typing import Optional, List, Callable
from scapy.all import sniff, get_if_list, conf, wrpcap, Packet
from rich.console import Console

from .packet_parser import PacketParser, ParsedPacket
from .formatter import OutputFormatter
from .stats import TrafficStatistics
from .threat_detector import ThreatDetector
from .exporter import DataExporter


class SnifferEngine:
    """Core engine to manage packet sniffing lifecycle."""

    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        count: int = 0,
        verbose: bool = False,
        show_payload: bool = True,
        pcap_path: Optional[str] = None,
        json_path: Optional[str] = None,
        csv_path: Optional[str] = None,
        detect_threats: bool = True,
        search_query: Optional[str] = None,
        console: Optional[Console] = None,
    ):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.count = count
        self.verbose = verbose
        self.show_payload = show_payload
        self.pcap_path = pcap_path
        self.console = console or Console()

        self.formatter = OutputFormatter(self.console)
        self.stats = TrafficStatistics()
        self.threat_detector = ThreatDetector(search_query=search_query) if detect_threats else None
        self.exporter = DataExporter(json_path=json_path, csv_path=csv_path)
        self.packet_counter = 0
        self.captured_packets: List[Packet] = []

    @staticmethod
    def check_privileges() -> bool:
        """Returns True if running with administrative / root privileges."""
        if os.name == "posix":
            return os.geteuid() == 0
        return True

    @staticmethod
    def get_available_interfaces() -> List[str]:
        """Returns a list of network interfaces detected on the system."""
        try:
            return get_if_list()
        except Exception:
            return []

    def _resolve_interface(self) -> str:
        """Resolves and validates the target network interface."""
        available = self.get_available_interfaces()

        if self.interface:
            if self.interface not in available:
                self.console.print(
                    f"[bold red]Error:[/bold red] Specified interface '{self.interface}' not found.\n"
                    f"Available interfaces: {', '.join(available)}"
                )
                sys.exit(1)
            return self.interface

        # Auto-detect default interface
        default_iface = conf.iface.name if hasattr(conf.iface, "name") else str(conf.iface)
        if default_iface in available:
            return default_iface

        # Fallback to first non-loopback interface if available
        for iface in available:
            if not iface.startswith("lo"):
                return iface

        return available[0] if available else "any"

    def _packet_callback(self, raw_packet: Packet):
        """Callback invoked for each captured packet."""
        self.packet_counter += 1

        if self.pcap_path:
            self.captured_packets.append(raw_packet)

        parsed = PacketParser.parse(raw_packet)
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

    def start(self):
        """Starts sniffing network packets."""
        if not self.check_privileges():
            self.console.print(
                "[dim yellow]Notice: Running without UID 0. If socket creation fails, root privileges (sudo/su) or CAP_NET_RAW capability will be required.[/dim yellow]"
            )

        resolved_iface = self._resolve_interface()
        self.formatter.print_banner(
            interface=resolved_iface,
            bpf_filter=self.bpf_filter,
            count=self.count,
            pcap_path=self.pcap_path,
        )

        try:
            sniff(
                iface=resolved_iface,
                filter=self.bpf_filter,
                prn=self._packet_callback,
                count=self.count,
                store=False,
            )
        except KeyboardInterrupt:
            self.console.print("\n[yellow]Capture interrupted by user (Ctrl+C).[/yellow]")
        except (PermissionError, OSError) as err:
            self.console.print(
                f"\n[bold red]Socket Error (Permission Denied):[/bold red] {err}\n"
                "[yellow]Packet capture requires raw network socket privileges. Try one of the following:[/yellow]\n"
                "  1. Run with sudo: [bold]sudo ./venv/bin/python3 sniffer.py[/bold] (or [bold]/usr/bin/sudo[/bold])\n"
                "  2. Switch to root with su: [bold]su -c \"./venv/bin/python3 sniffer.py\"[/bold]\n"
                "  3. Grant CAP_NET_RAW capability:\n"
                "     [bold]sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f ./venv/bin/python3)[/bold]\n"
            )
            sys.exit(1)
        except Exception as e:
            self.console.print(f"[bold red]Unexpected error during sniffing:[/bold red] {e}")
            sys.exit(1)
        finally:
            self.stats.finalize()
            self.stats.display_summary(self.console)
            self._save_pcap()
            saved_exports = self.exporter.finalize()
            for exp in saved_exports:
                self.console.print(f"[bold green]Successfully exported session data to:[/bold green] [cyan]{exp}[/cyan]")

    def _save_pcap(self):
        """Saves captured packets to the specified PCAP file path if enabled."""
        if not self.pcap_path:
            return

        if not self.captured_packets:
            self.console.print("[dim yellow]No packets to save to PCAP file.[/dim yellow]")
            return

        try:
            wrpcap(self.pcap_path, self.captured_packets)
            self.console.print(
                f"[bold green]Successfully exported {len(self.captured_packets)} packets to PCAP:[/bold green] "
                f"[cyan]{self.pcap_path}[/cyan]\n"
            )
        except Exception as err:
            self.console.print(f"[bold red]Failed to write PCAP file:[/bold red] {err}")
