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
        self.stats.update(parsed)

        if self.verbose:
            self.formatter.format_packet_verbose(parsed, self.packet_counter)
        else:
            self.formatter.format_packet_stream(parsed, show_payload_preview=self.show_payload)

    def start(self):
        """Starts sniffing network packets."""
        if not self.check_privileges():
            self.console.print(
                "[bold red]Permission Denied:[/bold red] Raw socket capturing requires root/administrator privileges.\n"
                "[yellow]Please run this program with [bold]sudo[/bold]:\n"
                f"    sudo {' '.join(sys.argv)}[/yellow]"
            )
            sys.exit(1)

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
        except PermissionError:
            self.console.print("[bold red]Socket error: Insufficient permissions to sniff packets.[/bold red]")
            sys.exit(1)
        except Exception as e:
            self.console.print(f"[bold red]Unexpected error during sniffing:[/bold red] {e}")
            sys.exit(1)
        finally:
            self.stats.finalize()
            self.stats.display_summary(self.console)
            self._save_pcap()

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
