"""
Output Formatter Module.
Renders parsed packets with rich visual styling, protocol badges, and structured dumps.
"""

from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from .packet_parser import ParsedPacket


class OutputFormatter:
    """Handles terminal formatting and colorization for packets and statistics."""

    PROTO_COLORS = {
        "TCP": "bold cyan",
        "UDP": "bold yellow",
        "ICMP": "bold magenta",
        "ARP": "bold green",
        "OTHER": "bold white",
    }

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()

    def print_banner(self, interface: str, bpf_filter: Optional[str], count: int, pcap_path: Optional[str]):
        """Displays startup configuration banner."""
        banner_table = Table.grid(padding=(0, 2))
        banner_table.add_column(style="bold cyan")
        banner_table.add_column(style="white")

        banner_table.add_row("Interface:", f"[bold green]{interface}[/bold green]")
        banner_table.add_row("BPF Filter:", f"[bold yellow]{bpf_filter or 'None (Capturing All Traffic)'}[/bold yellow]")
        banner_table.add_row("Packet Limit:", f"{count if count > 0 else 'Unlimited (Press Ctrl+C to stop)'}")
        banner_table.add_row("PCAP Export:", f"[bold magenta]{pcap_path or 'Disabled'}[/bold magenta]")

        self.console.print(
            Panel(
                banner_table,
                title="[bold green]CodeAlpha - Basic Network Sniffer[/bold green]",
                subtitle="[dim]Defensive Network Traffic Analyzer[/dim]",
                border_style="bright_blue",
            )
        )
        self.console.print("[dim green]Sniffer started. Listening for incoming packets...[/dim green]\n")

    def format_packet_stream(self, packet: ParsedPacket, show_payload_preview: bool = True):
        """Displays a single concise, color-coded line for continuous streaming."""
        proto_color = self.PROTO_COLORS.get(packet.l4_proto, "bold white")
        proto_badge = f"[{proto_color}][{packet.l4_proto:^5}][/{proto_color}]"

        src_endpoint = f"{packet.src_ip or packet.src_mac or 'Unknown'}"
        if packet.src_port:
            src_endpoint += f":{packet.src_port}"

        dst_endpoint = f"{packet.dst_ip or packet.dst_mac or 'Unknown'}"
        if packet.dst_port:
            dst_endpoint += f":{packet.dst_port}"

        # Extra protocol specifics
        extra_info = []
        if packet.tcp_flags:
            flags_str = ",".join(packet.tcp_flags)
            extra_info.append(f"Flags=[{flags_str}]")
        if packet.icmp_desc:
            extra_info.append(f"({packet.icmp_desc})")
        if packet.arp_op:
            extra_info.append(f"({packet.arp_op})")
        if packet.dns_query:
            extra_info.append(f"Query: {packet.dns_query}")

        info_str = " ".join(extra_info)

        line = (
            f"[dim]{packet.timestamp}[/dim] "
            f"{proto_badge} "
            f"[bold white]{src_endpoint:>21}[/bold white] -> [bold white]{dst_endpoint:<21}[/bold white] "
            f"[dim]Len={packet.length:<5}[/dim] "
            f"{info_str}"
        )

        if show_payload_preview and packet.payload_preview:
            line += f" | [cyan]\"{packet.payload_preview}\"[/cyan]"

        self.console.print(line)

        if packet.threat_alerts:
            for alert in packet.threat_alerts:
                color = "bold red" if alert.severity == "HIGH" else "bold yellow"
                self.console.print(f"   [{color}]🚨 [SECURITY ALERT - {alert.alert_type}] {alert.description}[/{color}]")

    def format_packet_verbose(self, packet: ParsedPacket, packet_num: int):
        """Displays a structured multi-layer panel with full details and payload hex dump."""
        table = Table(show_header=False, box=None, padding=(0, 1))
        table.add_column("Field", style="bold cyan", width=18)
        table.add_column("Value", style="white")

        # Security Alerts
        if packet.threat_alerts:
            alerts_text = "\n".join(
                f"[bold red]🚨 [{a.alert_type}]:[/bold red] {a.description}"
                for a in packet.threat_alerts
            )
            table.add_row("Security Alert:", alerts_text)

        # Layer 2 Details
        if packet.src_mac or packet.dst_mac:
            table.add_row("Ethernet (L2):", f"MAC: {packet.src_mac} -> {packet.dst_mac} (Type: {packet.eth_type or 'N/A'})")

        # Layer 3 Details
        if packet.src_ip or packet.dst_ip:
            ver = f"IPv{packet.ip_version}" if packet.ip_version else "IP"
            ttl_info = f", TTL: {packet.ttl}" if packet.ttl is not None else ""
            table.add_row(f"{ver} (L3):", f"{packet.src_ip} -> {packet.dst_ip}{ttl_info}")

        # Layer 4 Details
        proto_color = self.PROTO_COLORS.get(packet.l4_proto, "white")
        l4_info = f"[{proto_color}]{packet.l4_proto}[/{proto_color}]"
        if packet.src_port or packet.dst_port:
            l4_info += f" Port: {packet.src_port} -> {packet.dst_port}"
        if packet.tcp_flags:
            l4_info += f" | Flags: {', '.join(packet.tcp_flags)}"
        if packet.tcp_seq is not None:
            l4_info += f" | Seq: {packet.tcp_seq} Ack: {packet.tcp_ack}"
        if packet.icmp_desc:
            l4_info += f" | {packet.icmp_desc} (Code: {packet.icmp_code})"
        if packet.arp_op:
            l4_info += f" | Op: {packet.arp_op}"
        table.add_row("Transport (L4):", l4_info)

        # Application / DNS
        if packet.dns_query:
            table.add_row("DNS Query:", packet.dns_query)

        # Payload
        if packet.payload_hex_dump:
            table.add_row("Payload:", f"{packet.payload_len} bytes")
            table.add_row("", f"[dim green]{packet.payload_hex_dump}[/dim green]")

        panel = Panel(
            table,
            title=f"[bold]Packet #{packet_num} | {packet.timestamp} | Total: {packet.length} bytes[/bold]",
            border_style=self.PROTO_COLORS.get(packet.l4_proto, "white"),
        )
        self.console.print(panel)
