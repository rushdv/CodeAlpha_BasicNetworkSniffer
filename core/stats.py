"""
Traffic Statistics Module.
Aggregates packet metrics, protocol breakdowns, and network endpoints.
"""

from collections import Counter
from datetime import datetime
from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from .packet_parser import ParsedPacket


class TrafficStatistics:
    """Collects and visualizes session metrics for network sniffing."""

    def __init__(self):
        self.start_time = datetime.now()
        self.end_time: Optional[datetime] = None
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts = Counter()
        self.src_ip_counts = Counter()
        self.dst_ip_counts = Counter()
        self.threat_alerts = []
        self.threat_type_counts = Counter()

    def update(self, packet: ParsedPacket):
        """Updates internal counters with information from a parsed packet."""
        self.total_packets += 1
        self.total_bytes += packet.length
        self.protocol_counts[packet.l4_proto] += 1

        if packet.src_ip:
            self.src_ip_counts[packet.src_ip] += 1
        if packet.dst_ip:
            self.dst_ip_counts[packet.dst_ip] += 1

        if packet.threat_alerts:
            for alert in packet.threat_alerts:
                self.threat_alerts.append(alert)
                self.threat_type_counts[alert.alert_type] += 1

    def finalize(self):
        """Marks the end of the capture session."""
        self.end_time = datetime.now()

    def display_summary(self, console: Console):
        """Displays formatted summary tables for session metrics."""
        if not self.end_time:
            self.finalize()

        duration = (self.end_time - self.start_time).total_seconds()
        duration_str = f"{duration:.2f} seconds" if duration > 0 else "0.00s"

        console.print("\n")
        console.print("[bold cyan]=" * 70)
        console.print("[bold yellow]            CAPTURE SESSION SUMMARY & STATISTICS[/bold yellow]")
        console.print("[bold cyan]=" * 70)

        # Overview Table
        overview_table = Table(title="Session Overview", show_header=True, header_style="bold green")
        overview_table.add_column("Metric", style="cyan")
        overview_table.add_column("Value", style="bold white")

        overview_table.add_row("Duration", duration_str)
        overview_table.add_row("Total Packets Captured", str(self.total_packets))
        overview_table.add_row("Total Data Captured", self._format_bytes(self.total_bytes))
        if duration > 0:
            avg_rate = self.total_packets / duration
            overview_table.add_row("Average Capture Rate", f"{avg_rate:.2f} packets/sec")
        overview_table.add_row("Security Alerts Triggered", f"[bold red]{len(self.threat_alerts)}[/bold red]" if self.threat_alerts else "[green]0 (Clean)[/green]")

        console.print(overview_table)

        if self.total_packets == 0:
            console.print("[dim yellow]No packets captured during this session.[/dim yellow]\n")
            return

        # Security Threats Table (if any alerts detected)
        if self.threat_alerts:
            threat_table = Table(title="🚨 Security Threats & Anomalies Detected", show_header=True, header_style="bold red")
            threat_table.add_column("Threat Type", style="bold yellow")
            threat_table.add_column("Detections", justify="right", style="bold red")
            threat_table.add_column("Latest Example / Target", style="white")

            for t_type, count in self.threat_type_counts.most_common():
                sample_alert = next((a for a in reversed(self.threat_alerts) if a.alert_type == t_type), None)
                detail = f"{sample_alert.description}" if sample_alert else "-"
                threat_table.add_row(t_type, str(count), detail)

            console.print(threat_table)

        # Protocol Distribution Table
        proto_table = Table(title="Protocol Breakdown", show_header=True, header_style="bold green")
        proto_table.add_column("Protocol", style="cyan")
        proto_table.add_column("Packet Count", justify="right", style="white")
        proto_table.add_column("Percentage", justify="right", style="bold yellow")

        for proto, count in self.protocol_counts.most_common():
            pct = (count / self.total_packets) * 100
            proto_table.add_row(proto, str(count), f"{pct:5.1f}%")

        console.print(proto_table)

        # Top Endpoints Table
        if self.src_ip_counts or self.dst_ip_counts:
            endpoints_table = Table(title="Top Network Endpoints (Top 5)", show_header=True, header_style="bold green")
            endpoints_table.add_column("Top Source IPs", style="cyan")
            endpoints_table.add_column("Packets Sent", justify="right", style="white")
            endpoints_table.add_column("Top Destination IPs", style="cyan")
            endpoints_table.add_column("Packets Received", justify="right", style="white")

            top_src = self.src_ip_counts.most_common(5)
            top_dst = self.dst_ip_counts.most_common(5)
            max_len = max(len(top_src), len(top_dst))

            for idx in range(max_len):
                src_ip, src_cnt = top_src[idx] if idx < len(top_src) else ("-", "-")
                dst_ip, dst_cnt = top_dst[idx] if idx < len(top_dst) else ("-", "-")
                endpoints_table.add_row(str(src_ip), str(src_cnt), str(dst_ip), str(dst_cnt))

            console.print(endpoints_table)

        console.print("[bold cyan]=" * 70 + "\n")

    @staticmethod
    def _format_bytes(num_bytes: int) -> str:
        """Formats byte count into human-readable unit."""
        for unit in ["B", "KB", "MB", "GB"]:
            if num_bytes < 1024.0:
                return f"{num_bytes:.2f} {unit}"
            num_bytes /= 1024.0
        return f"{num_bytes:.2f} TB"
