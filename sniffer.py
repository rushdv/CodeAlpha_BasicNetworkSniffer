#!/usr/bin/env python3
"""
Basic Network Sniffer - CodeAlpha Cybersecurity Internship Project.

A modular packet sniffing and traffic inspection utility built with Python and Scapy.
Captures, analyzes, and displays network packets across Data Link, Network, Transport,
and Application layers with hex/ASCII payload inspection, BPF filtering, and PCAP export.
"""

import argparse
import sys
from rich.console import Console
from rich.table import Table

from core.sniffer_engine import SnifferEngine
from core.raw_socket_engine import RawSocketEngine


def parse_arguments() -> argparse.Namespace:
    """Parses command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Basic Network Sniffer - Packet Analysis & Inspection Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 sniffer.py
  sudo python3 sniffer.py --engine socket -i lo -c 20
  sudo python3 sniffer.py -i eth0 -c 50
  sudo python3 sniffer.py -i lo -f "icmp" -v
  sudo python3 sniffer.py -f "tcp port 80 or tcp port 443" -w captured_web.pcap
  sudo python3 sniffer.py -l
        """,
    )

    parser.add_argument(
        "-i", "--interface",
        type=str,
        default=None,
        help="Network interface to sniff on (e.g., eth0, wlan0, lo). Defaults to active interface.",
    )

    parser.add_argument(
        "--engine",
        choices=["scapy", "socket"],
        default="scapy",
        help="Sniffing backend engine: 'scapy' (default, supports BPF and PCAP) or 'socket' (low-level Linux raw AF_PACKET).",
    )

    parser.add_argument(
        "-f", "--filter",
        type=str,
        default=None,
        help='Berkeley Packet Filter (BPF) syntax (e.g., "tcp", "udp port 53", "host 192.168.1.1"). Note: BPF filtering requires Scapy engine.',
    )

    parser.add_argument(
        "-c", "--count",
        type=int,
        default=0,
        help="Number of packets to capture before exiting (default: 0 for continuous capture).",
    )

    parser.add_argument(
        "-w", "--write",
        type=str,
        default=None,
        dest="pcap_path",
        help="Save captured packets to a .pcap file for Wireshark inspection.",
    )

    parser.add_argument(
        "--json",
        type=str,
        default=None,
        dest="json_path",
        help="Export parsed packet records and metadata to a structured JSON file.",
    )

    parser.add_argument(
        "--csv",
        type=str,
        default=None,
        dest="csv_path",
        help="Export tabular packet summary and security alerts to a CSV file.",
    )

    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Display detailed packet inspection including full payload hex dump.",
    )

    parser.add_argument(
        "--no-payload",
        action="store_true",
        help="Hide payload ASCII string preview in streaming view for compact output.",
    )

    parser.add_argument(
        "-s", "--search",
        type=str,
        default=None,
        dest="search_query",
        help="Search query to highlight matching text or credentials within packet payloads.",
    )

    parser.add_argument(
        "--no-threats",
        action="store_true",
        help="Disable passive threat detection (port scan & credential leakage alerts).",
    )

    parser.add_argument(
        "-l", "--list-interfaces",
        action="store_true",
        help="List all detected network interfaces on the host and exit.",
    )

    return parser.parse_args()


def list_interfaces(console: Console):
    """Prints detected network interfaces in a formatted table."""
    interfaces = SnifferEngine.get_available_interfaces()
    table = Table(title="Detected Network Interfaces", show_header=True, header_style="bold green")
    table.add_column("Index", style="cyan", justify="right")
    table.add_column("Interface Name", style="bold white")

    for idx, iface in enumerate(interfaces, start=1):
        table.add_row(str(idx), iface)

    console.print(table)


def main():
    """Main execution entrypoint."""
    console = Console()
    args = parse_arguments()

    if args.list_interfaces:
        list_interfaces(console)
        sys.exit(0)

    detect_threats = not args.no_threats

    if args.engine == "socket":
        if args.filter:
            console.print("[yellow]Warning: BPF filters are not supported by the raw socket engine. Capturing all frames on interface.[/yellow]")
        engine = RawSocketEngine(
            interface=args.interface,
            count=args.count,
            verbose=args.verbose,
            show_payload=not args.no_payload,
            detect_threats=detect_threats,
            search_query=args.search_query,
            json_path=args.json_path,
            csv_path=args.csv_path,
            console=console,
        )
    else:
        engine = SnifferEngine(
            interface=args.interface,
            bpf_filter=args.filter,
            count=args.count,
            verbose=args.verbose,
            show_payload=not args.no_payload,
            pcap_path=args.pcap_path,
            json_path=args.json_path,
            csv_path=args.csv_path,
            detect_threats=detect_threats,
            search_query=args.search_query,
            console=console,
        )

    engine.start()


if __name__ == "__main__":
    main()
