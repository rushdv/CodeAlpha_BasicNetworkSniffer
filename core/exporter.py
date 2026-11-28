"""
Data Exporter Module.
Exports dissected packets and session analytics to structured JSON and CSV files for SIEM ingestion.
"""

import json
import csv
from typing import Optional, List, Dict, Any
from .packet_parser import ParsedPacket


class DataExporter:
    """Manages serialization of parsed packets to JSON and CSV formats."""

    CSV_FIELDS = [
        "timestamp",
        "length",
        "l4_proto",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "tcp_flags",
        "icmp_desc",
        "dns_query",
        "payload_len",
        "payload_preview",
        "threat_alerts",
    ]

    def __init__(self, json_path: Optional[str] = None, csv_path: Optional[str] = None):
        self.json_path = json_path
        self.csv_path = csv_path
        self._records: List[Dict[str, Any]] = []

    def add_packet(self, packet: ParsedPacket):
        """Serializes and queues a parsed packet for export."""
        if not (self.json_path or self.csv_path):
            return

        record = {
            "timestamp": packet.timestamp,
            "length": packet.length,
            "src_mac": packet.src_mac,
            "dst_mac": packet.dst_mac,
            "eth_type": packet.eth_type,
            "ip_version": packet.ip_version,
            "src_ip": packet.src_ip,
            "dst_ip": packet.dst_ip,
            "ttl": packet.ttl,
            "l4_proto": packet.l4_proto,
            "src_port": packet.src_port,
            "dst_port": packet.dst_port,
            "tcp_flags": ",".join(packet.tcp_flags) if packet.tcp_flags else None,
            "tcp_seq": packet.tcp_seq,
            "tcp_ack": packet.tcp_ack,
            "icmp_type": packet.icmp_type,
            "icmp_code": packet.icmp_code,
            "icmp_desc": packet.icmp_desc,
            "dns_query": packet.dns_query,
            "payload_len": packet.payload_len,
            "payload_preview": packet.payload_preview,
            "threat_alerts": [
                {"type": a.alert_type, "severity": a.severity, "desc": a.description}
                for a in getattr(packet, "threat_alerts", [])
            ],
        }
        self._records.append(record)

    def finalize(self) -> List[str]:
        """Flushes buffered records to disk and returns list of created files."""
        saved_files = []

        if self.json_path and self._records:
            try:
                with open(self.json_path, "w", encoding="utf-8") as jf:
                    json.dump(self._records, jf, indent=2, ensure_ascii=False)
                saved_files.append(self.json_path)
            except Exception as e:
                print(f"[!] Error writing JSON export: {e}")

        if self.csv_path and self._records:
            try:
                with open(self.csv_path, "w", newline="", encoding="utf-8") as cf:
                    writer = csv.DictWriter(cf, fieldnames=self.CSV_FIELDS, extrasaction="ignore")
                    writer.writeheader()
                    for r in self._records:
                        row = dict(r)
                        # Flatten complex threat alert list for CSV
                        alerts_summary = "; ".join(
                            f"[{a['type']}] {a['desc']}" for a in row.get("threat_alerts", [])
                        )
                        row["threat_alerts"] = alerts_summary
                        writer.writerow(row)
                saved_files.append(self.csv_path)
            except Exception as e:
                print(f"[!] Error writing CSV export: {e}")

        return saved_files
