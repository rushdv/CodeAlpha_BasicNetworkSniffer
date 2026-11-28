"""
Unit tests for DataExporter module.
"""

import os
import json
import csv
import tempfile
import unittest
from core.packet_parser import ParsedPacket
from core.threat_detector import ThreatAlert
from core.exporter import DataExporter


class TestDataExporter(unittest.TestCase):
    """Test suite for JSON and CSV session data export."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.json_path = os.path.join(self.temp_dir.name, "test_packets.json")
        self.csv_path = os.path.join(self.temp_dir.name, "test_packets.csv")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_json_and_csv_export(self):
        """Verify parsed packets and threat alerts serialize into valid JSON and CSV files."""
        exporter = DataExporter(json_path=self.json_path, csv_path=self.csv_path)

        pkt = ParsedPacket(
            timestamp="2026-11-29 01:00:00.123",
            length=120,
            summary="Test packet",
            src_ip="192.168.1.50",
            dst_ip="10.0.0.1",
            l4_proto="TCP",
            src_port=44444,
            dst_port=80,
            tcp_flags=["SYN"],
            payload_len=14,
            payload_preview="password=secret",
            threat_alerts=[
                ThreatAlert(
                    alert_type="CREDENTIAL_LEAK",
                    severity="HIGH",
                    description="Plaintext password detected",
                )
            ],
        )

        exporter.add_packet(pkt)
        saved = exporter.finalize()

        self.assertIn(self.json_path, saved)
        self.assertIn(self.csv_path, saved)

        # Verify JSON
        with open(self.json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["src_ip"], "192.168.1.50")
            self.assertEqual(data[0]["threat_alerts"][0]["type"], "CREDENTIAL_LEAK")

        # Verify CSV
        with open(self.csv_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["src_ip"], "192.168.1.50")
            self.assertIn("CREDENTIAL_LEAK", rows[0]["threat_alerts"])


if __name__ == "__main__":
    unittest.main()
