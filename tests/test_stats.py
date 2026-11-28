"""
Unit tests for TrafficStatistics module.
"""

import unittest
from core.packet_parser import ParsedPacket
from core.stats import TrafficStatistics


class TestTrafficStatistics(unittest.TestCase):
    """Test suite for statistics aggregation."""

    def setUp(self):
        self.stats = TrafficStatistics()

    def test_stats_aggregation(self):
        """Verify metric accumulation across packets."""
        pkt1 = ParsedPacket(
            timestamp="2026-11-28 12:00:00",
            length=100,
            summary="TCP packet",
            src_ip="192.168.1.10",
            dst_ip="192.168.1.1",
            l4_proto="TCP",
        )
        pkt2 = ParsedPacket(
            timestamp="2026-11-28 12:00:01",
            length=200,
            summary="UDP packet",
            src_ip="192.168.1.10",
            dst_ip="8.8.8.8",
            l4_proto="UDP",
        )

        self.stats.update(pkt1)
        self.stats.update(pkt2)

        self.assertEqual(self.stats.total_packets, 2)
        self.assertEqual(self.stats.total_bytes, 300)
        self.assertEqual(self.stats.protocol_counts["TCP"], 1)
        self.assertEqual(self.stats.protocol_counts["UDP"], 1)
        self.assertEqual(self.stats.src_ip_counts["192.168.1.10"], 2)

    def test_byte_formatting(self):
        """Verify human-readable byte calculations."""
        self.assertEqual(TrafficStatistics._format_bytes(500), "500.00 B")
        self.assertEqual(TrafficStatistics._format_bytes(2048), "2.00 KB")
        self.assertEqual(TrafficStatistics._format_bytes(1048576 * 5), "5.00 MB")


if __name__ == "__main__":
    unittest.main()
