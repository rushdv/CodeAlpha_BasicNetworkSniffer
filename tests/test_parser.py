"""
Unit tests for PacketParser module.
"""

import unittest
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Raw

from core.packet_parser import PacketParser, ParsedPacket


class TestPacketParser(unittest.TestCase):
    """Test suite for packet dissection and analysis."""

    def test_tcp_packet_parsing(self):
        """Verify TCP packet parsing with flags and payload."""
        pkt = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.168.1.100", dst="10.0.0.1", ttl=64)
            / TCP(sport=54321, dport=80, flags="SA", seq=1000, ack=2000)
            / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
        )

        parsed = PacketParser.parse(pkt)

        self.assertEqual(parsed.src_ip, "192.168.1.100")
        self.assertEqual(parsed.dst_ip, "10.0.0.1")
        self.assertEqual(parsed.ttl, 64)
        self.assertEqual(parsed.l4_proto, "TCP")
        self.assertEqual(parsed.src_port, 54321)
        self.assertEqual(parsed.dst_port, 80)
        self.assertIn("SYN", parsed.tcp_flags)
        self.assertIn("ACK", parsed.tcp_flags)
        self.assertEqual(parsed.tcp_seq, 1000)
        self.assertEqual(parsed.tcp_ack, 2000)
        self.assertGreater(parsed.payload_len, 0)
        self.assertIn("GET /index.html", parsed.payload_preview)
        self.assertIsNotNone(parsed.payload_hex_dump)

    def test_udp_packet_parsing(self):
        """Verify UDP packet dissection."""
        pkt = (
            Ether()
            / IP(src="172.16.0.5", dst="8.8.8.8")
            / UDP(sport=53200, dport=53)
            / Raw(b"\x00\x01testquery")
        )

        parsed = PacketParser.parse(pkt)

        self.assertEqual(parsed.src_ip, "172.16.0.5")
        self.assertEqual(parsed.dst_ip, "8.8.8.8")
        self.assertEqual(parsed.l4_proto, "UDP")
        self.assertEqual(parsed.src_port, 53200)
        self.assertEqual(parsed.dst_port, 53)
        self.assertEqual(parsed.payload_len, 11)

    def test_icmp_packet_parsing(self):
        """Verify ICMP Echo Request parsing."""
        pkt = (
            Ether()
            / IP(src="192.168.1.50", dst="192.168.1.1")
            / ICMP(type=8, code=0)
        )

        parsed = PacketParser.parse(pkt)

        self.assertEqual(parsed.l4_proto, "ICMP")
        self.assertEqual(parsed.icmp_type, 8)
        self.assertEqual(parsed.icmp_desc, "Echo Request")

    def test_arp_packet_parsing(self):
        """Verify ARP request parsing."""
        pkt = (
            Ether(src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff")
            / ARP(
                op=1,
                hwsrc="aa:bb:cc:dd:ee:ff",
                psrc="192.168.1.100",
                hwdst="00:00:00:00:00:00",
                pdst="192.168.1.1",
            )
        )

        parsed = PacketParser.parse(pkt)

        self.assertEqual(parsed.l4_proto, "ARP")
        self.assertEqual(parsed.arp_op, "who-has")
        self.assertEqual(parsed.arp_src_ip, "192.168.1.100")
        self.assertEqual(parsed.arp_dst_ip, "192.168.1.1")

    def test_hex_dump_generation(self):
        """Verify hex dump output formatting."""
        data = b"Hello Network Security World 12345"
        hex_dump = PacketParser._generate_hex_dump(data)

        self.assertIn("0000", hex_dump)
        self.assertIn("|Hello Network Se|", hex_dump)


if __name__ == "__main__":
    unittest.main()
