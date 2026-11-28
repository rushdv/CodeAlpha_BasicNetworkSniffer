"""
Unit tests for RawSocketEngine unpacking routines.
"""

import unittest
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Raw

from core.raw_socket_engine import RawSocketEngine


class TestRawSocketEngine(unittest.TestCase):
    """Test suite for low-level struct binary frame dissection."""

    def setUp(self):
        self.engine = RawSocketEngine()

    def test_unpack_tcp_frame(self):
        """Verify binary Ethernet + IPv4 + TCP frame dissection."""
        scapy_pkt = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.168.1.50", dst="10.0.0.1", ttl=64)
            / TCP(sport=4321, dport=80, flags="SA", seq=500, ack=600)
            / Raw(b"HELLO_SOCKET")
        )
        raw_bytes = bytes(scapy_pkt)

        parsed = self.engine.dissect_frame(raw_bytes)

        self.assertEqual(parsed.src_mac, "00:11:22:33:44:55")
        self.assertEqual(parsed.dst_mac, "66:77:88:99:aa:bb")
        self.assertEqual(parsed.src_ip, "192.168.1.50")
        self.assertEqual(parsed.dst_ip, "10.0.0.1")
        self.assertEqual(parsed.l4_proto, "TCP")
        self.assertEqual(parsed.src_port, 4321)
        self.assertEqual(parsed.dst_port, 80)
        self.assertIn("SYN", parsed.tcp_flags)
        self.assertIn("ACK", parsed.tcp_flags)
        self.assertEqual(parsed.raw_payload, b"HELLO_SOCKET")

    def test_unpack_udp_frame(self):
        """Verify binary UDP frame dissection."""
        scapy_pkt = (
            Ether(src="11:22:33:44:55:66", dst="aa:bb:cc:dd:ee:ff")
            / IP(src="172.16.1.1", dst="8.8.4.4")
            / UDP(sport=53000, dport=53)
            / Raw(b"DNS_RAW_QUERY")
        )
        raw_bytes = bytes(scapy_pkt)

        parsed = self.engine.dissect_frame(raw_bytes)

        self.assertEqual(parsed.l4_proto, "UDP")
        self.assertEqual(parsed.src_port, 53000)
        self.assertEqual(parsed.dst_port, 53)
        self.assertEqual(parsed.raw_payload, b"DNS_RAW_QUERY")

    def test_unpack_icmp_frame(self):
        """Verify binary ICMP Echo Request frame dissection."""
        scapy_pkt = (
            Ether()
            / IP(src="192.168.0.2", dst="192.168.0.1")
            / ICMP(type=8, code=0)
            / Raw(b"PINGDATA")
        )
        raw_bytes = bytes(scapy_pkt)

        parsed = self.engine.dissect_frame(raw_bytes)

        self.assertEqual(parsed.l4_proto, "ICMP")
        self.assertEqual(parsed.icmp_type, 8)
        self.assertEqual(parsed.icmp_code, 0)
        self.assertEqual(parsed.icmp_desc, "Echo Request")


if __name__ == "__main__":
    unittest.main()
