"""
Unit tests for ThreatDetector module.
"""

import unittest
from core.threat_detector import ThreatDetector


class TestThreatDetector(unittest.TestCase):
    """Test suite for security anomaly and threat detection."""

    def setUp(self):
        self.detector = ThreatDetector(port_scan_threshold=3, scan_window_seconds=2.0)

    def test_port_scan_detection(self):
        """Verify rapid SYN probes to multiple ports trigger a PORT_SCAN alert."""
        alerts = []
        # Probe port 21, 22, 80
        for port in [21, 22, 80]:
            res = self.detector.analyze(
                src_ip="192.168.1.99",
                dst_ip="10.0.0.1",
                l4_proto="TCP",
                dst_port=port,
                tcp_flags=["SYN"],
                raw_payload=b"",
            )
            alerts.extend(res)

        port_scan_alerts = [a for a in alerts if a.alert_type == "PORT_SCAN"]
        self.assertGreaterEqual(len(port_scan_alerts), 1)
        self.assertEqual(port_scan_alerts[0].source_ip, "192.168.1.99")
        self.assertEqual(port_scan_alerts[0].severity, "HIGH")

    def test_credential_leak_detection(self):
        """Verify sensitive plaintext credential patterns in payload trigger CREDENTIAL_LEAK."""
        payload = b"POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nusername=admin&password=SecretPassword99"
        alerts = self.detector.analyze(
            src_ip="192.168.1.15",
            dst_ip="93.184.216.34",
            l4_proto="TCP",
            dst_port=80,
            tcp_flags=["PSH", "ACK"],
            raw_payload=payload,
        )

        cred_alerts = [a for a in alerts if a.alert_type == "CREDENTIAL_LEAK"]
        self.assertEqual(len(cred_alerts), 1)
        self.assertIn("password=SecretPassword99", cred_alerts[0].description)

    def test_payload_search_query(self):
        """Verify targeted payload search query matching."""
        detector = ThreatDetector(search_query="TOP_SECRET")
        payload = b"Transmission header: TOP_SECRET data enclosed."

        alerts = detector.analyze(
            src_ip="10.0.0.5",
            dst_ip="10.0.0.6",
            l4_proto="TCP",
            dst_port=8080,
            tcp_flags=["ACK"],
            raw_payload=payload,
        )

        matches = [a for a in alerts if a.alert_type == "PAYLOAD_MATCH"]
        self.assertEqual(len(matches), 1)

    def test_icmp_anomaly_detection(self):
        """Verify unusually large ICMP payload triggers anomaly alert."""
        large_payload = b"X" * 900
        alerts = self.detector.analyze(
            src_ip="192.168.1.5",
            dst_ip="8.8.8.8",
            l4_proto="ICMP",
            dst_port=None,
            tcp_flags=[],
            raw_payload=large_payload,
        )

        icmp_alerts = [a for a in alerts if a.alert_type == "ICMP_ANOMALY"]
        self.assertEqual(len(icmp_alerts), 1)


if __name__ == "__main__":
    unittest.main()
