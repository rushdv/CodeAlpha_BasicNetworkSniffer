"""
Threat Detector Module.
Passive security analyzer for real-time anomaly detection, credential leakage, and port scanning.
"""

import time
import re
from dataclasses import dataclass
from collections import defaultdict, deque
from typing import List, Optional, Dict, Set


@dataclass
class ThreatAlert:
    """Security alert generated from passive traffic inspection."""
    alert_type: str
    severity: str  # "LOW", "MEDIUM", "HIGH"
    description: str
    source_ip: Optional[str] = None
    target_ip: Optional[str] = None
    details: Optional[str] = None


class ThreatDetector:
    """Detects security anomalies, credential exposure, and scanning activities."""

    # Keywords commonly indicating sensitive plaintext transmission
    CREDENTIAL_PATTERNS = [
        re.compile(rb"(?:password|passwd|pwd|pass)\s*[:=]\s*([^\s&]+)", re.IGNORECASE),
        re.compile(rb"(?:user|username|uname|email)\s*[:=]\s*([^\s&]+)", re.IGNORECASE),
        re.compile(rb"Authorization:\s*Basic\s+([a-zA-Z0-9+/=]+)", re.IGNORECASE),
        re.compile(rb"Bearer\s+([a-zA-Z0-9_\-\.]{15,})", re.IGNORECASE),
        re.compile(rb"(?:api[_-]?key|access[_-]?token)\s*[:=]\s*([^\s&]+)", re.IGNORECASE),
        re.compile(rb"^USER\s+[^\r\n]+", re.IGNORECASE | re.MULTILINE),  # FTP / POP3
        re.compile(rb"^PASS\s+[^\r\n]+", re.IGNORECASE | re.MULTILINE),  # FTP / POP3
    ]

    def __init__(
        self,
        port_scan_threshold: int = 5,
        scan_window_seconds: float = 5.0,
        search_query: Optional[str] = None,
    ):
        self.port_scan_threshold = port_scan_threshold
        self.scan_window_seconds = scan_window_seconds
        self.search_query = search_query.encode("utf-8", errors="ignore") if search_query else None

        # Tracks: src_ip -> deque of (timestamp, dst_port)
        self._syn_history: Dict[str, deque] = defaultdict(deque)
        # Prevents duplicate port scan alerts for the same IP within cooldown
        self._alerted_scanners: Dict[str, float] = {}

    def analyze(
        self,
        src_ip: Optional[str],
        dst_ip: Optional[str],
        l4_proto: str,
        dst_port: Optional[int],
        tcp_flags: List[str],
        raw_payload: bytes,
    ) -> List[ThreatAlert]:
        """Analyzes packet attributes and returns any triggered security alerts."""
        alerts: List[ThreatAlert] = []

        now = time.time()

        # 1. Port Scan Detection (TCP SYN packets to multiple destination ports)
        if src_ip and l4_proto == "TCP" and "SYN" in tcp_flags and "ACK" not in tcp_flags and dst_port:
            scan_alert = self._check_port_scan(src_ip, dst_ip, dst_port, now)
            if scan_alert:
                alerts.append(scan_alert)

        # 2. Plaintext Credential & Sensitive Data Leakage in Payload
        if raw_payload:
            cred_alert = self._check_sensitive_payload(src_ip, dst_ip, raw_payload)
            if cred_alert:
                alerts.append(cred_alert)

        # 3. Payload Search / Pattern Matching
        if self.search_query and raw_payload:
            if self.search_query.lower() in raw_payload.lower():
                alerts.append(
                    ThreatAlert(
                        alert_type="PAYLOAD_MATCH",
                        severity="LOW",
                        description=f"Payload matched search query '{self.search_query.decode('utf-8', errors='ignore')}'",
                        source_ip=src_ip,
                        target_ip=dst_ip,
                    )
                )

        # 4. ICMP Tunneling / Large Echo Payload Anomaly
        if l4_proto == "ICMP" and len(raw_payload) > 800:
            alerts.append(
                ThreatAlert(
                    alert_type="ICMP_ANOMALY",
                    severity="MEDIUM",
                    description=f"Abnormally large ICMP payload ({len(raw_payload)} bytes) - potential ICMP tunnel/exfiltration",
                    source_ip=src_ip,
                    target_ip=dst_ip,
                )
            )

        return alerts

    def _check_port_scan(self, src_ip: str, dst_ip: Optional[str], dst_port: int, now: float) -> Optional[ThreatAlert]:
        """Detects if a source IP is probing multiple ports within the sliding window."""
        history = self._syn_history[src_ip]
        history.append((now, dst_port))

        # Evict timestamps older than sliding window
        while history and now - history[0][0] > self.scan_window_seconds:
            history.popleft()

        # Count distinct destination ports
        unique_ports: Set[int] = {port for _, port in history}

        if len(unique_ports) >= self.port_scan_threshold:
            # Check alert cooldown (avoid spamming every packet)
            last_alert_time = self._alerted_scanners.get(src_ip, 0)
            if now - last_alert_time > self.scan_window_seconds:
                self._alerted_scanners[src_ip] = now
                ports_preview = sorted(list(unique_ports))[:6]
                return ThreatAlert(
                    alert_type="PORT_SCAN",
                    severity="HIGH",
                    description=f"Potential TCP port scan: probed {len(unique_ports)} ports in {self.scan_window_seconds}s",
                    source_ip=src_ip,
                    target_ip=dst_ip,
                    details=f"Target ports: {ports_preview}{'...' if len(unique_ports) > 6 else ''}",
                )

        return None

    def _check_sensitive_payload(self, src_ip: Optional[str], dst_ip: Optional[str], payload: bytes) -> Optional[ThreatAlert]:
        """Scans payload for unencrypted credentials, tokens, or authorization headers."""
        for pattern in self.CREDENTIAL_PATTERNS:
            match = pattern.search(payload)
            if match:
                matched_snippet = match.group(0).decode("utf-8", errors="replace")[:40]
                return ThreatAlert(
                    alert_type="CREDENTIAL_LEAK",
                    severity="HIGH",
                    description=f"Plaintext sensitive credential pattern detected in payload ({matched_snippet}...)",
                    source_ip=src_ip,
                    target_ip=dst_ip,
                    details=matched_snippet,
                )
        return None
