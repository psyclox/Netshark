
from netshark.core.base_detector import AnomalyDetector
from scapy.all import Raw, TCP, UDP
import re

class PayloadAnalysisDetector(AnomalyDetector):
    def __init__(self, logger):
        super().__init__(logger)
        self.name = "PayloadAnalysisDetector"
        # Compile regex patterns for performance
        self.signatures = [
            (re.compile(rb"union\s+select", re.IGNORECASE), "SQL Injection (UNION SELECT)"),
            (re.compile(rb"or\s+1=1", re.IGNORECASE), "SQL Injection (OR 1=1)"),
            (re.compile(rb"<script>", re.IGNORECASE), "XSS Attempt (<script>)"),
            (re.compile(rb"javascript:", re.IGNORECASE), "XSS Attempt (javascript:)"),
            (re.compile(rb"\.\./\.\./", re.IGNORECASE), "Path Traversal"),
            (re.compile(rb"/etc/passwd", re.IGNORECASE), "Sensitive File Access (/etc/passwd)"),
            (re.compile(rb"cmd\.exe", re.IGNORECASE), "Command Injection (cmd.exe)"),
            (re.compile(rb"/bin/sh", re.IGNORECASE), "Command Injection (/bin/sh)"),
        ]

    def process_packet(self, packet):
        if not packet.haslayer(Raw):
            return

        payload = packet[Raw].load
        
        # Check against signatures
        for pattern, description in self.signatures:
            if pattern.search(payload):
                src = packet[0].src if hasattr(packet[0], 'src') else "Unknown"
                dst = packet[0].dst if hasattr(packet[0], 'dst') else "Unknown"
                self.logger.alert(f"Payload Signature Detected: {description} (Src: {src} -> Dst: {dst})")
                return # Alert once per packet to avoid noise
