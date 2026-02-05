
from netshark.core.base_detector import AnomalyDetector
from scapy.all import TCP, IP
from collections import defaultdict
import time

class PortScanDetector(AnomalyDetector):
    def __init__(self, logger):
        super().__init__(logger)
        self.name = "PortScanDetector"
        self.scan_tracker = defaultdict(list) # src_ip -> list of timestamps
        self.threshold = 15 # Max ports in window
        self.time_window = 2 # Seconds

    def process_packet(self, packet):
        if not packet.haslayer(TCP) or not packet.haslayer(IP):
            return

        # Check for SYN flag (only SYN, not SYN-ACK etc)
        flags = packet[TCP].flags
        if flags != 'S':
            return

        src_ip = packet[IP].src
        # dst_port = packet[TCP].dport # Could track unique ports, but simple rate limit also works for scan detection

        current_time = packet.time
        
        # Add current timestamp
        self.scan_tracker[src_ip].append(current_time)

        # Cleanup old timestamps
        self.scan_tracker[src_ip] = [t for t in self.scan_tracker[src_ip] if current_time - t <= self.time_window]

        # Check threshold
        if len(self.scan_tracker[src_ip]) > self.threshold:
            self.logger.alert(f"Port Scanning Detected from {src_ip}: {len(self.scan_tracker[src_ip])} SYN packets in {self.time_window}s")
            # Clear tracker to avoid spamming alerts for the same burst? 
            # Or keep it to show sustained attack. 
            # Let's clear slightly to reduce spam.
            self.scan_tracker[src_ip] = []
