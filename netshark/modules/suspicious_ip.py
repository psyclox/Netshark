
from netshark.core.base_detector import AnomalyDetector
from scapy.all import IP

class SuspiciousIpDetector(AnomalyDetector):
    def __init__(self, logger):
        super().__init__(logger)
        self.name = "SuspiciousIpDetector"
        # Mock blacklist for demonstration
        self.blacklist = {
            "1.2.3.4", 
            "185.72.1.1", # Example generic bad IP
            "192.168.1.100" # Example local 'attacker' for testing
        }

    def process_packet(self, packet):
        if not packet.haslayer(IP):
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if src_ip in self.blacklist:
            self.logger.warning(f"Suspicious activity detected from blacklisted IP: {src_ip} -> {dst_ip}")
        
        if dst_ip in self.blacklist:
            self.logger.warning(f"Connection to blacklisted IP detected: {src_ip} -> {dst_ip}")
