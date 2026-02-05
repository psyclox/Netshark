
from netshark.core.base_detector import AnomalyDetector
from scapy.all import DNS, DNSQR
import math

class DnsTunnelDetector(AnomalyDetector):
    def __init__(self, logger):
        super().__init__(logger)
        self.name = "DnsTunnelDetector"
        self.length_threshold = 50 # Length of subdomain
        self.entropy_threshold = 4.5

    def _calculate_entropy(self, string):
        """Calculates Shannon entropy of a string."""
        prob = [float(string.count(c)) / len(string) for c in dict.fromkeys(list(string))]
        entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
        return entropy

    def process_packet(self, packet):
        if not packet.haslayer(DNS) or not packet.haslayer(DNSQR):
            return

        qname = packet[DNS].qd.qname.decode('utf-8', errors='ignore')
        # Remove trailing dot
        if qname.endswith('.'):
            qname = qname[:-1]
        
        # Check subdomains
        parts = qname.split('.')
        if len(parts) > 1:
            # Analyze the longest part (usually the subdomain for tunneling)
            # e.g. <payload>.attacker.com
            subdomain = parts[0]
            
            if len(subdomain) > self.length_threshold:
                entropy = self._calculate_entropy(subdomain)
                if entropy > self.entropy_threshold:
                    self.logger.alert(f"Possible DNS Tunneling Detected! Query: {qname} (Length: {len(subdomain)}, Entropy: {entropy:.2f})")
