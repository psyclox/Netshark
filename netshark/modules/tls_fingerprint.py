
from netshark.core.base_detector import AnomalyDetector
from netshark.utils.logger import Logger
from scapy.all import TCP, IP, Raw
import struct

class TlsFingerprintDetector(AnomalyDetector):
    def __init__(self, logger):
        super().__init__(logger)
        self.name = "TlsFingerprintDetector"
        # Known bad fingerprints (Simplified: just checking for specific cipher suites or lack thereof)
        # In a real JA3 implementation, we would hash the ciphers+extensions.
        # Here we demonstrate the concept by flagging legacy/weak SSL usage often found in old bots.

    def process_packet(self, packet):
        if not packet.haslayer(TCP):
            return

        # Check for TLS Handshake (Content Type 22)
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            if len(payload) > 5 and payload[0] == 0x16: # Content Type: Handshake
                try:
                    version_major = payload[1]
                    version_minor = payload[2]
                    # handshake_type = payload[5] # 1 = Client Hello

                    if payload[5] == 1:
                         self._analyze_client_hello(payload, packet)
                except:
                    pass

    def _analyze_client_hello(self, payload, packet):
        # Very basic parsing to find length
        # Handshake Header (4 bytes) -> Client Hello
        # ...
        # This is a complex binary structure. 
        # For this demo, we'll flagging usage of very old SSLv3 (3.0) or TLS 1.0 (3.1)
        # Modern browsers use TLS 1.2 (3.3) or 1.3 (3.4)
        
        version_major = payload[1]
        version_minor = payload[2]
        
        src = packet[IP].src if packet.haslayer(IP) else "Unknown"

        if version_major == 3 and version_minor == 0:
            self.logger.alert(f"TLS Anomaly: SSLv3 Client Hello detected (Deprecated/Vulnerable). Src: {src}")
        elif version_major == 3 and version_minor == 1:
            self.logger.warning(f"TLS Weakness: TLS 1.0 Low Security Traffic. Src: {src}")
