
from netshark.core.base_detector import AnomalyDetector
from scapy.all import IP, TCP
from netshark.utils.logger import Logger

class ProtocolAnomalyDetector(AnomalyDetector):
    def __init__(self, logger):
        super().__init__(logger)
        self.name = "ProtocolAnomalyDetector"

    def process_packet(self, packet):
        if not packet.haslayer(TCP):
            return

        flags = packet[TCP].flags
        
        # Check for NULL Scan (No flags set)
        if flags == 0:
            self._alert_anomaly(packet, "TCP NULL Scan (No flags set)")

        # Check for XMAS Scan (FIN, URG, PUSH set) - value 0x29 (41)
        if flags & 0x29 == 0x29: # FPU
             self._alert_anomaly(packet, "TCP XMAS Scan (FIN+URG+PUSH)")

        # Check for SYN+FIN (Illegal combination)
        if flags & 0x03 == 0x03: # SYN=0x02, FIN=0x01
             self._alert_anomaly(packet, "Illegal TCP Flag Combo (SYN+FIN)")

    def _alert_anomaly(self, packet, desc):
        src = packet[IP].src if packet.haslayer(IP) else "Unknown"
        dst = packet[IP].dst if packet.haslayer(IP) else "Unknown"
        self.logger.alert(f"Protocol Anomaly Detected: {desc} (Src: {src} -> Dst: {dst})")
