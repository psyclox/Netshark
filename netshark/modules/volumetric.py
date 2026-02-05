
from netshark.core.base_detector import AnomalyDetector
from scapy.all import IP

class VolumetricDetector(AnomalyDetector):
    def __init__(self, logger, flow_manager):
        super().__init__(logger)
        self.flow_manager = flow_manager
        self.name = "VolumetricDetector"
        # Thresholds
        self.pps_threshold = 1000 # Packets per second
        self.bps_threshold = 10 * 1024 * 1024 # 10 Mbps (Example)
        self.alerted_ips = set()

    def process_packet(self, packet):
        if not packet.haslayer(IP):
            return

        src_ip = packet[IP].src
        stats = self.flow_manager.get_ip_stats(src_ip)
        
        pps = stats["pps"]
        bps = stats["bps"]

        if pps > self.pps_threshold:
            if src_ip not in self.alerted_ips:
                self.logger.alert(f"Volumetric Anomaly (DDoS) Detected! Src: {src_ip} | PPS: {pps:.2f}")
                self.alerted_ips.add(src_ip)
        
        # Reset alert suppression occasionally? 
        # For this prototype we won't complexity it too much.
