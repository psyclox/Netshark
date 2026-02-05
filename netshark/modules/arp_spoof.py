
from netshark.core.base_detector import AnomalyDetector
from scapy.all import ARP, Ether

class ArpSpoofDetector(AnomalyDetector):
    def __init__(self, logger):
        super().__init__(logger)
        self.name = "ArpSpoofDetector"
        self.arp_table = {} # IP -> MAC

    def process_packet(self, packet):
        if not packet.haslayer(ARP):
            return

        op = packet[ARP].op
        # 1 = who-has (request), 2 = is-at (reply)
        
        if op == 2: # Response
            psrc = packet[ARP].psrc
            hwsrc = packet[ARP].hwsrc

            if psrc in self.arp_table:
                if self.arp_table[psrc] != hwsrc:
                    self.logger.alert(f"ARP Spoofing Detected! IP {psrc} changed MAC from {self.arp_table[psrc]} to {hwsrc}")
                    # Update table to current? Or keep original?
                    # Usually keep original if we trust the first one. 
                    # But for simple detection, we just alert.
            else:
                self.arp_table[psrc] = hwsrc
