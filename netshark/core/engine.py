from netshark.core.reader import PcapReader
from netshark.utils.logger import Logger
from netshark.core.flow_manager import FlowManager
from netshark.modules.port_scan import PortScanDetector
from netshark.modules.arp_spoof import ArpSpoofDetector
from netshark.modules.dns_tunnel import DnsTunnelDetector
from netshark.modules.suspicious_ip import SuspiciousIpDetector
from netshark.modules.payload_analysis import PayloadAnalysisDetector
from netshark.modules.volumetric import VolumetricDetector
from netshark.modules.beaconing import BeaconingDetector
from netshark.modules.protocol_anomaly import ProtocolAnomalyDetector
from netshark.modules.tls_fingerprint import TlsFingerprintDetector
from scapy.all import IP, TCP, UDP

class NetsharkEngine:
    def __init__(self, pcap_file):
        self.reader = PcapReader(pcap_file)
        self.logger = Logger()
        self.flow_manager = FlowManager()
        self.detectors = []
        self._load_detectors()

    def _load_detectors(self):
        """
        Load enabled detection modules.
        """
        self.detectors.append(PortScanDetector(self.logger))
        self.detectors.append(ArpSpoofDetector(self.logger))
        self.detectors.append(DnsTunnelDetector(self.logger))
        self.detectors.append(SuspiciousIpDetector(self.logger))
        self.detectors.append(PayloadAnalysisDetector(self.logger))
        self.detectors.append(VolumetricDetector(self.logger, self.flow_manager))
        self.detectors.append(BeaconingDetector(self.logger, self.flow_manager))
        self.detectors.append(ProtocolAnomalyDetector(self.logger))
        self.detectors.append(TlsFingerprintDetector(self.logger))

    def run(self):
        self.logger.info(f"Starting analysis on {self.reader.pcap_file}...")
        
        packet_count = 0
        try:
            for packet in self.reader.read_packets():
                packet_count += 1
                
                # Update Flow Manager
                if packet.haslayer(IP):
                    src_ip = packet[IP].src
                    dst_ip = packet[IP].dst
                    proto = packet[IP].proto
                    src_port = 0
                    dst_port = 0
                    if packet.haslayer(TCP):
                        src_port = packet[TCP].sport
                        dst_port = packet[TCP].dport
                    elif packet.haslayer(UDP):
                        src_port = packet[UDP].sport
                        dst_port = packet[UDP].dport
                        
                    self.flow_manager.update(packet, src_ip, dst_ip, src_port, dst_port, proto, packet.time)

                for detector in self.detectors:
                    # Some detectors might need flow manager context later
                    detector.process_packet(packet)
                
                # Progress indicator every 100 packets
                if packet_count % 1000 == 0:
                    print(f"\r[*] Processed {packet_count} packets...", end="")

        except KeyboardInterrupt:
            self.logger.warning("Analysis interrupted by user.")
        
        print("") # Newline
        self.logger.info(f"Analysis complete. Total packets processed: {packet_count}")
