
from netshark.core.base_detector import AnomalyDetector
from scapy.all import IP, TCP, UDP
import statistics

class BeaconingDetector(AnomalyDetector):
    def __init__(self, logger, flow_manager):
        super().__init__(logger)
        self.flow_manager = flow_manager
        self.name = "BeaconingDetector"
        self.min_interval_count = 5 # Minimum packets to calculate jitter
        self.jitter_threshold = 0.1 # 10% allowed variance
        self.checked_flows = set()

    def process_packet(self, packet):
        if not packet.haslayer(IP):
            return
            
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
            
        flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
        
        # We only check occasionally to save performance, or at end of flow?
        # For real-time, we can check every N packets from that flow
        
        flow = self.flow_manager.get_flow(src_ip, dst_ip, src_port, dst_port, proto)
        if not flow:
            return

        timestamps = flow["timestamps"]
        count = len(timestamps)
        
        # Check every 10 packets or if not checked recently
        if count >= self.min_interval_count and count % 5 == 0:
            self._analyze_flow(flow_key, timestamps)

    def _analyze_flow(self, flow_key, timestamps):
        # Calculate intervals
        intervals = []
        for i in range(1, len(timestamps)):
            intervals.append(timestamps[i] - timestamps[i-1])
            
        if not intervals:
            return

        avg_interval = statistics.mean(intervals)
        if avg_interval < 1.0: # Ignore very fast bursts (likely file transfer or load)
            return
            
        # Calculate Jitter (Variance/Stdev)
        try:
            stdev = statistics.stdev(intervals)
            offset = stdev / avg_interval
            
            if offset < self.jitter_threshold:
                 src, dst, sport, dport, proto = flow_key
                 if flow_key not in self.checked_flows:
                     self.logger.alert(f"C2 Beaconing Detected! {src}:{sport} -> {dst}:{dport} | Avg Interval: {avg_interval:.2f}s | Jitter: {offset:.2f}")
                     self.checked_flows.add(flow_key)
        except:
            pass # Too few data points
