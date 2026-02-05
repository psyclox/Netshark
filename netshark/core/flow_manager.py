
from collections import defaultdict
import time

class FlowManager:
    def __init__(self):
        # Key: tuple(src_ip, dst_ip, src_port, dst_port, proto)
        # Value: dict with stats
        self.flows = defaultdict(lambda: {
            "start_time": 0,
            "last_seen": 0,
            "packet_count": 0,
            "byte_count": 0,
            "timestamps": [] # For jitter/beaconing analysis
        })
        self.ip_stats = defaultdict(lambda: {
            "pps": 0, # Packets per second
            "bps": 0, # Bytes per second
            "last_calc": 0,
            "packet_count_window": 0,
            "byte_count_window": 0
        })

    def update(self, packet, src_ip, dst_ip, src_port, dst_port, proto, timestamp):
        flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
        flow = self.flows[flow_key]
        
        if flow["packet_count"] == 0:
            flow["start_time"] = timestamp
            
        flow["last_seen"] = timestamp
        flow["packet_count"] += 1
        flow["byte_count"] += len(packet)
        flow["timestamps"].append(timestamp)

        # Update IP stats (for Volumetric analysis)
        self._update_ip_stats(src_ip, len(packet), timestamp)

    def _update_ip_stats(self, ip, packet_len, timestamp):
        stats = self.ip_stats[ip]
        if stats["last_calc"] == 0:
            stats["last_calc"] = timestamp
            
        # 1-second window for PPS/BPS
        if timestamp - stats["last_calc"] >= 1.0:
            stats["pps"] = stats["packet_count_window"] / (timestamp - stats["last_calc"])
            stats["bps"] = stats["byte_count_window"] / (timestamp - stats["last_calc"])
            # Reset window
            stats["last_calc"] = timestamp
            stats["packet_count_window"] = 0
            stats["byte_count_window"] = 0
        
        stats["packet_count_window"] += 1
        stats["byte_count_window"] += packet_len

    def get_flow(self, src_ip, dst_ip, src_port, dst_port, proto):
        return self.flows.get((src_ip, dst_ip, src_port, dst_port, proto))    

    def get_ip_stats(self, ip):
        return self.ip_stats[ip]
