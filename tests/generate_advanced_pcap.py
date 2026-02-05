
from scapy.all import *
import time
import struct

def generate_advanced_pcap(filename):
    packets = []
    
    # 1. Payload Analysis (SQLi)
    print("Generating SQLi traffic...")
    packets.append(IP(src="192.168.1.50", dst="192.168.1.10")/TCP(dport=80)/Raw(load=b"GET /search?q=UNION SELECT * FROM users HTTP/1.1\r\n"))
    packets.append(IP(src="192.168.1.50", dst="192.168.1.10")/TCP(dport=80)/Raw(load=b"POST /login HTTP/1.1\r\nUser: admin' OR 1=1 --\r\n"))

    # 2. Protocol Anomaly
    print("Generating Protocol Anomalies...")
    # NULL Scan
    packets.append(IP(src="10.0.0.5", dst="192.168.1.1")/TCP(flags=0))
    # XMAS Scan (FPU = 0x29)
    packets.append(IP(src="10.0.0.5", dst="192.168.1.1")/TCP(flags=0x29))

    # 3. TLS Fingerprint (SSLv3)
    print("Generating SSLv3 traffic...")
    # Handshake (22), Version (3.0), Length (...), HandshakeType (1=ClientHello) ...
    # Simplified construction
    tls_payload = b'\x16\x03\x00\x00\x20\x01' + b'\x00' * 30 
    packets.append(IP(src="192.168.1.66", dst="1.1.1.1")/TCP(dport=443)/Raw(load=tls_payload))

    # 4. Volumetric (DDoS)
    print("Generating Volumetric Flood...")
    attacker_ip = "192.168.1.200"
    base_time = time.time()
    for i in range(2500):
        # We need to simulate time passing for the detector, but scapy packets have their own time attribute.
        # However, our detector uses packet.time.
        # We need to manually set it.
        pkt = IP(src=attacker_ip, dst="192.168.1.10")/UDP(dport=53)/Raw(load=b"A"*100)
        pkt.time = base_time + (i * 0.0001) # Very fast
        packets.append(pkt)
    
    # Send one last packet later to trigger the window calculation
    pkt = IP(src=attacker_ip, dst="192.168.1.10")/UDP(dport=53)/Raw(load=b"A"*100)
    pkt.time = base_time + 1.5 
    packets.append(pkt)

    # 5. C2 Beaconing
    print("Generating C2 Beaconing...")
    bot_ip = "192.168.1.99"
    c2_ip = "45.33.22.11"
    
    # Send packet every 2.0 seconds with small jitter
    current_time = base_time
    for i in range(20):
        pkt = IP(src=bot_ip, dst=c2_ip)/TCP(dport=443)/Raw(load=b"heartbeat")
        current_time += 2.0 + random.uniform(-0.05, 0.05)
        pkt.time = current_time
        packets.append(pkt)

    print(f"Writing {len(packets)} packets to {filename}...")
    wrpcap(filename, packets)

if __name__ == "__main__":
    generate_advanced_pcap("tests/advanced_traffic.pcap")
