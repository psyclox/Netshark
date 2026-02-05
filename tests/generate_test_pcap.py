
from scapy.all import *
import random

def generate_pcap(filename):
    packets = []
    
    print("Generating Port Scan traffic...")
    src_ip = "192.168.1.50"
    dst_ip = "192.168.1.1"
    for port in range(20, 40): # 20 ports
        packets.append(IP(src=src_ip, dst=dst_ip)/TCP(dport=port, flags="S"))
        
    print("Generating ARP Spoofing traffic...")
    victim_ip = "192.168.1.100"
    real_mac = "aa:bb:cc:dd:ee:01"
    fake_mac = "aa:bb:cc:dd:ee:99"
    # Initial correct ARP
    packets.append(Ether(src=real_mac)/ARP(op=2, psrc=victim_ip, hwsrc=real_mac))
    # Spoofed ARP
    packets.append(Ether(src=fake_mac)/ARP(op=2, psrc=victim_ip, hwsrc=fake_mac))
    
    print("Generating DNS Tunneling traffic...")
    # Use random string for high entropy
    subdomain = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=60))
    bad_domain = subdomain + ".attacker.com"
    packets.append(IP(dst="8.8.8.8")/UDP()/DNS(rd=1, qd=DNSQR(qname=bad_domain)))
    
    print("Generating Suspicious IP traffic...")
    packets.append(IP(src="1.2.3.4", dst="192.168.1.20")/ICMP())
    
    print(f"Writing {len(packets)} packets to {filename}...")
    wrpcap(filename, packets)

if __name__ == "__main__":
    generate_pcap("tests/test_traffic.pcap")
