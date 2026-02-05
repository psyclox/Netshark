
from scapy.all import rdpcap, sniff
import os

class PcapReader:
    def __init__(self, pcap_file):
        """
        Initialize the PCAP reader.
        :param pcap_file: Path to the .pcap or .pcapng file
        """
        self.pcap_file = pcap_file
        if not os.path.exists(pcap_file):
            raise FileNotFoundError(f"PCAP file not found: {pcap_file}")

    def read_packets(self):
        """
        Generator that yields packets one by one.
        """
        try:
            # Load all packets into memory using rdpcap
            packets = rdpcap(self.pcap_file)
            for packet in packets:
                yield packet
        except Exception as e:
            print(f"Error reading PCAP: {e}")
