
import argparse
import sys
from netshark.ui.banner import show_banner
from netshark.core.engine import NetsharkEngine

def main():
    show_banner()
    
    parser = argparse.ArgumentParser(description="Netshark - Network Traffic Anomaly Detector")
    parser.add_argument("-f", "--file", type=str, help="Path to PCAP file to analyze", required=True)
    parser.add_argument("-i", "--interface", type=str, help="Network interface for live capture (Not fully implemented)", required=False)
    
    args = parser.parse_args()
    
    if args.file:
        print(f"[*] Starting analysis on {args.file}...")
        engine = NetsharkEngine(pcap_file=args.file)
        engine.run()
    else:
        print("[!] No target specified. Use -h for help.")
        sys.exit(1)

if __name__ == "__main__":
    main()
