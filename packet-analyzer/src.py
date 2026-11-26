from scapy.all import sniff, rdpcap, IP, TCP, UDP, Ether
import csv
from datetime import datetime
import argparse
import os

def parse_packet(pkt):
    data = {
        "timestamp": datetime.utcfromtimestamp(pkt.time).isoformat(),
        "src_ip": pkt[IP].src if IP in pkt else "",
        "dst_ip": pkt[IP].dst if IP in pkt else "",
        "protocol": pkt[IP].proto if IP in pkt else "",
        "src_port": pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else ""),
        "dst_port": pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else ""),
        "length": len(pkt)
    }
    return data

def capture_packets(iface=None, pcap=None, count=100, output="packets.csv"):
    packets = rdpcap(pcap) if pcap else sniff(iface=iface, count=count)
    rows = [parse_packet(pkt) for pkt in packets]
    if not rows:
        print("No packets captured.")
        return
    os.makedirs(os.path.dirname(output) or ".", exist_ok=True)
    with open(output, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(f"Saved {len(rows)} packets to {output}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Capture live packets or parse a .pcap file into CSV.")
    parser.add_argument("--iface", help="Network interface to sniff on (live capture)")
    parser.add_argument("--pcap", help="Read packets from this .pcap file instead of sniffing")
    parser.add_argument("--count", type=int, default=100, help="Packets to capture in live mode")
    parser.add_argument("--out", default="../data/packets.csv", help="Output CSV path")
    args = parser.parse_args()
    capture_packets(args.iface, args.pcap, args.count, args.out)
