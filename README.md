# 📡 Packet Analyzer

A small network packet analyzer built for my **Computer Networks** course at FAST-NUCES. It captures live traffic or reads a `.pcap` file with [Scapy](https://scapy.net/), pulls out the key header fields, and writes them to CSV for analysis in Excel, pandas or Wireshark-style tooling.

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-packet_capture-2E7D32?style=flat-square)

## What it extracts

| Field | Source |
|---|---|
| `timestamp` | Capture time (UTC, ISO-8601) |
| `src_ip`, `dst_ip` | IP header |
| `protocol` | IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP) |
| `src_port`, `dst_port` | TCP / UDP header |
| `length` | Total packet size in bytes |

## Usage

```bash
pip install -r requirements.txt
cd packet-analyzer

# Parse an existing capture file
python src.py --pcap capture.pcap --out ../data/packets.csv

# Live capture of 200 packets (needs admin/root; on Windows install Npcap)
python src.py --iface eth0 --count 200
```

## Example output (illustrative)

```csv
timestamp,src_ip,dst_ip,protocol,src_port,dst_port,length
2025-10-19T15:20:01.123456,192.168.1.10,142.250.181.14,6,52344,443,66
2025-10-19T15:20:01.130921,142.250.181.14,192.168.1.10,6,443,52344,1514
```

## Ideas to extend

- Protocol and port statistics (top talkers, traffic per protocol)
- Charts with pandas + matplotlib
- DNS / HTTP layer parsing
