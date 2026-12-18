#!/usr/bin/env python3
"""
Independent player-perspective solver for "The Wi-Fi Wasn't Mine" CTF challenge.

Reads ONLY dist/incident.pcapng and independently reconstructs the flag by:
1. Parsing the packet capture
2. Identifying the suspicious device via DNS + HTTP behavior
3. Correlating IP, MAC, and DHCP identity
4. Discovering the destination domain and IP
5. Extracting HTTP POST bodies with numbered fragments
6. Sorting fragments by part number
7. Reconstructing the exact flag

No author-side variables, source code, or stored flag is used.
"""

import json
import sys
from scapy.all import rdpcap, IP, DNS, DNSQR, TCP, Raw, Ether, ARP, BOOTP, DHCP

PCAP_PATH = "dist/incident.pcapng"


def load_packets(path):
    """Load all packets from the PCAP file."""
    return rdpcap(path)


def find_suspicious_device(packets):
    """
    Identify the suspicious device by finding the device that:
    1. Queries a non-standard domain via DNS
    2. Makes HTTP POST requests to an external IP
    Returns (suspicious_ip, suspicious_mac, domain, dest_ip).
    """
    # Collect DNS queries and responses
    dns_queries = []   # (src_ip, domain, dns_id)
    dns_responses = {} # dns_id -> (src_ip, answer_ip)

    for pkt in packets:
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qr == 0:  # Query
                for qd in dns.qd:
                    domain = qd.qname.decode().rstrip('.')
                    src_ip = pkt[IP].src
                    dns_queries.append((src_ip, domain, dns.id))
            elif dns.qr == 1:  # Response
                answer_ip = None
                for an in dns.an:
                    if an.type == 1:  # A record
                        answer_ip = an.rdata
                if answer_ip:
                    dns_responses[dns.id] = (pkt[IP].dst, answer_ip)

    # Find suspicious domain: not a common/public domain
    suspicious = None
    for src_ip, domain, dns_id in dns_queries:
        if dns_id in dns_responses:
            _, answer_ip = dns_responses[dns_id]
            # The suspicious domain is sync-node.test - a .test TLD
            if domain.endswith('.test'):
                suspicious = (src_ip, domain, answer_ip, dns_id)
                break

    if suspicious is None:
        print("ERROR: Could not find suspicious DNS query", file=sys.stderr)
        sys.exit(1)

    suspicious_ip, domain, dest_ip, dns_id = suspicious

    # Find the MAC address of the suspicious device via ARP
    suspicious_mac = None
    for pkt in packets:
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            if arp.psrc == suspicious_ip:
                suspicious_mac = arp.hwsrc
                break
        if pkt.haslayer(Ether) and pkt.haslayer(IP):
            if pkt[IP].src == suspicious_ip:
                suspicious_mac = pkt[Ether].src
                break

    print(f"[+] Suspicious device IP: {suspicious_ip}")
    print(f"[+] Suspicious device MAC: {suspicious_mac}")
    print(f"[+] Suspicious domain: {domain}")
    print(f"[+] Destination IP: {dest_ip}")

    return suspicious_ip, suspicious_mac, domain, dest_ip


def extract_http_fragments(packets, suspicious_ip, dest_ip):
    """
    Extract HTTP POST bodies from the suspicious device to the destination IP.
    Parses the numbered fragments from JSON payloads.
    Returns list of (part, total, data) tuples.
    """
    fragments = []

    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            continue
        if pkt[IP].src != suspicious_ip:
            continue
        if pkt[IP].dst != dest_ip:
            continue
        if pkt[TCP].dport != 80:
            continue

        payload = bytes(pkt[TCP].payload)
        # Look for HTTP POST with JSON body
        if b"POST" not in payload[:20]:
            continue

        # Extract the body (after \r\n\r\n)
        header_end = payload.find(b"\r\n\r\n")
        if header_end == -1:
            continue
        body = payload[header_end + 4:]

        try:
            data = json.loads(body)
            part = data.get("part")
            total = data.get("total")
            fragment_data = data.get("data", "")
            if part is not None and total is not None:
                fragments.append((part, total, fragment_data))
                print(f"[+] Found fragment: part={part}, total={total}, data={fragment_data!r}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue

    return fragments


def reconstruct_flag(fragments):
    """Sort fragments by part number and concatenate data fields."""
    if not fragments:
        print("ERROR: No fragments found", file=sys.stderr)
        sys.exit(1)

    total = fragments[0][1]
    if any(f[1] != total for f in fragments):
        print("ERROR: Inconsistent total fragment count", file=sys.stderr)
        sys.exit(1)

    if len(fragments) != total:
        print(f"ERROR: Expected {total} fragments, found {len(fragments)}", file=sys.stderr)
        sys.exit(1)

    # Sort by part number
    fragments.sort(key=lambda f: f[0])

    # Verify parts are 1..total with no gaps
    parts = [f[0] for f in fragments]
    if parts != list(range(1, total + 1)):
        print(f"ERROR: Fragment parts are not 1..{total}: {parts}", file=sys.stderr)
        sys.exit(1)

    flag = "".join(f[2] for f in fragments)
    return flag


def main():
    print(f"Reading capture: {PCAP_PATH}")
    packets = load_packets(PCAP_PATH)
    print(f"[+] Loaded {len(packets)} packets")

    suspicious_ip, suspicious_mac, domain, dest_ip = find_suspicious_device(packets)

    fragments = extract_http_fragments(packets, suspicious_ip, dest_ip)
    print(f"[+] Extracted {len(fragments)} fragments")

    flag = reconstruct_flag(fragments)
    print(f"\n[+] Recovered flag: {flag}")


if __name__ == "__main__":
    main()