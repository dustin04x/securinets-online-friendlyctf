#!/usr/bin/env python3
"""
Deterministic PCAPNG generator for "The Wi-Fi Wasn't Mine" CTF challenge.

Generates a realistic network capture of a fictional club network with
one suspicious device that exfiltrates a flag via fragmented HTTP POST requests.

All traffic is synthetic, uses RFC 5737 documentation ranges for external
destinations, and is generated with fixed seeds and fixed timestamps so the
challenge can be regenerated reliably.
"""

import json
import random
import os
import sys
from datetime import datetime, timedelta

from scapy.all import (
    Ether, IP, UDP, TCP, DNS, DNSQR, DNSRR,
    DHCP, BOOTP, ARP, ICMP,
    Raw, wrpcap
)

# ---------------------------------------------------------------------------
# Network constants
# ---------------------------------------------------------------------------
GATEWAY_IP = "192.168.50.1"
GATEWAY_MAC = "aa:bb:cc:dd:ee:ff"
DNS_IP = GATEWAY_IP
SUBNET_MASK = "255.255.255.0"
LEASE_TIME = 86400

BASE_TIME = datetime(2026, 1, 15, 9, 0, 0)

# ---------------------------------------------------------------------------
# Device inventory
# ---------------------------------------------------------------------------
DEVICES = [
    {"name": "club-admin",       "ip": "192.168.50.10",  "mac": "aa:bb:cc:dd:ee:01", "hostname": "club-admin"},
    {"name": "android-phone",    "ip": "192.168.50.20",  "mac": "aa:bb:cc:dd:ee:02", "hostname": "android-phone"},
    {"name": "club-printer",     "ip": "192.168.50.30",  "mac": "aa:bb:cc:dd:ee:03", "hostname": "club-printer"},
    {"name": "meeting-room-tv",  "ip": "192.168.50.40",  "mac": "aa:bb:cc:dd:ee:04", "hostname": "meeting-room-tv"},
    {"name": "dev-workstation",  "ip": "192.168.50.50",  "mac": "aa:bb:cc:dd:ee:05", "hostname": "dev-workstation"},
    {"name": "android-7f3a",     "ip": "192.168.50.117", "mac": "02:00:00:7f:3a:01", "hostname": "android-7f3a"},
]

def device_by_name(name):
    for d in DEVICES:
        if d["name"] == name:
            return d
    return None

def device_by_ip(ip):
    for d in DEVICES:
        if d["ip"] == ip:
            return d
    return None

# ---------------------------------------------------------------------------
# External destinations (RFC 5737 documentation ranges)
# ---------------------------------------------------------------------------
EXTERNAL = {
    "sync-node.test":          "198.51.100.42",
    "example.com":             "198.51.100.10",
    "archive.example.org":     "192.0.2.50",
    "mirror.test-domain.net":  "203.0.113.75",
}

# ---------------------------------------------------------------------------
# Flag and fragments
# ---------------------------------------------------------------------------
FLAG = "SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}"

FRAGMENTS = [
    {"part": 1, "total": 5, "data": "Secur"},
    {"part": 2, "total": 5, "data": "inetsISIT"},
    {"part": 3, "total": 5, "data": "COM{w1f"},
    {"part": 4, "total": 5, "data": "1_w4s_"},
    {"part": 5, "total": 5, "data": "n0t_y0urs}"},
]

# Transmission order (shuffled, not 3,1,5,2,4 exactly but different)
TRANSMISSION_ORDER = [4, 2, 5, 1, 3]

# ---------------------------------------------------------------------------
# Packet capture state
# ---------------------------------------------------------------------------
packets = []
time_offset = [0]
stats = {
    "dhcp": 0, "arp": 0, "dns": 0, "ntp": 0, "mdns": 0,
    "icmp": 0, "http_get": 0, "http_post": 0, "tcp_handshake": 0,
}

def timestamp():
    """Return the next timestamp and advance the clock by 1 second."""
    t = BASE_TIME + timedelta(seconds=time_offset[0])
    time_offset[0] += 1
    return t.timestamp()

def finalize_pkt(pkt):
    """Force Scapy to recalculate IP/UDP/TCP checksums on serialization."""
    if pkt.haslayer(IP):
        del pkt[IP].chksum
    if pkt.haslayer(TCP):
        del pkt[TCP].chksum
    if pkt.haslayer(UDP):
        del pkt[UDP].chksum
    return pkt

def add_pkt(pkt):
    """Add a packet to the capture with a monotonically increasing timestamp."""
    pkt = finalize_pkt(pkt)
    pkt.time = timestamp()
    packets.append(pkt)

# ---------------------------------------------------------------------------
# Ethernet helper
# ---------------------------------------------------------------------------
def eth(src_mac, dst_mac):
    return Ether(src=src_mac, dst=dst_mac)

# ---------------------------------------------------------------------------
# DHCP builders
# ---------------------------------------------------------------------------
def dhcp_discover(client_mac, xid):
    return (eth(client_mac, "ff:ff:ff:ff:ff:ff") /
            IP(src="0.0.0.0", dst="255.255.255.255") /
            UDP(sport=68, dport=67) /
            BOOTP(chaddr=client_mac, xid=xid) /
            DHCP(options=[("message-type", "discover"), "end"]))

def dhcp_offer(client_mac, client_ip, xid, server_ip=GATEWAY_IP):
    return (eth(GATEWAY_MAC, client_mac) /
            IP(src=server_ip, dst="255.255.255.255") /
            UDP(sport=67, dport=68) /
            BOOTP(op=2, yiaddr=client_ip, chaddr=client_mac, xid=xid, siaddr=server_ip) /
            DHCP(options=[("message-type", "offer"),
                          ("server_id", server_ip),
                          ("subnet_mask", SUBNET_MASK),
                          ("router", GATEWAY_IP),
                          ("name_server", DNS_IP),
                          "end"]))

def dhcp_request(client_mac, client_ip, xid, server_ip=GATEWAY_IP):
    return (eth(client_mac, "ff:ff:ff:ff:ff:ff") /
            IP(src="0.0.0.0", dst="255.255.255.255") /
            UDP(sport=68, dport=67) /
            BOOTP(chaddr=client_mac, xid=xid) /
            DHCP(options=[("message-type", "request"),
                          ("requested_addr", client_ip),
                          ("server_id", server_ip),
                          "end"]))

def dhcp_ack(client_mac, client_ip, xid, server_ip=GATEWAY_IP):
    return (eth(GATEWAY_MAC, client_mac) /
            IP(src=server_ip, dst="255.255.255.255") /
            UDP(sport=67, dport=68) /
            BOOTP(op=2, yiaddr=client_ip, chaddr=client_mac, xid=xid, siaddr=server_ip) /
            DHCP(options=[("message-type", "ack"),
                          ("server_id", server_ip),
                          ("subnet_mask", SUBNET_MASK),
                          ("router", GATEWAY_IP),
                          ("name_server", DNS_IP),
                          ("lease_time", LEASE_TIME),
                          "end"]))

# ---------------------------------------------------------------------------
# ARP builders
# ---------------------------------------------------------------------------
def arp_request(src_mac, src_ip, dst_ip):
    return eth(src_mac, "ff:ff:ff:ff:ff:ff") / ARP(
        op=1, hwsrc=src_mac, psrc=src_ip,
        hwdst="00:00:00:00:00:00", pdst=dst_ip)

def arp_reply(src_mac, src_ip, dst_mac, dst_ip):
    return eth(src_mac, dst_mac) / ARP(
        op=2, hwsrc=src_mac, psrc=src_ip, hwdst=dst_mac, pdst=dst_ip)

# ---------------------------------------------------------------------------
# DNS builders
# ---------------------------------------------------------------------------
def dns_query(src_mac, src_ip, dst_ip, domain, dns_id, sport):
    return (eth(src_mac, GATEWAY_MAC) /
            IP(src=src_ip, dst=dst_ip) /
            UDP(sport=sport, dport=53) /
            DNS(id=dns_id, rd=1, qd=DNSQR(qname=domain)))

def dns_response(src_mac, dst_mac, src_ip, dst_ip, domain, answer_ip, dns_id, sport, dport):
    return (eth(src_mac, dst_mac) /
            IP(src=src_ip, dst=dst_ip) /
            UDP(sport=sport, dport=dport) /
            DNS(id=dns_id, qr=1, rd=1, ra=1, qd=DNSQR(qname=domain),
                an=DNSRR(rrname=domain, type="A", rdata=answer_ip, ttl=300)))

# ---------------------------------------------------------------------------
# NTP builders
# ---------------------------------------------------------------------------
def ntp_request(src_mac, src_ip, dst_ip, sport):
    ntp_data = b"\x1b" + b"\x00" * 47
    return (eth(src_mac, GATEWAY_MAC) /
            IP(src=src_ip, dst=dst_ip) /
            UDP(sport=sport, dport=123) / Raw(load=ntp_data))

def ntp_response(src_mac, dst_mac, src_ip, dst_ip, sport, dport):
    ntp_data = b"\x24" + b"\x00" * 47
    return (eth(src_mac, dst_mac) /
            IP(src=src_ip, dst=dst_ip) /
            UDP(sport=dport, dport=sport) / Raw(load=ntp_data))

# ---------------------------------------------------------------------------
# mDNS builder
# ---------------------------------------------------------------------------
def mdns_query(src_mac, src_ip, domain):
    return (eth(src_mac, "01:00:5e:00:00:fb") /
            IP(src=src_ip, dst="224.0.0.251") /
            UDP(sport=5353, dport=5353) /
            DNS(rd=0, qd=DNSQR(qname=domain)))

# ---------------------------------------------------------------------------
# ICMP builder
# ---------------------------------------------------------------------------
def icmp_echo(src_mac, dst_mac, src_ip, dst_ip, seq_num=1):
    return (eth(src_mac, dst_mac) /
            IP(src=src_ip, dst=dst_ip) /
            ICMP(type=8, code=0, seq=seq_num) / Raw(load=b"ping"))

def icmp_echo_reply(src_mac, dst_mac, src_ip, dst_ip, seq_num=1):
    return (eth(src_mac, dst_mac) /
            IP(src=src_ip, dst=dst_ip) /
            ICMP(type=0, code=0, seq=seq_num) / Raw(load=b"ping"))

# ---------------------------------------------------------------------------
# TCP session builder
# ---------------------------------------------------------------------------
class TCPSession:
    """Tracks sequence and acknowledgment numbers for a TCP connection."""

    def __init__(self, src_ip, dst_ip, src_mac, dst_mac, src_port, dst_port, isn_c, isn_s):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_mac = src_mac
        self.dst_mac = dst_mac
        self.src_port = src_port
        self.dst_port = dst_port
        self.isn_c = isn_c
        self.isn_s = isn_s
        self.seq_c = isn_c
        self.seq_s = isn_s

    def syn(self):
        pkt = (eth(self.src_mac, self.dst_mac) /
               IP(src=self.src_ip, dst=self.dst_ip) /
               TCP(sport=self.src_port, dport=self.dst_port, flags="S", seq=self.seq_c))
        self.seq_c += 1
        return pkt

    def syn_ack(self):
        pkt = (eth(self.dst_mac, self.src_mac) /
               IP(src=self.dst_ip, dst=self.src_ip) /
               TCP(sport=self.dst_port, dport=self.src_port, flags="SA",
                   seq=self.seq_s, ack=self.seq_c))
        self.seq_s += 1
        return pkt

    def ack(self, seq_side='c'):
        """Pure ACK packet from the given side."""
        if seq_side == 'c':
            seq = self.seq_c
            ack = self.seq_s
            smac, dmac = self.src_mac, self.dst_mac
            sip, dip = self.src_ip, self.dst_ip
            sport, dport = self.src_port, self.dst_port
        else:
            seq = self.seq_s
            ack = self.seq_c
            smac, dmac = self.dst_mac, self.src_mac
            sip, dip = self.dst_ip, self.src_ip
            sport, dport = self.dst_port, self.src_port
        return (eth(smac, dmac) /
                IP(src=sip, dst=dip) /
                TCP(sport=sport, dport=dport, flags="A", seq=seq, ack=ack))

    def send(self, payload, side='c'):
        """Send data from one side of the connection."""
        if side == 'c':
            seq = self.seq_c
            ack = self.seq_s
            smac, dmac = self.src_mac, self.dst_mac
            sip, dip = self.src_ip, self.dst_ip
            sport, dport = self.src_port, self.dst_port
            self.seq_c += len(payload)
        else:
            seq = self.seq_s
            ack = self.seq_c
            smac, dmac = self.dst_mac, self.src_mac
            sip, dip = self.dst_ip, self.src_ip
            sport, dport = self.dst_port, self.src_port
            self.seq_s += len(payload)
        return (eth(smac, dmac) /
                IP(src=sip, dst=dip) /
                TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=ack) /
                Raw(load=payload))

    def fin_ack(self, side='c'):
        """FIN/ACK from one side."""
        if side == 'c':
            seq = self.seq_c
            ack = self.seq_s
            smac, dmac = self.src_mac, self.dst_mac
            sip, dip = self.src_ip, self.dst_ip
            sport, dport = self.src_port, self.dst_port
            self.seq_c += 1
        else:
            seq = self.seq_s
            ack = self.seq_c
            smac, dmac = self.dst_mac, self.src_mac
            sip, dip = self.dst_ip, self.src_ip
            sport, dport = self.dst_port, self.src_port
            self.seq_s += 1
        return (eth(smac, dmac) /
                IP(src=sip, dst=dip) /
                TCP(sport=sport, dport=dport, flags="FA", seq=seq, ack=ack))

# ---------------------------------------------------------------------------
# HTTP session generator
# ---------------------------------------------------------------------------
def generate_http_session(device_name, dest_domain, path="/", method="GET", body=None):
    """Generate a complete HTTP TCP session (handshake + request + response + teardown)."""
    device = device_by_name(device_name)
    dest_ip = EXTERNAL[dest_domain]

    src_port = random.randint(1024, 65535)
    isn_c = random.randint(1000000, 9000000)
    isn_s = random.randint(1000000, 9000000)

    session = TCPSession(device["ip"], dest_ip, device["mac"], GATEWAY_MAC,
                         src_port, 80, isn_c, isn_s)

    # Handshake
    add_pkt(session.syn())
    add_pkt(session.syn_ack())
    add_pkt(session.ack(seq_side='c'))
    stats["tcp_handshake"] += 1

    # Build HTTP request
    host = dest_domain
    if method == "GET":
        request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    elif method == "POST":
        request = (f"POST {path} HTTP/1.1\r\n"
                   f"Host: {host}\r\n"
                   f"Content-Type: application/json\r\n"
                   f"Content-Length: {len(body)}\r\n"
                   f"Connection: close\r\n\r\n"
                   f"{body}")

    # Client sends request
    add_pkt(session.send(request.encode(), side='c'))

    # Server ACKs
    add_pkt(session.ack(seq_side='s'))

    # Server sends response
    if method == "GET":
        response_body = "<html><body><h1>OK</h1></body></html>"
        response = (f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: text/html\r\n"
                    f"Content-Length: {len(response_body)}\r\n"
                    f"Connection: close\r\n\r\n"
                    f"{response_body}")
    else:
        response_body = '{"status":"accepted"}'
        response = (f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(response_body)}\r\n"
                    f"Connection: close\r\n\r\n"
                    f"{response_body}")

    add_pkt(session.send(response.encode(), side='s'))

    # Client ACKs
    add_pkt(session.ack(seq_side='c'))

    # Teardown
    add_pkt(session.fin_ack(side='s'))
    add_pkt(session.fin_ack(side='c'))
    add_pkt(session.ack(seq_side='s'))

# ---------------------------------------------------------------------------
# Traffic generators
# ---------------------------------------------------------------------------
def generate_dhcp_exchanges():
    """Generate DHCP Discover/Offer/Request/ACK for all devices."""
    xid = 0x10000001
    for device in DEVICES:
        add_pkt(dhcp_discover(device["mac"], xid))
        stats["dhcp"] += 1
        add_pkt(dhcp_offer(device["mac"], device["ip"], xid))
        stats["dhcp"] += 1
        add_pkt(dhcp_request(device["mac"], device["ip"], xid))
        stats["dhcp"] += 1
        add_pkt(dhcp_ack(device["mac"], device["ip"], xid))
        stats["dhcp"] += 1
        xid += 1

def generate_arp_traffic():
    """Generate ARP requests and replies for all devices."""
    for device in DEVICES:
        add_pkt(arp_request(device["mac"], device["ip"], GATEWAY_IP))
        stats["arp"] += 1
        add_pkt(arp_reply(GATEWAY_MAC, GATEWAY_IP, device["mac"], device["ip"]))
        stats["arp"] += 1
    for device in DEVICES:
        add_pkt(arp_request(GATEWAY_MAC, GATEWAY_IP, device["ip"]))
        stats["arp"] += 1
        add_pkt(arp_reply(device["mac"], device["ip"], GATEWAY_MAC, GATEWAY_IP))
        stats["arp"] += 1

def generate_dns_traffic():
    """Generate DNS queries and responses for legitimate devices."""
    dns_id = 0x1001
    normal_queries = [
        ("club-admin", "example.com"),
        ("android-phone", "pool.ntp.org"),
        ("dev-workstation", "github.com"),
        ("meeting-room-tv", "mirror.test-domain.net"),
        ("android-phone", "example.com"),
        ("club-admin", "archive.example.org"),
    ]
    for device_name, domain in normal_queries:
        device = device_by_name(device_name)
        sport = random.randint(1024, 65535)
        answer_ip = EXTERNAL.get(domain, "198.51.100.10")
        add_pkt(dns_query(device["mac"], device["ip"], DNS_IP, domain, dns_id, sport))
        stats["dns"] += 1
        add_pkt(dns_response(GATEWAY_MAC, device["mac"], DNS_IP, device["ip"],
                             domain, answer_ip, dns_id, sport=53, dport=sport))
        stats["dns"] += 1
        dns_id += 1

def generate_suspicious_dns():
    """Generate the suspicious device's DNS query for sync-node.test."""
    device = device_by_name("android-7f3a")
    dns_id = 0x7F3A
    sport = 49152
    add_pkt(dns_query(device["mac"], device["ip"], DNS_IP, "sync-node.test", dns_id, sport))
    stats["dns"] += 1
    add_pkt(dns_response(GATEWAY_MAC, device["mac"], DNS_IP, device["ip"],
                         "sync-node.test", EXTERNAL["sync-node.test"],
                         dns_id, sport=53, dport=sport))
    stats["dns"] += 1

def generate_ntp_traffic():
    """Generate NTP requests and responses."""
    ntp_queries = [
        ("android-phone", "198.51.100.10"),
        ("meeting-room-tv", "192.0.2.50"),
        ("club-admin", "198.51.100.10"),
    ]
    for device_name, ntp_server in ntp_queries:
        device = device_by_name(device_name)
        sport = random.randint(1024, 65535)
        add_pkt(ntp_request(device["mac"], device["ip"], ntp_server, sport))
        stats["ntp"] += 1
        add_pkt(ntp_response(GATEWAY_MAC, device["mac"], ntp_server, device["ip"],
                             sport, 123))
        stats["ntp"] += 1

def generate_mdns_traffic():
    """Generate mDNS traffic from the printer."""
    device = device_by_name("club-printer")
    add_pkt(mdns_query(device["mac"], device["ip"], "club-printer.local"))
    stats["mdns"] += 1

def generate_icmp_traffic():
    """Generate a small amount of ICMP echo traffic."""
    device = device_by_name("club-admin")
    add_pkt(icmp_echo(device["mac"], GATEWAY_MAC, device["ip"], GATEWAY_IP))
    stats["icmp"] += 1
    add_pkt(icmp_echo_reply(GATEWAY_MAC, device["mac"], GATEWAY_IP, device["ip"]))
    stats["icmp"] += 1

def generate_normal_http_traffic():
    """Generate normal HTTP GET traffic from legitimate devices."""
    sessions = [
        ("dev-workstation", "example.com", "/index.html"),
        ("club-admin", "archive.example.org", "/dashboard"),
        ("meeting-room-tv", "mirror.test-domain.net", "/stream.m3u8"),
        ("android-phone", "example.com", "/api/status"),
    ]
    for device_name, domain, path in sessions:
        generate_http_session(device_name, domain, path=path, method="GET")
        stats["http_get"] += 1

def generate_suspicious_http_traffic():
    """Generate the suspicious device's HTTP POST traffic with flag fragments."""
    device = device_by_name("android-7f3a")
    dest_domain = "sync-node.test"

    # Order fragments for transmission (shuffled)
    ordered = sorted(FRAGMENTS, key=lambda f: TRANSMISSION_ORDER.index(f["part"]))

    for frag in ordered:
        src_port = random.randint(1024, 65535)
        isn_c = random.randint(1000000, 9000000)
        isn_s = random.randint(1000000, 9000000)

        session = TCPSession(device["ip"], EXTERNAL[dest_domain],
                             device["mac"], GATEWAY_MAC,
                             src_port, 80, isn_c, isn_s)

        # Handshake
        add_pkt(session.syn())
        add_pkt(session.syn_ack())
        add_pkt(session.ack(seq_side='c'))
        stats["tcp_handshake"] += 1

        # Build full HTTP POST request with headers
        body = json.dumps({"part": frag["part"], "total": frag["total"],
                           "data": frag["data"]}, separators=(',', ':'))
        request = (f"POST /api/v1/telemetry HTTP/1.1\r\n"
                   f"Host: {dest_domain}\r\n"
                   f"Content-Type: application/json\r\n"
                   f"Content-Length: {len(body)}\r\n"
                   f"Connection: close\r\n\r\n"
                   f"{body}")

        # Client sends POST
        add_pkt(session.send(request.encode(), side='c'))
        stats["http_post"] += 1

        # Server ACKs
        add_pkt(session.ack(seq_side='s'))

        # Server sends response
        response_body = '{"status":"accepted"}'
        response = (f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(response_body)}\r\n"
                    f"Connection: close\r\n\r\n"
                    f"{response_body}")
        add_pkt(session.send(response.encode(), side='s'))

        # Client ACKs
        add_pkt(session.ack(seq_side='c'))

        # Teardown
        add_pkt(session.fin_ack(side='s'))
        add_pkt(session.fin_ack(side='c'))
        add_pkt(session.ack(seq_side='s'))

# ---------------------------------------------------------------------------
# Main generation
# ---------------------------------------------------------------------------
def generate(output_path="dist/incident.pcapng"):
    """Generate all traffic and write to PCAP file."""
    random.seed(42)

    # Traffic in chronological order: DHCP first, then everything else
    generate_dhcp_exchanges()
    generate_arp_traffic()
    generate_dns_traffic()
    generate_suspicious_dns()
    generate_ntp_traffic()
    generate_mdns_traffic()
    generate_icmp_traffic()
    generate_normal_http_traffic()
    generate_suspicious_http_traffic()

    # Ensure output directory exists
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    # Write PCAP
    wrpcap(output_path, packets)

    # Build stats
    total = len(packets)
    duration = time_offset[0]
    dns_queries = sum(1 for p in packets if p.haslayer(DNS) and p[DNS].qr == 0)
    dns_responses = sum(1 for p in packets if p.haslayer(DNS) and p[DNS].qr == 1)

    report = {
        "packet_count": total,
        "file_size": os.path.getsize(output_path) if os.path.exists(output_path) else 0,
        "capture_duration_seconds": duration,
        "device_count": len(DEVICES),
        "dns_queries": dns_queries,
        "dns_responses": dns_responses,
        "http_post_count": stats["http_post"],
        "http_get_count": stats["http_get"],
        "fragment_count": len(FRAGMENTS),
        "transmission_order": TRANSMISSION_ORDER,
        "suspicious_ip": "192.168.50.117",
        "suspicious_mac": "02:00:00:7f:3a:01",
        "suspicious_domain": "sync-node.test",
        "suspicious_destination_ip": "198.51.100.42",
    }

    return report

if __name__ == "__main__":
    import hashlib
    report = generate()
    sha256 = hashlib.sha256(open("dist/incident.pcapng", "rb").read()).hexdigest()
    print(f"Generated {report['packet_count']} packets")
    print(f"File size: {report['file_size']} bytes")
    print(f"Capture duration: {report['capture_duration_seconds']} seconds")
    print(f"Devices: {report['device_count']}")
    print(f"DNS queries: {report['dns_queries']}")
    print(f"HTTP POSTs: {report['http_post_count']}")
    print(f"Fragments: {report['fragment_count']}")
    print(f"Transmission order: {report['transmission_order']}")
    print(f"SHA-256: {sha256}")