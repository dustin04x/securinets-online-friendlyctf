#!/usr/bin/env python3
"""
Functional tests for "The Wi-Fi Wasn't Mine" CTF challenge.

Tests that the PCAP artifact contains all required evidence and that
the challenge is solvable from the distributed artifact alone.
"""

import json
import os
import sys
import hashlib

from scapy.all import rdpcap, IP, DNS, DNSQR, TCP, Raw, Ether, ARP, UDP, DHCP, BOOTP

PCAP_PATH = os.path.join(os.path.dirname(__file__), "..", "dist", "incident.pcapng")
EXPECTED_FLAG = "SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}"
SUSPICIOUS_IP = "192.168.50.117"
SUSPICIOUS_MAC = "02:00:00:7f:3a:01"
SUSPICIOUS_DOMAIN = "sync-node.test"
SUSPICIOUS_DEST_IP = "198.51.100.42"

EXPECTED_DEVICES = [
    ("club-admin", "192.168.50.10", "aa:bb:cc:dd:ee:01"),
    ("android-phone", "192.168.50.20", "aa:bb:cc:dd:ee:02"),
    ("club-printer", "192.168.50.30", "aa:bb:cc:dd:ee:03"),
    ("meeting-room-tv", "192.168.50.40", "aa:bb:cc:dd:ee:04"),
    ("dev-workstation", "192.168.50.50", "aa:bb:cc:dd:ee:05"),
    ("android-7f3a", "192.168.50.117", "02:00:00:7f:3a:01"),
]


def load_packets():
    assert os.path.exists(PCAP_PATH), f"PCAP file not found: {PCAP_PATH}"
    return rdpcap(PCAP_PATH)


class TestResults:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.errors = []

    def check(self, name, condition, detail=""):
        if condition:
            self.passed += 1
            print(f"  PASS: {name}")
        else:
            self.failed += 1
            msg = f"  FAIL: {name}" + (f" — {detail}" if detail else "")
            print(msg)
            self.errors.append(msg)

    def summary(self):
        total = self.passed + self.failed
        print(f"\n{'='*50}")
        print(f"Results: {self.passed}/{total} passed, {self.failed} failed")
        if self.errors:
            print("\nFailures:")
            for e in self.errors:
                print(f"  - {e}")
        return self.failed == 0


def test_file_exists_and_parsable(results):
    """Test: The file exists and can be parsed."""
    packets = load_packets()
    results.check("PCAP file exists", os.path.exists(PCAP_PATH))
    results.check("PCAP can be parsed", len(packets) > 0)
    results.check("Packet count > 0", len(packets) >= 50)
    return packets


def test_all_devices_represented(results, packets):
    """Test: All expected devices are represented in DHCP/ARP traffic."""
    seen_ips = set()
    seen_macs = set()

    for pkt in packets:
        if pkt.haslayer(ARP):
            seen_ips.add(pkt[ARP].psrc)
            seen_macs.add(pkt[ARP].hwsrc)
        if pkt.haslayer(IP) and pkt.haslayer(Ether):
            seen_ips.add(pkt[IP].src)
            seen_macs.add(pkt[Ether].src)

    for name, ip, mac in EXPECTED_DEVICES:
        results.check(f"Device {name} IP {ip} seen", ip in seen_ips)
        results.check(f"Device {name} MAC {mac} seen", mac in seen_macs)

    results.check("Suspicious device IP seen", SUSPICIOUS_IP in seen_ips)
    results.check("Suspicious device MAC seen", SUSPICIOUS_MAC in seen_macs)


def test_dhcp_exchanges(results, packets):
    """Test: DHCP exchanges are present for all devices."""
    discover_count = 0
    offer_count = 0
    request_count = 0
    ack_count = 0

    for pkt in packets:
        if pkt.haslayer(DHCP):
            dhcp = pkt[DHCP]
            for opt in dhcp.options:
                if opt[0] == "message-type":
                    mt = opt[1]
                    if mt == 1:
                        discover_count += 1
                    elif mt == 2:
                        offer_count += 1
                    elif mt == 3:
                        request_count += 1
                    elif mt == 5:
                        ack_count += 1
                    break

    results.check("DHCP Discover present", discover_count >= 6)
    results.check("DHCP Offer present", offer_count >= 6)
    results.check("DHCP Request present", request_count >= 6)
    results.check("DHCP ACK present", ack_count >= 6)


def test_dns_traffic(results, packets):
    """Test: DNS traffic is valid and consistent."""
    queries = 0
    responses = 0
    sync_node_query = False
    sync_node_response = False

    for pkt in packets:
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qr == 0:
                queries += 1
                for qd in dns.qd:
                    if qd.qname.decode().rstrip('.') == SUSPICIOUS_DOMAIN:
                        sync_node_query = True
            elif dns.qr == 1:
                responses += 1
                for an in dns.an:
                    if an.type == 1:
                        if str(an.rdata) == SUSPICIOUS_DEST_IP:
                            sync_node_response = True

    results.check("DNS queries present", queries >= 6)
    results.check("DNS responses present", responses >= 6)
    results.check(f"DNS query for {SUSPICIOUS_DOMAIN}", sync_node_query)
    results.check(f"DNS response for {SUSPICIOUS_DOMAIN} -> {SUSPICIOUS_DEST_IP}", sync_node_response)


def test_suspicious_device_identifiable(results, packets):
    """Test: The suspicious device can be identified from traffic."""
    # Find device that queries sync-node.test
    dns_queriers = set()
    for pkt in packets:
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0:
            for qd in pkt[DNS].qd:
                if qd.qname.decode().rstrip('.') == SUSPICIOUS_DOMAIN:
                    dns_queriers.add(pkt[IP].src)

    results.check("Suspicious device found via DNS", SUSPICIOUS_IP in dns_queriers)
    results.check("Only one device queries sync-node.test", len(dns_queriers) == 1)


def test_domain_resolves(results, packets):
    """Test: The domain resolves to the expected destination."""
    query_ip = None
    response_answer = None

    for pkt in packets:
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qr == 0:
                for qd in dns.qd:
                    if qd.qname.decode().rstrip('.') == SUSPICIOUS_DOMAIN:
                        query_ip = pkt[IP].src
            elif dns.qr == 1:
                for qd in dns.qd:
                    if qd.qname.decode().rstrip('.') == SUSPICIOUS_DOMAIN:
                        for an in dns.an:
                            if an.type == 1:
                                response_answer = str(an.rdata)
                                response_ip = pkt[IP].dst

    results.check("Suspicious device queries sync-node.test", query_ip == SUSPICIOUS_IP)
    results.check("DNS response contains A record", response_answer == SUSPICIOUS_DEST_IP)
    results.check("DNS response goes to suspicious device", response_ip == SUSPICIOUS_IP)


def test_http_requests_formed(results, packets):
    """Test: HTTP requests are properly formed."""
    post_requests = []
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt.haslayer(IP):
            payload = bytes(pkt[TCP].payload)
            if b"POST /api/v1/telemetry" in payload:
                post_requests.append(pkt)

    results.check("HTTP POST requests found", len(post_requests) >= 5)

    # Verify Content-Length matches body length
    for pkt in post_requests:
        payload = bytes(pkt[TCP].payload)
        header_end = payload.find(b"\r\n\r\n")
        if header_end == -1:
            results.check("HTTP request has header/body separator", False)
            continue
        headers = payload[:header_end].decode(errors="replace")
        body = payload[header_end + 4:]

        cl = None
        for line in headers.split("\r\n"):
            if line.lower().startswith("content-length:"):
                cl = int(line.split(":", 1)[1].strip())
                break

        results.check(
            f"Content-Length matches body (stream {pkt[TCP].sport}->{pkt[TCP].dport})",
            cl == len(body) if cl is not None else False,
            detail=f"CL={cl}, body_len={len(body)}"
        )


def test_fragment_count(results, packets):
    """Test: The expected number of fragments is present."""
    fragments = []
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt.haslayer(IP):
            if pkt[IP].src != SUSPICIOUS_IP:
                continue
            if pkt[IP].dst != SUSPICIOUS_DEST_IP:
                continue
            payload = bytes(pkt[TCP].payload)
            if b"POST /api/v1/telemetry" not in payload[:100]:
                continue
            header_end = payload.find(b"\r\n\r\n")
            if header_end == -1:
                continue
            body = payload[header_end + 4:]
            try:
                data = json.loads(body)
                if "part" in data and "total" in data and "data" in data:
                    fragments.append(data)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue

    results.check("Expected 5 fragments", len(fragments) == 5)
    results.check("All fragments have part/total/data",
                  all("part" in f and "total" in f and "data" in f for f in fragments))


def test_fragments_out_of_order(results, packets):
    """Test: Fragments are transmitted out of order."""
    parts_in_order = []
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt.haslayer(IP):
            if pkt[IP].src != SUSPICIOUS_IP or pkt[IP].dst != SUSPICIOUS_DEST_IP:
                continue
            payload = bytes(pkt[TCP].payload)
            if b"POST /api/v1/telemetry" not in payload[:100]:
                continue
            header_end = payload.find(b"\r\n\r\n")
            if header_end == -1:
                continue
            body = payload[header_end + 4:]
            try:
                data = json.loads(body)
                parts_in_order.append(data["part"])
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue

    results.check("Fragments are out of order", parts_in_order != sorted(parts_in_order))
    results.check("5 fragments captured", len(parts_in_order) == 5)


def test_fragments_reconstruct_flag(results, packets):
    """Test: Fragments reconstruct the exact flag."""
    fragments = []
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt.haslayer(IP):
            if pkt[IP].src != SUSPICIOUS_IP or pkt[IP].dst != SUSPICIOUS_DEST_IP:
                continue
            payload = bytes(pkt[TCP].payload)
            if b"POST /api/v1/telemetry" not in payload[:100]:
                continue
            header_end = payload.find(b"\r\n\r\n")
            if header_end == -1:
                continue
            body = payload[header_end + 4:]
            try:
                data = json.loads(body)
                if "part" in data and "total" in data and "data" in data:
                    fragments.append(data)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue

    fragments.sort(key=lambda f: f["part"])
    reconstructed = "".join(f["data"] for f in fragments)
    results.check("Fragments reconstruct exact flag", reconstructed == EXPECTED_FLAG,
                  detail=f"got: {reconstructed!r}")


def test_no_single_packet_contains_full_flag(results, packets):
    """Test: No single packet contains the full flag."""
    for pkt in packets:
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            if EXPECTED_FLAG.encode() in payload:
                results.check("No single packet contains full flag", False,
                              detail=f"Frame {pkt.time} contains full flag")
                return
        # Also check full packet bytes
        pkt_bytes = bytes(pkt)
        if EXPECTED_FLAG.encode() in pkt_bytes:
            results.check("No single packet contains full flag", False,
                          detail=f"Frame contains full flag in raw bytes")
            return

    results.check("No single packet contains full flag", True)


def test_no_single_http_request_contains_full_flag(results, packets):
    """Test: No individual HTTP request contains the full flag."""
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt.haslayer(IP):
            payload = bytes(pkt[TCP].payload)
            if b"POST" in payload[:20]:
                if EXPECTED_FLAG.encode() in payload:
                    results.check("No single HTTP request contains full flag", False)
                    return

    results.check("No single HTTP request contains full flag", True)


def test_no_real_external_infrastructure(results, packets):
    """Test: No real external infrastructure is contacted."""
    # All external IPs should be in RFC 5737 documentation ranges
    for pkt in packets:
        if pkt.haslayer(IP):
            dst = pkt[IP].dst
            # Check for real public IPs (not documentation ranges)
            # Documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
            if dst.startswith("192.168.") or dst.startswith("10.") or dst == "255.255.255.255":
                continue
            if dst.startswith("192.0.2.") or dst.startswith("198.51.100.") or dst.startswith("203.0.113."):
                continue
            # Check multicast
            if dst.startswith("224.") or dst.startswith("239."):
                continue
            results.check(f"No real external IP {dst}", False,
                          detail=f"Found non-documentation external IP: {dst}")
            return

    results.check("No real external infrastructure contacted", True)


def main():
    print("Running functional tests for 'The Wi-Fi Wasn't Mine' challenge\n")
    results = TestResults()

    packets = test_file_exists_and_parsable(results)
    test_all_devices_represented(results, packets)
    test_dhcp_exchanges(results, packets)
    test_dns_traffic(results, packets)
    test_suspicious_device_identifiable(results, packets)
    test_domain_resolves(results, packets)
    test_http_requests_formed(results, packets)
    test_fragment_count(results, packets)
    test_fragments_out_of_order(results, packets)
    test_fragments_reconstruct_flag(results, packets)
    test_no_single_packet_contains_full_flag(results, packets)
    test_no_single_http_request_contains_full_flag(results, packets)
    test_no_real_external_infrastructure(results, packets)

    success = results.summary()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()