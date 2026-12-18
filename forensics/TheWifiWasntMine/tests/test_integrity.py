#!/usr/bin/env python3
"""
PCAP integrity and consistency tests for "The Wi-Fi Wasn't Mine" CTF challenge.

Verifies PCAPNG structure, timestamp coherence, packet validity, MAC/IP
relationships, TCP handshake coherence, sequence/ack correctness,
HTTP Content-Length validity, DNS consistency, and absence of flag leaks.
"""

import os
import sys
import struct

from scapy.all import rdpcap, IP, DNS, TCP, Raw, Ether, ARP, UDP

PCAP_PATH = os.path.join(os.path.dirname(__file__), "..", "dist", "incident.pcapng")
EXPECTED_FLAG = "SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}"
SUSPICIOUS_IP = "192.168.50.117"
SUSPICIOUS_DEST_IP = "198.51.100.42"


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
        print(f"Integrity: {self.passed}/{total} passed, {self.failed} failed")
        if self.errors:
            print("\nFailures:")
            for e in self.errors:
                print(f"  - {e}")
        return self.failed == 0


def test_pcap_structure(results):
    """Test: PCAP structure is valid and readable."""
    try:
        from scapy.all import rdpcap
        packets = rdpcap(PCAP_PATH)
        results.check("PCAP can be read by Scapy", len(packets) > 0)
        results.check("Packet count reasonable", 50 <= len(packets) <= 10000)
        return packets
    except Exception as e:
        results.check("PCAP can be read by Scapy", False, detail=str(e))
        return []


def test_timestamps_coherent(results, packets):
    """Test: Timestamps are monotonically increasing and coherent."""
    if len(packets) < 2:
        results.check("Timestamps coherent", False, detail="Not enough packets")
        return

    prev_time = packets[0].time
    monotonic = True
    for i in range(1, len(packets)):
        if packets[i].time < prev_time:
            monotonic = False
            break
        prev_time = packets[i].time

    results.check("Timestamps monotonically increasing", monotonic)

    duration = packets[-1].time - packets[0].time
    results.check("Capture duration > 0", duration > 0)
    results.check("Capture duration < 1 hour", duration < 3600)


def test_packet_lengths_valid(results, packets):
    """Test: Packet lengths are valid and consistent."""
    for i, pkt in enumerate(packets):
        pkt_bytes = bytes(pkt)
        results.check(f"Packet {i} has valid length", len(pkt_bytes) > 0)
        if len(pkt_bytes) == 0:
            break


def test_mac_ip_consistency(results, packets):
    """Test: MAC/IP relationships remain consistent."""
    # Each IP should be associated with a consistent MAC
    ip_to_mac = {}
    conflicts = 0

    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(Ether):
            ip = pkt[IP].src
            mac = pkt[Ether].src
            if ip == "0.0.0.0":  # DHCP Discover/Request use 0.0.0.0
                continue
            if ip in ip_to_mac:
                if ip_to_mac[ip] != mac:
                    conflicts += 1
            else:
                ip_to_mac[ip] = mac

    results.check("No MAC/IP conflicts", conflicts == 0,
                  detail=f"{conflicts} conflicts found")

    # Suspicious device must have consistent MAC
    suspicious_macs = set()
    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(Ether):
            if pkt[IP].src == SUSPICIOUS_IP:
                suspicious_macs.add(pkt[Ether].src)

    results.check("Suspicious device has consistent MAC", len(suspicious_macs) == 1)


def test_tcp_handshakes_coherent(results, packets):
    """Test: TCP handshakes are coherent (SYN, SYN/ACK, ACK sequences)."""
    # Group packets by TCP stream
    from collections import defaultdict
    streams = defaultdict(list)

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            tcp = pkt[TCP]
            stream_id = (pkt[IP].src, tcp.sport, pkt[IP].dst, tcp.dport)
            streams[stream_id].append(pkt)

    complete_handshakes = 0
    total_connections = 0

    # Identify unique connections by looking at SYN packets
    syn_connections = set()
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            tcp = pkt[TCP]
            if tcp.flags & 0x02 and not (tcp.flags & 0x10):  # SYN only
                syn_connections.add((pkt[IP].src, tcp.sport, pkt[IP].dst, tcp.dport))

    total_connections = len(syn_connections)

    # For each SYN, check if there's a SYN/ACK and ACK
    for src_ip, src_port, dst_ip, dst_port in syn_connections:
        has_syn_ack = False
        has_ack = False
        for pkt in packets:
            if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
                continue
            tcp = pkt[TCP]
            ip = pkt[IP]
            if ip.src == dst_ip and tcp.sport == dst_port and ip.dst == src_ip and tcp.dport == src_port:
                if tcp.flags & 0x02 and tcp.flags & 0x10:  # SYN/ACK
                    has_syn_ack = True
                if tcp.flags & 0x10 and not (tcp.flags & 0x02):  # ACK only
                    if has_syn_ack:
                        has_ack = True

        if has_syn_ack and has_ack:
            complete_handshakes += 1

    results.check("All TCP connections have complete handshakes",
                  complete_handshakes == total_connections,
                  detail=f"{complete_handshakes}/{total_connections} complete")


def test_tcp_sequence_ack_validity(results, packets):
    """Test: TCP sequence and acknowledgment numbers are valid."""
    # Track sequence/ack for each stream
    from collections import defaultdict
    stream_state = defaultdict(lambda: {"client_seq": None, "client_ack": None,
                                          "server_seq": None, "server_ack": None})

    issues = 0
    checked = 0

    for pkt in packets:
        if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
            continue
        tcp = pkt[TCP]
        ip = pkt[IP]

        # Determine stream key
        stream_key = (ip.src, tcp.sport, ip.dst, tcp.dport)

        # For data-carrying packets, verify acknowledgment numbers
        if tcp.flags & 0x10:  # ACK flag set
            checked += 1
            # We can't fully validate without knowing the other side's sequence,
            # but we can check that ack numbers are reasonable (non-zero for established connections)
            if tcp.ack == 0 and not (tcp.flags & 0x02):  # Not SYN, but ack=0
                issues += 1

    results.check("TCP ACK numbers valid", issues == 0,
                  detail=f"{issues} invalid ACKs out of {checked} checked")


def test_http_content_length(results, packets):
    """Test: HTTP Content-Length values match body lengths."""
    mismatches = 0
    checked = 0

    for pkt in packets:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt.haslayer(IP)):
            continue
        payload = bytes(pkt[TCP].payload)
        if b"HTTP" not in payload[:100] and b"POST" not in payload[:20] and b"GET" not in payload[:20]:
            continue

        header_end = payload.find(b"\r\n\r\n")
        if header_end == -1:
            continue

        headers = payload[:header_end].decode(errors="replace")
        body = payload[header_end + 4:]

        cl = None
        for line in headers.split("\r\n"):
            if line.lower().startswith("content-length:"):
                try:
                    cl = int(line.split(":", 1)[1].strip())
                except (ValueError, IndexError):
                    pass
                break

        if cl is not None:
            checked += 1
            if cl != len(body):
                mismatches += 1

    results.check("HTTP Content-Length matches body length", mismatches == 0,
                  detail=f"{mismatches} mismatches out of {checked} checked")


def test_http_dissector_recognizes_post(results, packets):
    """Test: HTTP dissector recognizes suspicious POST requests."""
    # This test verifies that the HTTP requests are properly structured
    # so that Wireshark/TShark can dissect them
    post_count = 0
    for pkt in packets:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt.haslayer(IP)):
            continue
        if pkt[IP].src != SUSPICIOUS_IP or pkt[IP].dst != SUSPICIOUS_DEST_IP:
            continue
        payload = bytes(pkt[TCP].payload)
        if b"POST /api/v1/telemetry" in payload:
            post_count += 1

            # Verify HTTP structure
            header_end = payload.find(b"\r\n\r\n")
            if header_end == -1:
                results.check("POST request has valid HTTP structure", False,
                              detail=f"Missing header/body separator")
                return

            headers = payload[:header_end].decode(errors="replace")
            has_host = "Host: sync-node.test" in headers
            has_content_type = "Content-Type: application/json" in headers
            has_content_length = "Content-Length:" in headers
            has_method = "POST /api/v1/telemetry HTTP/1.1" in headers

            if not (has_host and has_content_type and has_content_length and has_method):
                results.check("POST request has all required HTTP headers", False,
                              detail=f"host={has_host}, ct={has_content_type}, cl={has_content_length}, method={has_method}")
                return

    results.check("Suspicious POST requests properly formed", post_count == 5,
                  detail=f"Found {post_count} POST requests")


def test_dns_queries_answers_match(results, packets):
    """Test: DNS queries and answers match."""
    # Collect query IDs and their domains
    query_map = {}  # dns_id -> (src_ip, domain)
    answer_map = {}  # dns_id -> answer_ip

    for pkt in packets:
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qr == 0:  # Query
                for qd in dns.qd:
                    domain = qd.qname.decode().rstrip('.')
                    query_map[dns.id] = (pkt[IP].src, domain)
            elif dns.qr == 1:  # Response
                for qd in dns.qd:
                    domain = qd.qname.decode().rstrip('.')
                    for an in dns.an:
                        if an.type == 1:
                            answer_map[dns.id] = (pkt[IP].dst, str(an.rdata), domain)

    mismatches = 0
    matched = 0
    for dns_id, (src_ip, domain) in query_map.items():
        if dns_id in answer_map:
            resp_ip, answer, resp_domain = answer_map[dns_id]
            if resp_domain == domain:
                matched += 1
            else:
                mismatches += 1

    results.check("DNS queries matched with responses", matched > 0)
    results.check("No DNS query/answer domain mismatches", mismatches == 0)


def test_no_full_flag_leak(results, packets):
    """Test: No accidental full flag leaks exist in any packet."""
    flag_bytes = EXPECTED_FLAG.encode()

    for i, pkt in enumerate(packets):
        pkt_bytes = bytes(pkt)
        if flag_bytes in pkt_bytes:
            results.check("No full flag in any packet", False,
                          detail=f"Full flag found in packet {i}")
            return

    results.check("No full flag in any packet", True)


def test_no_real_external_infrastructure(results, packets):
    """Test: No real external infrastructure is contacted or required."""
    for pkt in packets:
        if pkt.haslayer(IP):
            dst = pkt[IP].dst
            src = pkt[IP].src

            # Allow LAN IPs
            if src.startswith("192.168.") or dst.startswith("192.168."):
                continue
            # Allow broadcast
            if dst == "255.255.255.255" or src == "0.0.0.0":
                continue
            # Allow documentation ranges
            if (dst.startswith("192.0.2.") or dst.startswith("198.51.100.") or
                dst.startswith("203.0.113.")):
                continue
            if (src.startswith("192.0.2.") or src.startswith("198.51.100.") or
                src.startswith("203.0.113.")):
                continue
            # Allow multicast
            if dst.startswith("224.") or dst.startswith("239."):
                continue

            results.check(f"No non-documentation external IP: {dst}", False,
                          detail=f"Found IP: {dst}")
            return

    results.check("No real external infrastructure referenced", True)


def test_no_contradictory_evidence(results, packets):
    """Test: No misleading or contradictory evidence in the capture."""
    # The suspicious device should have exactly one IP-MAC association
    suspicious_entries = []
    for pkt in packets:
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            if arp.psrc == SUSPICIOUS_IP:
                suspicious_entries.append(("arp", arp.hwsrc))
        if pkt.haslayer(IP) and pkt.haslayer(Ether):
            if pkt[IP].src == SUSPICIOUS_IP:
                suspicious_entries.append(("eth", pkt[Ether].src))

    macs = set(mac for _, mac in suspicious_entries)
    results.check("Suspicious device has one consistent MAC", len(macs) == 1,
                  detail=f"MACs seen: {macs}")

    # DNS resolution should be consistent
    dns_answers = set()
    for pkt in packets:
        if pkt.haslayer(DNS) and pkt[DNS].qr == 1:
            dns = pkt[DNS]
            for qd in dns.qd:
                if qd.qname.decode().rstrip('.') == "sync-node.test":
                    for an in dns.an:
                        if an.type == 1:
                            dns_answers.add(str(an.rdata))

    results.check("DNS resolution consistent for sync-node.test",
                  dns_answers == {SUSPICIOUS_DEST_IP},
                  detail=f"Answers: {dns_answers}")


def main():
    print("Running integrity tests for 'The Wi-Fi Wasn't Mine' challenge\n")
    results = TestResults()

    packets = test_pcap_structure(results)
    if not packets:
        results.summary()
        sys.exit(1)

    test_timestamps_coherent(results, packets)
    test_packet_lengths_valid(results, packets)
    test_mac_ip_consistency(results, packets)
    test_tcp_handshakes_coherent(results, packets)
    test_tcp_sequence_ack_validity(results, packets)
    test_http_content_length(results, packets)
    test_http_dissector_recognizes_post(results, packets)
    test_dns_queries_answers_match(results, packets)
    test_no_full_flag_leak(results, packets)
    test_no_real_external_infrastructure(results, packets)
    test_no_contradictory_evidence(results, packets)

    success = results.summary()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()