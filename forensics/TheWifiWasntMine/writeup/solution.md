# AUTHOR ONLY — DO NOT DISTRIBUTE

# Solution Writeup: "The Wi-Fi Wasn't Mine"

**Challenge:** The Wi-Fi Wasn't Mine
**Category:** Digital Forensics / Network Forensics
**Difficulty:** Easy–Medium
**Points:** 150
**Author:** dustin04x
**Flag:** `SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}`

---

## Challenge Overview

Participants receive a single PCAPNG file (`dist/incident.pcapng`) containing
a synthetic network capture of a fictional club Wi-Fi network. One device on
the network does not belong — it exfiltrates a flag via fragmented HTTP POST
requests to an external documentation-range IP address.

The intended investigation path:

1. Inspect the PCAP (capinfos, Wireshark, TShark)
2. Identify devices via DHCP and ARP traffic
3. Find the suspicious device by correlating DNS + HTTP behavior
4. Discover the suspicious domain via DNS queries
5. Follow the TCP stream(s) from the suspicious IP
6. Extract numbered JSON fragments from HTTP POST bodies
7. Sort fragments by part number and concatenate to recover the flag

---

## Network Topology

**LAN:** `192.168.50.0/24`
**Gateway / DNS resolver:** `192.168.50.1` (MAC: `aa:bb:cc:dd:ee:ff`)

### Device Inventory (AUTHOR ONLY)

| # | Hostname | IP | MAC | Role |
|---|----------|-----|-----|------|
| 1 | club-admin | 192.168.50.10 | aa:bb:cc:dd:ee:01 | Administrator laptop |
| 2 | android-phone | 192.168.50.20 | aa:bb:cc:dd:ee:02 | Member phone |
| 3 | club-printer | 192.168.50.30 | aa:bb:cc:dd:ee:03 | Club printer |
| 4 | meeting-room-tv | 192.168.50.40 | aa:bb:cc:dd:ee:04 | Meeting room TV |
| 5 | dev-workstation | 192.168.50.50 | aa:bb:cc:dd:ee:05 | Developer laptop |
| 6 | **android-7f3a** | **192.168.50.117** | **02:00:00:7f:3a:01** | **Suspicious device** |

The suspicious device (`android-7f3a`) uses a locally administered MAC address
(`02:00:00:7f:3a:01` — the `02` prefix indicates locally administered).

### External Destinations (RFC 5737 documentation ranges)

| Domain | IP | Purpose |
|--------|-----|---------|
| sync-node.test | 198.51.100.42 | Suspicious C2/exfil endpoint |
| example.com | 198.51.100.10 | Normal web traffic |
| archive.example.org | 192.0.2.50 | Normal web traffic |
| mirror.test-domain.net | 203.0.113.75 | Normal web traffic |

---

## Flag and Fragments

**Flag:** `SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}` (37 characters)

Split into 5 numbered JSON fragments, transmitted in shuffled order:

| Part | Data | Stream | Transmission order |
|------|------|--------|-------------------|
| 1 | `Secur` | 7 | 4th |
| 2 | `inetsISIT` | 5 | 2nd |
| 3 | `COM{w1f` | 8 | 5th |
| 4 | `1_w4s_` | 4 | 1st |
| 5 | `n0t_y0urs}` | 6 | 3rd |

Each POST body:
```json
{"part":N,"total":5,"data":"..."}
```

Sorted concatenation: `Secur` + `inetsISIT` + `COM{w1f` + `1_w4s_` + `n0t_y0urs}` =
`SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}`

No single packet or HTTP request contains the full flag.

---

## Investigation Path (Participant Perspective)

### Step 1: Basic PCAP inspection

```bash
capinfos dist/incident.pcapng
# Shows: 161 packets, Ethernet, ~160 seconds capture
```

### Step 2: Identify devices via DHCP and ARP

```bash
# See all DHCP exchanges
tshark -r dist/incident.pcapng -Y "udp.port == 67 || udp.port == 68"

# See ARP traffic to map IPs to MACs
tshark -r dist/incident.pcapng -Y "arp"
```

Expected: Six devices receive DHCP leases from 192.168.50.1.

### Step 3: Investigate DNS queries

```bash
tshark -r dist/incident.pcapng -Y "dns"
```

Look for the unusual domain. Most queries are for normal domains
(example.com, github.com, etc.). One device queries `sync-node.test`
which resolves to `198.51.100.42`.

### Step 4: Identify the suspicious device

```bash
# Find who queried sync-node.test
tshark -r dist/incident.pcapng -Y "dns.qry.name == sync-node.test"

# Correlate with IP -> MAC via ARP or Ethernet
tshark -r dist/incident.pcapng -Y "ip.addr == 192.168.50.117"
```

The device `192.168.50.117` (MAC `02:00:00:7f:3a:01`) is the only one
querying `sync-node.test`. Its hostname from DHCP is `android-7f3a`.

### Step 5: Investigate HTTP traffic from suspicious IP

```bash
tshark -r dist/incident.pcapng -Y "http.request and ip.addr == 192.168.50.117"
```

This reveals 5 POST requests to `sync-node.test/api/v1/telemetry`, each
on a different TCP stream (streams 4-8).

### Step 6: Follow TCP streams and extract fragments

```bash
# Example: follow stream 4
tshark -r dist/incident.pcapng -q -z follow,tcp,ascii,4
```

Each stream shows one POST request with a JSON body containing `part`,
`total`, and `data` fields. Extract all 5 fragments.

### Step 7: Sort and concatenate

Sort by `part` number (1→5) and concatenate the `data` fields:

```
part=1: "Secur"
part=2: "inetsISIT"
part=3: "COM{w1f"
part=4: "1_w4s_"
part=5: "n0t_y0urs}"
```

Result: `SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}`

---

## Key Commands for Participants

```bash
# File info
capinfos dist/incident.pcapng

# DHCP
tshark -r dist/incident.pcapng -Y "udp.port == 67 || udp.port == 68"

# ARP
tshark -r dist/incident.pcapng -Y "arp"

# DNS
tshark -r dist/incident.pcapng -Y "dns"

# HTTP requests with stream IDs
tshark -r dist/incident.pcapng -Y "http.request" \
  -T fields -e tcp.stream -e ip.src -e http.host -e http.request.uri

# Traffic from suspicious IP (after discovery)
tshark -r dist/incident.pcapng -Y "ip.addr == 192.168.50.117"

# Follow a TCP stream
tshark -r dist/incident.pcapng -q -z follow,tcp,ascii,STREAM_INDEX
```

---

## Generation Details

- Generator: `src/generate.py` (deterministic, seed=42)
- Fixed timestamps: base 2026-01-15 09:00:00 UTC
- 161 packets, ~19.8 KB, 160-second capture
- SHA-256 recorded in `build/generation-report.txt`