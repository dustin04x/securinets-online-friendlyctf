# Solution: The Wi-Fi Wasn't Mine (Forensics)

**Challenge:** TheWifiWasntMine  
**Category:** Digital Forensics / Network Forensics  
**Difficulty:** Easy–Medium  
**Points:** 150  
**Flag:** `SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}`

---

## What this challenge is about

You received a packet capture (`dist/incident.pcapng`) of a club Wi-Fi network.
One device on the network does not belong — it exfiltrates a flag in small
pieces (fragments) sent to an external IP address over HTTP POST requests.

Your job: find the suspicious device, follow its traffic, extract the
fragments, and reassemble the flag.

---

## What you received (in `dist/`)

- `incident.pcapng` — a network packet capture.

---

## Prerequisites

- `tshark` (from Wireshark) — command-line packet analyzer
- `capinfos` (from Wireshark) — capture file info

---

## Step-by-step solve

### Step 1 — Get basic info about the capture

```bash
capinfos dist/incident.pcapng
```

This shows how many packets, the capture duration, and the file type.

### Step 2 — Identify all devices (DHCP + ARP)

DHCP tells you which devices joined the network and their IP addresses. ARP
maps IP addresses to MAC addresses.

```bash
# See DHCP exchanges (who got which IP)
tshark -r dist/incident.pcapng -Y "udp.port == 67 || udp.port == 68"

# See ARP traffic (IP <-> MAC mapping)
tshark -r dist/incident.pcapng -Y "arp"
```

You will see several devices. One of them is suspicious — note its IP address.

### Step 3 — Look at DNS queries

```bash
tshark -r dist/incident.pcapng -Y "dns"
```

Look for an unusual domain name. Most traffic will be normal (example.com,
etc.), but one device queries `sync-node.test`, which resolves to
`198.51.100.42`.

### Step 4 — Find the suspicious device

```bash
# Who queried sync-node.test?
tshark -r dist/incident.pcapng -Y "dns.qry.name == sync-node.test"

# All traffic from that device
tshark -r dist/incident.pcapng -Y "ip.addr == 192.168.50.117"
```

The device `192.168.50.117` (MAC `02:00:00:7f:3a:01`, hostname `android-7f3a`)
is the only one querying `sync-node.test`. Its MAC address starts with `02`,
which indicates a locally administered (spoofed/randomized) address — another
sign it does not belong.

### Step 5 — Look at HTTP traffic from the suspicious device

```bash
tshark -r dist/incident.pcapng -Y "http.request and ip.addr == 192.168.50.117" \
  -T fields -e tcp.stream -e ip.src -e http.host -e http.request.uri
```

You will see 5 POST requests to `sync-node.test/api/v1/telemetry`, each on a
different TCP stream (streams 4 through 8).

### Step 6 — Follow each TCP stream and extract fragments

```bash
tshark -r dist/incident.pcapng -q -z follow,tcp,ascii,STREAM_INDEX
```

Run this for each stream (4, 5, 6, 7, 8). Each stream contains one POST body
with JSON like:

```json
{"part":1,"total":5,"data":"Secur"}
```

Extract the `part` and `data` fields from all 5 streams.

### Step 7 — Sort and concatenate

Sort the fragments by `part` number (1 → 5) and join the `data` fields:

| Part | Data |
|------|------|
| 1 | `Secur` |
| 2 | `inetsISIT` |
| 3 | `COM{w1f` |
| 4 | `1_w4s_` |
| 5 | `n0t_y0urs}` |

Concatenated:

```
SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}
```

---

## Final flag

`SecurinetsISITCOM{w1f1_w4s_n0t_y0urs}`
