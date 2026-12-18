# The Wi-Fi Wasn't Mine — Network Forensics CTF Challenge

A beginner-to-intermediate network forensics challenge for Securinets ISITCOM.
Participants analyze a single PCAPNG capture to identify a suspicious device
on a club Wi-Fi network and recover an exfiltrated flag.

**Category:** Digital Forensics / Network Forensics  
**Difficulty:** Easy–Medium  
**Points:** 150  
**Author:** dustin04x  
**Flag format:** `SecurinetsISITCOM{...}`

---

## Project Structure

```
.
├── dist/              # Participant-facing artifact (only incident.pcapng)
├── src/               # PCAP generator source
├── tests/             # Automated tests and independent solver
├── writeup/           # AUTHOR ONLY — private solution writeup
├── challenge/         # Public challenge description
├── build/             # Generation report
├── .venv/             # Python virtual environment (not distributed)
├── Makefile           # Build and test targets
├── requirements.txt   # Python dependencies
└── .gitignore         # Git ignore rules
```

**Only `dist/incident.pcapng` should be distributed to participants.**

---

## Dependencies

- Python 3.8+
- Scapy 2.8+

All Python dependencies are listed in `requirements.txt`.

Use a virtual environment. Never modify the system Python installation.

---

## Setup

```bash
# Create virtual environment
python3 -m venv .venv

# Activate it
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

---

## Makefile Targets

| Target | Description |
|--------|-------------|
| `make generate` | Generate the PCAPNG artifact |
| `make test` | Run all automated tests |
| `make solve` | Run the independent solver |
| `make inspect` | Inspect the PCAP with capinfos/tshark |
| `make clean` | Remove generated artifacts |

---

## Generating the PCAP

```bash
make generate
```

This runs `src/generate.py` and writes `dist/incident.pcapng`.
The generator is deterministic (fixed seed, fixed timestamps) so the output
can be regenerated reliably.

---

## Running Tests

```bash
make test
```

Runs both `tests/test_challenge.py` (functional) and
`tests/test_integrity.py` (PCAP integrity).

---

## Solving the Challenge (Independent Verification)

```bash
make solve
```

Runs `tests/solve.py`, which reads ONLY `dist/incident.pcapng` and
independently reconstructs the flag.

---

## Manual Investigation (Participant Workflow)

```bash
# Inspect the capture
capinfos dist/incident.pcapng

# Find DHCP devices
tshark -r dist/incident.pcapng -Y "udp.port == 67 || udp.port == 68"

# Find ARP mappings
tshark -r dist/incident.pcapng -Y "arp"

# Find unusual DNS queries
tshark -r dist/incident.pcapng -Y "dns"

# Find HTTP requests
tshark -r dist/incident.pcapng -Y "http.request" \
  -T fields -e tcp.stream -e ip.src -e http.host -e http.request.uri

# Follow a suspicious TCP stream
tshark -r dist/incident.pcapng -q -z follow,tcp,ascii,STREAM_INDEX
```

---

## What to Distribute

Only this file:

```
dist/incident.pcapng
```

Do NOT distribute:
- `src/generate.py` (generator)
- `tests/` (tests and solver)
- `writeup/` (private solution)
- `build/` (generation report)
- `.venv/` (virtual environment)
- Any file containing the plaintext flag

---

## License

Internal CTF challenge for Securinets ISITCOM.