#!/usr/bin/env python3
"""Prime Time — README.

Setup, generation, testing, solving, and distribution instructions.
"""

content = """# Prime Time — CTF Challenge

**Category:** Cryptography  
**Difficulty:** Easy–Medium  
**Points:** 150  
**Author:** dustin04x  

---

## Overview

Two RSA public keys accidentally share a prime factor. Participants recover the
shared prime via `gcd(n1, n2)`, reconstruct the private key, and decrypt the
ciphertext to obtain the flag.

The challenge is entirely offline — no server, no Docker, no network.

---

## Project Structure

```
.
├── dist/                  # Participant-facing files
│   ├── public_keys.txt    # Two RSA public keys (shared prime)
│   └── ciphertext.txt     # Flag encrypted under Key A
├── src/
│   └── generate.py        # Challenge generator (author-side)
├── tests/
│   ├── solve.py           # Independent participant solver
│   ├── test_crypto.py     # RSA mathematics tests
│   └── test_integrity.py  # Leakage and integrity tests
├── writeup/
│   └── solution.md        # Private author writeup (do not distribute)
├── challenge/
│   └── description.md     # Public challenge description
├── build/
│   ├── generation-report.txt   # Author-side report (no secrets)
│   └── private_metadata.json   # Private generation metadata (never distribute)
├── requirements.txt       # Python dependencies
├── Makefile               # Build/test commands
└── README.md
```

---

## Dependencies

Install in a Python virtual environment (do not use sudo / system Python):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt`: `pycryptodome`

---

## Setup & Generation

```bash
make setup        # Create virtual environment and install dependencies
make generate     # Generate RSA keys, ciphertext, and participant files
```

`make generate` produces:

- `dist/public_keys.txt` — given to participants
- `dist/ciphertext.txt`  — given to participants
- `build/generation-report.txt` — author-side (no secrets/flag)
- `build/private_metadata.json` — author-side PRIVATE (never distribute)

---

## Testing

```bash
make test
```

Runs `tests/test_crypto.py` and `tests/test_integrity.py`.

---

## Solving (Participant Perspective)

```bash
make solve
```

Runs `tests/solve.py` against `dist/public_keys.txt` and `dist/ciphertext.txt`
only — recovers the flag via the shared-prime GCD attack.

---

## Distribution

Participants receive ONLY:

- `dist/public_keys.txt`
- `dist/ciphertext.txt`

Keep private:

- `build/private_metadata.json` (primes, private exponent, flag)
- `src/generate.py`
- `tests/`
- `writeup/`
- `challenge/description.md` (public description is fine to share, but the
  solve/writeup must stay private)

The flag must never appear in `dist/`.

---

## Makefile Targets

- `setup`  — create venv and install dependencies
- `generate` — generate challenge artifacts
- `test` — run automated tests
- `solve` — run independent solver
- `inspect` — view participant-facing files
- `clean` — remove generated artifacts (keeps source)
"""
print(content)