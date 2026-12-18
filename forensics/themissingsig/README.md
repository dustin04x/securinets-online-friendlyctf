# The Missing Signature — forensics CTF challenge

Participant-facing artifact: `dist/evidence.dat` — a single corrupted PNG
(only its 8-byte signature is damaged) containing a QR-encoded Vigenère
ciphertext and forensic metadata clues.

## Project layout

```
dist/          Participant-facing evidence (only evidence.dat). Distribute this.
src/           Challenge generator (reproducible).
tests/         Solver + automated verification tests.
writeup/       Private author solution writeup (AUTHOR ONLY — not distributed).
challenge/     Public challenge description.
build/         Pristine original.png (author-side verification only).
```

## Requirements

Python 3 + a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

## Make targets

- `make generate`  — rebuild `build/original.png` and `dist/evidence.dat`
- `make test`      — run the automated test suite
- `make solve`     — run the independent participant-perspective solver
- `make inspect`   -- examine the evidence with file/xxd/exiftool/zbarimg
- `make clean`     — remove generated artifacts

## Generation / verification

```bash
make generate
make test
make solve
```

The solver (`tests/solve.py`) uses **only** `dist/evidence.dat`: it repairs the
PNG signature, validates chunk CRCs, extracts tEXt metadata, derives the
Vigenère keyword from the `Author` field, decodes the QR code with `zbarimg`,
decrypts, and prints the flag.

## Distribution

Upload exactly one file to the CTF platform:

```
dist/evidence.dat
```

Do not distribute `build/original.png`, `src/generate.py`, `writeup/`, or any
file containing the plaintext flag.
