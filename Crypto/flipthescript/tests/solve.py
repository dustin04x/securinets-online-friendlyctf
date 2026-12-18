#!/usr/bin/env python3
"""Prime Time — Independent participant solver.

Solves the challenge using ONLY:
- dist/public_keys.txt
- dist/ciphertext.txt

No access to the generator, private primes, private key, or stored flag.

Attack: the two RSA moduli share a prime factor, so gcd(n1, n2) recovers it.
"""

import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_KEYS_FILE = ROOT / "dist" / "public_keys.txt"
CIPHERTEXT_FILE = ROOT / "dist" / "ciphertext.txt"


def parse_int(text: str) -> int:
    return int(text.strip(), 16)


def parse_public_keys(path: Path):
    text = path.read_text()
    keys = {}
    current = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Key "):
            current = line
            keys[current] = {}
        elif line.startswith("n =") and current:
            keys[current]["n"] = parse_int(line.split("=", 1)[1])
        elif line.startswith("e =") and current:
            keys[current]["e"] = int(line.split("=", 1)[1].strip())
    return keys


def parse_ciphertext(path: Path):
    text = path.read_text()
    c_hex = None
    for line in text.splitlines():
        line = line.strip()
        if line and all(ch in "0123456789abcdefABCDEF" for ch in line) and len(line) > 10:
            c_hex = line
    if c_hex is None:
        raise ValueError("Could not parse ciphertext")
    return int(c_hex, 16)


def main():
    # Parse participant-facing evidence
    keys = parse_public_keys(PUBLIC_KEYS_FILE)
    c = parse_ciphertext(CIPHERTEXT_FILE)

    # Identify Key A and Key B
    key_a = None
    key_b = None
    for name, k in keys.items():
        if name == "Key A":
            key_a = k
        elif name == "Key B":
            key_b = k

    if key_a is None or key_b is None:
        print("[-] Could not find Key A and Key B", file=sys.stderr)
        sys.exit(1)

    n1 = key_a["n"]
    n2 = key_b["n"]
    e = key_a["e"]

    assert key_b["e"] == e, "Public exponents must match"

    print(f"[+] Key A modulus n1: {hex(n1)}")
    print(f"[+] Key B modulus n2: {hex(n2)}")
    print(f"[+] Public exponent e: {e}")
    print(f"[+] Ciphertext c: {hex(c)}")

    # --- The attack: shared prime ---
    p = math.gcd(n1, n2)
    print(f"[+] gcd(n1, n2) = {hex(p)}")

    if p <= 1 or p >= n1 or p >= n2:
        print("[-] gcd is trivial — no shared prime found", file=sys.stderr)
        sys.exit(1)

    # Factor n1
    q1 = n1 // p
    assert p * q1 == n1, "Factorization of n1 failed"

    # Totient and private exponent
    phi = (p - 1) * (q1 - 1)
    d = pow(e, -1, phi)

    # Decrypt
    m = pow(c, d, n1)
    flag = m.to_bytes((m.bit_length() + 7) // 8, "big").decode()

    print(f"[+] Recovered prime p: {hex(p)}")
    print(f"[+] Recovered prime q1: {hex(q1)}")
    print(f"[+] Private exponent d: {hex(d)}")
    print(f"[+] Decrypted flag: {flag}")


if __name__ == "__main__":
    main()