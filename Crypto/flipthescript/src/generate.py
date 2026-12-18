#!/usr/bin/env python3
"""Prime Time challenge generator — RSA shared-prime vulnerability.

Generates two RSA public moduli that accidentally share a prime factor:

    n1 = p * q1   (Key A — used to encrypt the flag)
    n2 = p * q2   (Key B)

Participants recover the shared prime via gcd(n1, n2), reconstruct the
private key for Key A, and decrypt the ciphertext.

Outputs:
- dist/public_keys.txt   (participant-facing)
- dist/ciphertext.txt    (participant-facing)
- build/generation-report.txt  (author-side, no secrets/flag)
- build/private_metadata.json  (author-side, contains primes — never distribute)
"""

import hashlib
import json
import math
import os
import sys
from pathlib import Path

from Crypto.Util.number import getPrime, inverse, bytes_to_long, long_to_bytes

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parents[1]
DIST_DIR = ROOT / "dist"
BUILD_DIR = ROOT / "build"
PUBLIC_KEYS_FILE = DIST_DIR / "public_keys.txt"
CIPHERTEXT_FILE = DIST_DIR / "ciphertext.txt"
REPORT_FILE = BUILD_DIR / "generation-report.txt"
METADATA_FILE = BUILD_DIR / "private_metadata.json"

PRIME_BITS = 512
E = 65537
FLAG = "SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}"

assert len(FLAG.encode()) * 8 < PRIME_BITS * 2, "Flag must be smaller than modulus"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def generate_keys():
    """Generate three distinct 512-bit primes and build the two moduli."""
    while True:
        p = getPrime(PRIME_BITS)
        q1 = getPrime(PRIME_BITS)
        q2 = getPrime(PRIME_BITS)

        # All three primes must be distinct
        if len({p, q1, q2}) != 3:
            continue

        n1 = p * q1
        n2 = p * q2

        if n1 == n2:
            continue

        phi1 = (p - 1) * (q1 - 1)
        phi2 = (p - 1) * (q2 - 1)

        if math.gcd(E, phi1) != 1 or math.gcd(E, phi2) != 1:
            continue

        # Both moduli ~1024 bits
        if n1.bit_length() not in (1024, 1025) or n2.bit_length() not in (1024, 1025):
            continue

        # Verify shared-prime relationship
        g = math.gcd(n1, n2)
        if g != p:
            continue

        # Verify inverse exists
        try:
            d1 = inverse(E, phi1)
        except ValueError:
            continue

        # Verify roundtrip
        m = bytes_to_long(FLAG.encode())
        assert m < n1, "Flag integer must be smaller than modulus"
        c = pow(m, E, n1)
        m2 = pow(c, d1, n1)
        if m2 != m:
            continue

        return {
            "p": p,
            "q1": q1,
            "q2": q2,
            "n1": n1,
            "n2": n2,
            "e": E,
            "phi1": phi1,
            "phi2": phi2,
            "d1": d1,
            "c": c,
            "m": m,
        }


def write_public_keys(data):
    content = (
        "Key A\n"
        f"n = {data['n1']:x}\n"
        f"e = {data['e']}\n"
        "\n"
        "Key B\n"
        f"n = {data['n2']:x}\n"
        f"e = {data['e']}\n"
    )
    PUBLIC_KEYS_FILE.write_text(content)


def write_ciphertext(data):
    content = (
        "Ciphertext:\n"
        f"{data['c']:x}\n"
        "\n"
        "Encrypted with:\n"
        "Key A\n"
    )
    CIPHERTEXT_FILE.write_text(content)


def write_report(data):
    lines = [
        "Prime Time — Generation Report",
        "================================",
        "",
        f"Prime bit length: {PRIME_BITS} bits",
        f"Modulus n1 bit length: {data['n1'].bit_length()} bits",
        f"Modulus n2 bit length: {data['n2'].bit_length()} bits",
        f"Public exponent e: {data['e']}",
        "",
        "Participant artifacts:",
        f"  dist/public_keys.txt  SHA-256: {sha256_file(PUBLIC_KEYS_FILE)}",
        f"  dist/ciphertext.txt   SHA-256: {sha256_file(CIPHERTEXT_FILE)}",
        "",
        "Validation results:",
        f"  Shared prime relationship verified: gcd(n1, n2) == p",
        f"  RSA roundtrip verified: decrypt(encrypt(flag)) == flag",
        f"  Flag integer < n1: {data['m'] < data['n1']}",
    ]
    REPORT_FILE.write_text("\n".join(lines) + "\n")


def write_metadata(data):
    """Author-side private metadata — NEVER distribute."""
    meta = {
        "p": data["p"],
        "q1": data["q1"],
        "q2": data["q2"],
        "n1": data["n1"],
        "n2": data["n2"],
        "e": data["e"],
        "d1": data["d1"],
        "flag": FLAG,
    }
    METADATA_FILE.write_text(json.dumps(meta, indent=2))
    os.chmod(METADATA_FILE, 0o600)


def main():
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    data = generate_keys()

    write_public_keys(data)
    write_ciphertext(data)
    write_report(data)
    write_metadata(data)

    print(f"[+] n1 ({data['n1'].bit_length()} bits): {data['n1']:x}")
    print(f"[+] n2 ({data['n2'].bit_length()} bits): {data['n2']:x}")
    print(f"[+] e = {data['e']}")
    print(f"[+] Ciphertext (Key A): {data['c']:x}")
    print(f"[+] Public keys -> {PUBLIC_KEYS_FILE}")
    print(f"[+] Ciphertext -> {CIPHERTEXT_FILE}")
    print(f"[+] Report -> {REPORT_FILE}")
    print(f"[+] Private metadata -> {METADATA_FILE} (do not distribute)")


if __name__ == "__main__":
    main()