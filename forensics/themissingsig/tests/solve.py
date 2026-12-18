#!/usr/bin/env python3
"""Independent player-perspective solver for "The Missing Signature".

Uses ONLY dist/evidence.dat — never the generator, original PNG, plaintext flag,
or stored key. Mirrors what a CTF participant would do:

  1. Identify the corrupted file from its hex structure.
  2. Restore the PNG signature.
  3. Validate the repaired PNG chunk structure / CRCs.
  4. Extract forensic metadata chunks.
  5. Derive the Vigenère keyword from the Author metadata.
  6. Decode the QR code (via zbarimg) to recover the ciphertext.
  7. Decrypt the ciphertext and print the flag.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "dist" / "evidence.dat"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def load_evidence() -> bytes:
    if not EVIDENCE.exists():
        sys.exit(f"evidence not found: {EVIDENCE}")
    return EVIDENCE.read_bytes()


def repair_signature(data: bytes) -> bytes:
    """Replace the damaged first 8 bytes with the real PNG signature."""
    repaired = bytearray(data)
    repaired[:8] = PNG_SIGNATURE
    return bytes(repaired)


def validate_png(data: bytes) -> None:
    assert data[:8] == PNG_SIGNATURE, "repaired file is not a PNG"
    pos = 8
    chunks = []
    while pos < len(data):
        if pos + 8 > len(data):
            raise AssertionError(f"truncated chunk header at {pos}")
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        ctype = data[pos + 4 : pos + 8]
        if pos + 8 + length + 4 > len(data):
            raise AssertionError(f"truncated chunk data at {pos}")
        cdata = data[pos + 8 : pos + 8 + length]
        (crc,) = struct.unpack(">I", data[pos + 8 + length : pos + 8 + length + 4])
        calc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        assert calc == crc, f"CRC mismatch in chunk {ctype!r}"
        chunks.append(ctype)
        pos += 12 + length
        if ctype == b"IEND":
            break
    assert b"IHDR" in chunks, "IHDR chunk missing"
    assert b"IEND" in chunks, "IEND chunk missing"


def extract_text_metadata(data: bytes) -> dict[str, str]:
    """Parse tEXt chunks manually (no external libs required)."""
    meta: dict[str, str] = {}
    pos = 8
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        ctype = data[pos + 4 : pos + 8]
        cdata = data[pos + 8 : pos + 8 + length]
        if ctype == b"tEXt":
            keyword, _, text = cdata.partition(b"\x00")
            meta[keyword.decode("latin-1")] = text.decode("utf-8", "replace")
        pos += 12 + length
        if ctype == b"IEND":
            break
    return meta


def derive_key(metadata: dict[str, str]) -> str:
    author = metadata.get("Author", "")
    key = "".join(c for c in author if c.isalpha()).upper()
    if not key:
        raise AssertionError("could not derive key from Author metadata")
    return key


def decode_qr(image_path: Path) -> str:
    zbar = shutil.which("zbarimg")
    if not zbar:
        sys.exit("zbarimg not found; install zbar to decode the QR code")
    result = subprocess.run(
        [zbar, "--quiet", "--raw", str(image_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    key = "".join(c for c in key if c.isalpha()).upper()
    out: list[str] = []
    ki = 0
    for ch in ciphertext:
        if ch.isalpha():
            shift = ord(key[ki % len(key)]) - ord("A")
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base - shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def main() -> None:
    data = load_evidence()

    # Stage 1: identify corruption from the raw hex structure.
    if data[:8] == PNG_SIGNATURE:
        sys.exit("evidence already has a valid PNG signature")
    print(f"[1] Evidence signature: {data[:8].hex(' ')} (corrupted, not a PNG)")

    # Stage 2: repair.
    repaired = repair_signature(data)
    validate_png(repaired)
    repaired_path = ROOT / "repaired.png"
    repaired_path.write_bytes(repaired)
    print(f"[2] Repaired PNG written: {repaired_path} ({len(repaired)} bytes)")

    # Stage 3: metadata investigation.
    metadata = extract_text_metadata(repaired)
    print("[3] Metadata extracted:")
    for k, v in metadata.items():
        print(f"      {k}: {v}")
    key = derive_key(metadata)
    print(f"[3] Derived Vigenère keyword: {key}")

    # Stage 4: scan QR code.
    ciphertext = decode_qr(repaired_path)
    print(f"[4] QR payload: {ciphertext}")

    # Stage 5: decrypt.
    flag = vigenere_decrypt(ciphertext, key)
    print(f"[5] Decrypted flag: {flag}")

    assert flag == "SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}", "flag mismatch"
    print("[OK] Challenge solved.")


if __name__ == "__main__":
    main()
