#!/usr/bin/env python3
"""Generate "The Missing Signature" forensics challenge artifact.

Produces:
  build/original.png   - pristine author-side PNG (not distributed)
  dist/evidence.dat    - participant-facing corrupted artifact

Pipeline:
  1. Compute the Vigenère ciphertext of the flag with key DUSTINX.
  2. Render a high-error-correction QR code containing only the ciphertext.
  3. Embed forensic metadata (Author / Comment / Description) as PNG tEXt chunks.
  4. Save the pristine PNG to build/original.png.
  5. Corrupt ONLY the first 8 bytes (PNG signature) and write dist/evidence.dat.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

import qrcode
from qrcode.constants import ERROR_CORRECT_H
from PIL import Image
from PIL.PngImagePlugin import PngInfo

FLAG = "SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}"
KEY = "DUSTINX"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
CORRUPTED_SIGNATURE = b"\x00\x00\x00\x00\x00\x00\x00\x00"

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
DIST = ROOT / "dist"


def vigenere_encrypt(plaintext: str, key: str) -> str:
    """Standard Vigenère encryption.

    - Preserves letter case.
    - Shifts only alphabetic characters.
    - Preserves digits, punctuation and braces unchanged.
    - Advances the key only on alphabetic characters.
    """
    key = "".join(c for c in key if c.isalpha()).upper()
    out: list[str] = []
    ki = 0
    for ch in plaintext:
        if ch.isalpha():
            shift = ord(key[ki % len(key)]) - ord("A")
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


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


def build_qr_png(ciphertext: str) -> Image.Image:
    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_H,
        box_size=10,
        border=4,
    )
    qr.add_data(ciphertext)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    return img


def validate_png_chunks(data: bytes) -> None:
    """Walk PNG chunks and verify each CRC32."""
    assert data[:8] == PNG_SIGNATURE, "bad signature"
    pos = 8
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
        pos += 12 + length
        if ctype == b"IEND":
            break


def main() -> None:
    BUILD.mkdir(parents=True, exist_ok=True)
    DIST.mkdir(parents=True, exist_ok=True)

    ciphertext = vigenere_encrypt(FLAG, KEY)
    print(f"[+] Flag          : {FLAG}")
    print(f"[+] Vigenère key  : {KEY}")
    print(f"[+] Ciphertext    : {ciphertext}")

    assert vigenere_decrypt(ciphertext, KEY) == FLAG, "decrypt roundtrip failed"

    img = build_qr_png(ciphertext)

    original_png = BUILD / "original.png"

    # Save with metadata attached via PngInfo for correct tEXt chunk CRCs.
    meta = PngInfo()
    meta.add_text("Author", "dustin04x")
    meta.add_text(
        "Comment",
        "Caesar's single shift was never enough. Sometimes the alphabet takes turns.",
    )
    meta.add_text(
        "Description",
        "A signature can unlock more than a file. Keep only the letters.",
    )
    img.save(original_png, pnginfo=meta)

    original_bytes = original_png.read_bytes()
    validate_png_chunks(original_bytes)
    print(f"[+] Original PNG written: {original_png} ({len(original_bytes)} bytes)")

    # Corrupt ONLY the 8-byte PNG signature.
    corrupted = bytearray(original_bytes)
    corrupted[:8] = CORRUPTED_SIGNATURE
    evidence = DIST / "evidence.dat"
    evidence.write_bytes(bytes(corrupted))
    print(f"[+] Evidence written: {evidence} ({len(corrupted)} bytes)")
    print(f"[+] Signature bytes: {original_bytes[:8].hex(' ')} -> {bytes(corrupted[:8]).hex(' ')}")


if __name__ == "__main__":
    main()
