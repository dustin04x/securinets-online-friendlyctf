#!/usr/bin/env python3
"""End-to-end challenge tests: the full solve path must recover the flag."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "dist" / "evidence.dat"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
FLAG = "SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}"

import sys

sys.path.insert(0, str(ROOT / "tests"))

import solve  # noqa: E402


def load_evidence() -> bytes:
    return EVIDENCE.read_bytes()


def validate_chunks(data: bytes) -> dict:
    pos = 8
    chunks = []
    while pos + 8 <= len(data):
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        ctype = data[pos + 4 : pos + 8]
        cdata = data[pos + 8 : pos + 8 + length]
        (crc,) = struct.unpack(">I", data[pos + 8 + length : pos + 8 + length + 4])
        calc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        assert calc == crc, f"CRC mismatch in {ctype!r}"
        chunks.append((ctype, cdata))
        pos += 12 + length
        if ctype == b"IEND":
            break
    return dict(chunks)


def test_evidence_has_corrupted_signature():
    data = load_evidence()
    assert data[:8] != PNG_SIGNATURE
    assert len(data) > 8


def test_repair_recovers_valid_png():
    repaired = solve.repair_signature(load_evidence())
    assert repaired[:8] == PNG_SIGNATURE
    solve.validate_png(repaired)


def test_qr_payload_and_cipher():
    repaired = solve.repair_signature(load_evidence())
    path = ROOT / "repaired_test.png"
    path.write_bytes(repaired)
    try:
        ciphertext = solve.decode_qr(path)
    finally:
        path.unlink(missing_ok=True)
    assert ciphertext
    assert ciphertext != FLAG
    assert "SecurinetsISITCOM{" not in ciphertext
    key = solve.derive_key(solve.extract_text_metadata(repaired))
    assert key == "DUSTINX"
    assert solve.vigenere_decrypt(ciphertext, key) == FLAG


def test_full_solve_recovers_flag():
    data = load_evidence()
    repaired = solve.repair_signature(data)
    solve.validate_png(repaired)
    metadata = solve.extract_text_metadata(repaired)
    key = solve.derive_key(metadata)
    assert key == "DUSTINX"
    path = ROOT / "repaired_test2.png"
    path.write_bytes(repaired)
    try:
        ciphertext = solve.decode_qr(path)
    finally:
        path.unlink(missing_ok=True)
    assert solve.vigenere_decrypt(ciphertext, key) == FLAG
