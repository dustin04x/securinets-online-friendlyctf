#!/usr/bin/env python3
"""Integrity checks: corrupted header, repaired PNG validity, metadata, no leaks."""

from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "dist" / "evidence.dat"
ORIGINAL = ROOT / "build" / "original.png"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
CORRUPTED_SIGNATURE = b"\x00\x00\x00\x00\x00\x00\x00\x00"

sys.path.insert(0, str(ROOT / "tests"))

import solve  # noqa: E402


def chunk_pairs(data: bytes) -> list:
    pairs = []
    pos = 8
    while pos + 8 <= len(data):
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        ctype = data[pos + 4 : pos + 8]
        cdata = data[pos + 8 : pos + 8 + length]
        (crc,) = struct.unpack(">I", data[pos + 8 + length : pos + 8 + length + 4])
        pairs.append((ctype, cdata, crc))
        pos += 12 + length
        if ctype == b"IEND":
            break
    return pairs


def test_dist_contains_only_evidence():
    dist = ROOT / "dist"
    files = [p for p in dist.iterdir() if p.is_file()]
    assert files == [EVIDENCE], f"dist/ must contain only evidence.dat, got: {files}"


def test_only_signature_corrupted():
    evidence = EVIDENCE.read_bytes()
    original = ORIGINAL.read_bytes()
    assert len(evidence) == len(original)
    assert evidence[:8] != PNG_SIGNATURE
    assert evidence[:8] == CORRUPTED_SIGNATURE
    # Everything after byte 8 must be byte-identical to the original.
    assert evidence[8:] == original[8:]


def test_repaired_png_chunks_and_crcs_valid():
    repaired = solve.repair_signature(EVIDENCE.read_bytes())
    assert repaired[:8] == PNG_SIGNATURE
    solve.validate_png(repaired)
    pairs = chunk_pairs(repaired)
    types = [p[0] for p in pairs]
    assert types[0] == b"IHDR"
    assert b"IEND" in types


def test_metadata_present_and_intact():
    repaired = solve.repair_signature(EVIDENCE.read_bytes())
    metadata = solve.extract_text_metadata(repaired)
    assert metadata.get("Author") == "dustin04x"
    assert "Caesar" in metadata.get("Comment", "")
    assert "signature" in metadata.get("Description", "").lower()
    key = solve.derive_key(metadata)
    assert key == "DUSTINX"


def test_plaintext_flag_absent_from_artifact():
    evidence = EVIDENCE.read_bytes()
    assert b"SecurinetsISITCOM{" not in evidence
