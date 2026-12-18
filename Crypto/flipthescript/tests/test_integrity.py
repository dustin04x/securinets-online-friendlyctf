import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DIST_DIR = ROOT / "dist"
PUBLIC_KEYS_FILE = DIST_DIR / "public_keys.txt"
CIPHERTEXT_FILE = DIST_DIR / "ciphertext.txt"
DESCRIPTION_FILE = ROOT / "challenge" / "description.md"

FLAG = "SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}"
FLAG_PREFIX = "SecurinetsISITCOM"


def load_secrets():
    """Load private metadata only for integrity verification (author-side)."""
    meta_file = ROOT / "build" / "private_metadata.json"
    if not meta_file.exists():
        return {}
    import json
    return json.loads(meta_file.read_text())


SECRETS = load_secrets()
P = SECRETS.get("p", 0)
Q1 = SECRETS.get("q1", 0)
Q2 = SECRETS.get("q2", 0)
D1 = SECRETS.get("d1", 0)


def test_public_keys_exists():
    assert PUBLIC_KEYS_FILE.is_file()


def test_ciphertext_exists():
    assert CIPHERTEXT_FILE.is_file()


def test_no_plaintext_flag_in_public_files():
    for f in [PUBLIC_KEYS_FILE, CIPHERTEXT_FILE]:
        text = f.read_text()
        assert FLAG not in text


def test_no_flag_prefix_in_public_files():
    for f in [PUBLIC_KEYS_FILE, CIPHERTEXT_FILE]:
        text = f.read_text()
        assert FLAG_PREFIX not in text


def test_no_private_factors_in_public_files():
    for f in [PUBLIC_KEYS_FILE, CIPHERTEXT_FILE]:
        text = f.read_text()
        if P:
            assert hex(P) not in text
            assert str(P) not in text
        if Q1:
            assert hex(Q1) not in text
            assert str(Q1) not in text
        if Q2:
            assert hex(Q2) not in text
            assert str(Q2) not in text


def test_no_private_exponent_in_public_files():
    for f in [PUBLIC_KEYS_FILE, CIPHERTEXT_FILE]:
        text = f.read_text()
        if D1:
            assert hex(D1) not in text
            assert str(D1) not in text


def test_no_private_key_in_public_files():
    for f in [PUBLIC_KEYS_FILE, CIPHERTEXT_FILE]:
        text = f.read_text()
        assert "-----BEGIN" not in text
        assert "private" not in text.lower()


def test_ciphertext_valid_hex():
    text = CIPHERTEXT_FILE.read_text()
    hex_parts = re.findall(r"[0-9a-fA-F]{10,}", text)
    assert hex_parts, "No hex ciphertext found"
    int(hex_parts[0], 16)


def test_public_key_formatting():
    text = PUBLIC_KEYS_FILE.read_text()
    assert "Key A" in text
    assert "Key B" in text
    assert "n =" in text
    assert "e =" in text
    assert "65537" in text


def test_description_no_spoilers():
    text = DESCRIPTION_FILE.read_text()
    forbidden = ["gcd", "shared prime", "factoring", "greatest common divisor"]
    lower = text.lower()
    for word in forbidden:
        assert word not in lower, f"Description contains spoiler: {word}"


def test_flag_prefix_preserved():
    assert FLAG.startswith(FLAG_PREFIX)


def test_dist_contains_only_two_files():
    files = {f.name for f in DIST_DIR.iterdir() if f.is_file()}
    assert files == {"public_keys.txt", "ciphertext.txt"}


def test_ciphertext_encrypted_with_key_a():
    text = CIPHERTEXT_FILE.read_text()
    assert "Key A" in text