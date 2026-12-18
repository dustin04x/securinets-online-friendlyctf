#!/usr/bin/env python3
"""Tests for the final distributed executable."""
import subprocess
import os
import struct

BINARY = os.path.join(os.path.dirname(__file__), '..', 'dist', 'interpreter')
FLAG = b"SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}"


def run_binary(input_data):
    """Run the binary with given input and return (returncode, stdout, stderr)."""
    result = subprocess.run(
        [BINARY],
        input=input_data,
        capture_output=True,
        timeout=10,
    )
    return result.returncode, result.stdout.decode(errors='replace'), result.stderr.decode(errors='replace')


def test_correct_flag_accepted():
    """The exact flag should be accepted."""
    rc, out, err = run_binary(FLAG)
    assert rc == 0
    assert "Validation successful." in out


def test_wrong_char_rejected():
    """A flag with one wrong character should be rejected."""
    bad = FLAG[:-1] + b"X"
    rc, out, err = run_binary(bad)
    assert "Invalid input." in out


def test_wrong_length_rejected():
    """Input of wrong length should be rejected."""
    rc, out, err = run_binary(b"wrong")
    assert "Invalid input." in out


def test_empty_input_rejected():
    """Empty input should be rejected."""
    rc, out, err = run_binary(b"")
    assert "Invalid input." in out


def test_39_byte_input_rejected():
    """39-byte input should be rejected."""
    rc, out, err = run_binary(b"A" * 39)
    assert "Invalid input." in out


def test_41_byte_input_rejected():
    """41-byte input should be rejected."""
    rc, out, err = run_binary(b"A" * 41)
    assert "Invalid input." in out


def test_very_long_input_rejected():
    """Very long input should be rejected."""
    rc, out, err = run_binary(b"A" * 1000)
    assert "Invalid input." in out


def test_non_ascii_rejected():
    """Non-ASCII input should be rejected."""
    rc, out, err = run_binary(b"\xff\xfe\xfd" + b"A" * 37)
    assert "Invalid input." in out


def test_whitespace_rejected():
    """Input with surrounding whitespace should be rejected."""
    rc, out, err = run_binary(b" " + FLAG + b" ")
    assert "Invalid input." in out


def test_repeated_input_consistent():
    """Repeated input should behave consistently."""
    rc1, out1, _ = run_binary(FLAG)
    rc2, out2, _ = run_binary(FLAG)
    assert out1 == out2


def test_no_flag_in_output():
    """The binary should not print the flag."""
    rc, out, err = run_binary(FLAG)
    assert b"SecurinetsISITCOM" not in out.encode()


def test_no_flag_in_binary():
    """The flag should not appear as plaintext in the binary."""
    with open(BINARY, 'rb') as f:
        binary = f.read()
    assert b"SecurinetsISITCOM" not in binary
    assert b"v1rtu4l_m4ch1n3s_hurt" not in binary


def test_binary_is_elf():
    """The distributed file should be a valid ELF."""
    with open(BINARY, 'rb') as f:
        magic = f.read(4)
    assert magic == b'\x7fELF'


def test_binary_is_stripped():
    """The binary should be stripped of debug symbols."""
    result = subprocess.run(
        ['readelf', '-s', BINARY],
        capture_output=True, text=True
    )
    # Stripped binaries should not have a .symtab with local function symbols
    # Only .dynsym with imported function entries should exist
    lines = result.stdout.split('\n')
    symtab_sections = [l for l in lines if 'Symbol table' in l]
    # Should not have a .symtab section (only .dynsym)
    has_symtab = any('.symtab' in l for l in symtab_sections)
    assert not has_symtab, "Binary should not have .symtab section when stripped"


def test_binary_is_pie():
    """The binary should be position-independent."""
    result = subprocess.run(
        ['readelf', '-h', BINARY],
        capture_output=True, text=True
    )
    assert 'DYN' in result.stdout  # Type: DYN (Shared object file) = PIE


def test_no_plaintext_flag_fragments():
    """No flag fragments should appear in the binary."""
    with open(BINARY, 'rb') as f:
        binary = f.read()
    # Check for partial flag strings
    fragments = [b"Securinets", b"ISITCOM", b"v1rtu4l", b"m4ch1n3s", b"hurt"]
    for frag in fragments:
        assert frag not in binary, f"Flag fragment found: {frag}"


if __name__ == '__main__':
    test_correct_flag_accepted()
    test_wrong_char_rejected()
    test_wrong_length_rejected()
    test_empty_input_rejected()
    test_39_byte_input_rejected()
    test_41_byte_input_rejected()
    test_very_long_input_rejected()
    test_non_ascii_rejected()
    test_whitespace_rejected()
    test_repeated_input_consistent()
    test_no_flag_in_output()
    test_no_flag_in_binary()
    test_binary_is_elf()
    test_binary_is_stripped()
    test_binary_is_pie()
    test_no_plaintext_flag_fragments()
    print("All binary tests passed!")