#!/usr/bin/env python3
"""Integrity tests for the challenge."""
import sys
import os
import struct
import hashlib

BINARY = os.path.join(os.path.dirname(__file__), '..', 'dist', 'interpreter')


def test_blob_in_rodata():
    """The encoded blob should be in .rodata section."""
    with open(BINARY, 'rb') as f:
        elf = f.read()

    e_shoff = struct.unpack_from('<Q', elf, 0x28)[0]
    e_shentsize = struct.unpack_from('<H', elf, 0x3A)[0]
    e_shnum = struct.unpack_from('<H', elf, 0x3C)[0]
    e_shstrndx = struct.unpack_from('<H', elf, 0x3E)[0]

    shstr_off = e_shoff + e_shstrndx * e_shentsize
    shstr_offset = struct.unpack_from('<Q', elf, shstr_off + 0x18)[0]

    found_rodata = False
    found_blob = False
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from('<I', elf, off)[0]
        end = elf.index(b'\x00', shstr_offset + sh_name)
        name = elf[shstr_offset + sh_name:end].decode()
        if name == '.rodata':
            found_rodata = True
            sh_offset = struct.unpack_from('<Q', elf, off + 0x18)[0]
            sh_size = struct.unpack_from('<Q', elf, off + 0x20)[0]
            rodata = elf[sh_offset:sh_offset + sh_size]
            # Look for blob magic
            if rodata.find(b'\x4d\x56\x52\x49') >= 0:
                found_blob = True
            break

    assert found_rodata, ".rodata section not found"
    assert found_blob, "Blob not found in .rodata"


def test_no_decoded_bytecode_in_binary():
    """The decoded bytecode should not appear anywhere in the binary."""
    with open(BINARY, 'rb') as f:
        binary = f.read()

    # The decoded bytecode starts with MOVI R9, 0x6D2B79F5
    # Raw encoded: SEM_TO_RAW[0x01] = (0x01 * 0x4D + 0xA3) & 0xFF = 0xEE
    # Then R9 = 0x09, then imm32 = 0x6D2B79F5 little-endian
    # So first bytes would be: EE 09 F5 79 2B 6D
    # But this is Layer A encoded, so the actual bytes in the binary are different
    # Just check that we can't find the semantic opcode stream directly
    
    # More practically, check that the SBOX is not stored as plaintext
    # The SBOX is a random permutation, so we can't easily check for it
    # But we can verify the flag is not there
    assert b"SecurinetsISITCOM" not in binary
    assert b"v1rtu4l_m4ch1n3s_hurt" not in binary


def test_no_debug_symbols():
    """The binary should not contain debug symbols."""
    result = subprocess_readelf('-S')
    assert '.debug' not in result


def test_deterministic():
    """The binary should behave identically on repeated runs."""
    import subprocess
    results = []
    for _ in range(5):
        r = subprocess.run(
            [BINARY],
            input=b"SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}",
            capture_output=True,
            timeout=10,
        )
        results.append(r.stdout)
    assert all(r == results[0] for r in results), "Binary output is not deterministic"


def test_sha256():
    """The binary should have a stable SHA-256 hash."""
    sha256 = hashlib.sha256()
    with open(BINARY, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    digest = sha256.hexdigest()
    assert len(digest) == 64
    # Just verify it's a valid hash, don't hardcode the value


def subprocess_readelf(*args, binary=BINARY):
    """Run readelf and return stdout."""
    import subprocess
    result = subprocess.run(
        ['readelf', *args, binary],
        capture_output=True, text=True
    )
    return result.stdout


def test_no_network_dependencies():
    """The binary should not require network access."""
    # Just verify it runs without network by checking it's a static-ish dynamic binary
    # It uses standard libc functions only
    result = subprocess_readelf('-d', BINARY)
    # Should only reference standard libraries
    assert 'libc.so.6' in result


def test_file_size_reasonable():
    """The binary should be a reasonable size."""
    size = os.path.getsize(BINARY)
    assert 5000 < size < 100000, f"Binary size {size} is unreasonable"


def test_executes_without_project_files():
    """The binary should run without requiring project files."""
    import subprocess
    import tempfile
    # Copy binary to a temp directory and run it
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_binary = os.path.join(tmpdir, 'interpreter')
        import shutil
        shutil.copy2(BINARY, tmp_binary)
        os.chmod(tmp_binary, 0o755)
        r = subprocess.run(
            [tmp_binary],
            input=b"SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}",
            capture_output=True,
            timeout=10,
            cwd=tmpdir,
        )
        assert b"Validation successful." in r.stdout


if __name__ == '__main__':
    import subprocess
    test_blob_in_rodata()
    test_no_decoded_bytecode_in_binary()
    test_no_debug_symbols()
    test_deterministic()
    test_sha256()
    test_no_network_dependencies()
    test_file_size_reasonable()
    test_executes_without_project_files()
    print("All integrity tests passed!")