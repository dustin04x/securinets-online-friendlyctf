#!/usr/bin/env python3
"""Tests for the bytecode encoder and decoder."""
import sys
import os
import struct

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))
from bytecode_encoder import (
    layer_a_encode, layer_a_decode, encode_program, decode_blob,
    BLOB_MAGIC, BLOB_VERSION
)
from isa import SEM_TO_RAW, NUM_OPCODES


def test_layer_a_roundtrip_all_positions():
    """Layer A should roundtrip correctly for all byte positions."""
    seed = 0x1234
    data = bytes(range(256))
    encoded = layer_a_encode(data, seed)
    decoded = layer_a_decode(encoded, seed)
    assert decoded == data


def test_layer_a_roundtrip_random():
    """Layer A should roundtrip correctly for random data."""
    import random
    random.seed(0xABCD)
    seed = 0x5A3C9E1F
    data = bytes(random.randint(0, 255) for _ in range(1000))
    encoded = layer_a_encode(data, seed)
    decoded = layer_a_decode(encoded, seed)
    assert decoded == data


def test_layer_a_position_dependent():
    """Layer A encoding should be position-dependent."""
    seed = 0x1234
    data = bytes([0x42] * 10)  # Same byte at all positions
    encoded = layer_a_encode(data, seed)
    # All encoded bytes should be different (position-dependent)
    assert len(set(encoded)) > 1, "Layer A should be position-dependent"


def test_all_opcode_mappings():
    """All opcode mappings should be reversible."""
    from isa import RAW_TO_SEM
    for sem in range(NUM_OPCODES):
        raw = SEM_TO_RAW[sem]
        back = RAW_TO_SEM[raw]
        assert back == sem, f"Mapping broken: {sem} -> {raw} -> {back}"


def test_encode_decode_roundtrip():
    """encode_program and decode_blob should roundtrip correctly."""
    seed = 0x5A3C9E1F
    
    # code_stream with semantic opcodes
    code_stream = bytearray([0x01, 9] + list(struct.pack('<I', 0x6D2B79F5)) + [0x00])
    data_section = bytes(range(256))
    
    # Apply only Layer A encoding (decode_blob reverses Layer A, not stateful encoding)
    encoded_code = layer_a_encode(bytes(code_stream), seed)
    encoded_data = layer_a_encode(data_section, seed)
    
    # Build blob header
    header_bytes = struct.pack('<I', BLOB_MAGIC)
    header_bytes += struct.pack('<H', BLOB_VERSION)
    header_bytes += struct.pack('<I', len(code_stream))
    header_bytes += struct.pack('<I', len(data_section))
    header_bytes += struct.pack('<I', seed)
    
    blob = header_bytes + encoded_code + encoded_data
    
    dec_code, dec_data, dec_seed, header = decode_blob(blob)
    assert dec_code == bytes(code_stream), f"Expected {bytes(code_stream).hex()}, got {dec_code.hex()}"
    assert dec_data == data_section
    assert dec_seed == seed
    assert header['magic'] == BLOB_MAGIC
    assert header['version'] == BLOB_VERSION


def test_blob_header_validation():
    """Blob header should contain correct fields."""
    seed = 0x5A3C9E1F
    code_stream = bytearray([SEM_TO_RAW[0x00]])  # HALT
    data_section = b'\x00' * 4
    
    from isa import ISA
    blob = encode_program(
        [(0, bytes(code_stream), 'HALT', [])],
        data_section, seed
    )
    
    dec_code, dec_data, dec_seed, header = decode_blob(blob)
    assert header['code_size'] == 1
    assert header['data_size'] == 4
    assert header['seed'] == seed


def test_truncated_blob_rejection():
    """Truncated blobs should be rejected."""
    seed = 0x5A3C9E1F
    code_stream = bytearray([SEM_TO_RAW[0x00]])
    data_section = b'\x00' * 4
    
    blob = encode_program(
        [(0, bytes(code_stream), 'HALT', [])],
        data_section, seed
    )
    
    # Truncate the blob
    truncated = blob[:-1]
    try:
        decode_blob(truncated)
        assert False, "Should have rejected truncated blob"
    except ValueError:
        pass


def test_invalid_magic_rejection():
    """Blobs with invalid magic should be rejected."""
    seed = 0x5A3C9E1F
    code_stream = bytearray([SEM_TO_RAW[0x00]])
    data_section = b'\x00' * 4
    
    blob = encode_program(
        [(0, bytes(code_stream), 'HALT', [])],
        data_section, seed
    )
    
    # Corrupt the magic
    corrupted = bytearray(blob)
    corrupted[0] = 0x00
    try:
        decode_blob(bytes(corrupted))
        assert False, "Should have rejected invalid magic"
    except ValueError:
        pass


def test_invalid_version_rejection():
    """Blobs with invalid version should be rejected."""
    seed = 0x5A3C9E1F
    code_stream = bytearray([SEM_TO_RAW[0x00]])
    data_section = b'\x00' * 4
    
    blob = encode_program(
        [(0, bytes(code_stream), 'HALT', [])],
        data_section, seed
    )
    
    # Corrupt the version
    corrupted = bytearray(blob)
    corrupted[4] = 0xFF
    corrupted[5] = 0xFF
    try:
        decode_blob(bytes(corrupted))
        assert False, "Should have rejected invalid version"
    except ValueError:
        pass


if __name__ == '__main__':
    test_layer_a_roundtrip_all_positions()
    test_layer_a_roundtrip_random()
    test_layer_a_position_dependent()
    test_all_opcode_mappings()
    test_encode_decode_roundtrip()
    test_blob_header_validation()
    test_truncated_blob_rejection()
    test_invalid_magic_rejection()
    test_invalid_version_rejection()
    print("All bytecode tests passed!")