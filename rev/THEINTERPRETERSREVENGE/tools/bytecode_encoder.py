#!/usr/bin/env python3
"""Bytecode encoder for The Interpreter's Revenge custom VM (Hardened Edition).

Layer A: Position-dependent XOR + ROL8 byte encoding.
Stateful opcode decoding happens inside the VM at runtime using a per-PC
effective key derived from the region's key base and the instruction address.

The encoder walks instructions linearly, tracking the decode key base
(updated by SETKEY) to compute the correct raw opcode byte for each
semantic opcode at each position.
"""
import struct
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))
from isa import ISA, OPCODE_NAMES, NUM_OPCODES, OPTYPE_REG, OPTYPE_IMM32, OPTYPE_REL16

BLOB_MAGIC = 0x4952564D  # 'IRVM'
BLOB_VERSION = 1

def rol32(val, shift):
    shift &= 31
    val &= 0xFFFFFFFF
    if shift == 0: return val
    return ((val << shift) | (val >> (32 - shift))) & 0xFFFFFFFF

def ror8(val, shift):
    shift &= 7
    if shift == 0: return val
    return ((val >> shift) | (val << (8 - shift))) & 0xFF

def rol8(val, shift):
    shift &= 7
    if shift == 0: return val
    return ((val << shift) | (val >> (8 - shift))) & 0xFF

def layer_a_encode(decoded, seed):
    """Layer A: position-dependent XOR + ROL8."""
    encoded = bytearray(len(decoded))
    for i in range(len(decoded)):
        mask = (seed + i * 0x3D + ((i >> 2) * 0x17)) & 0xFF
        xored = decoded[i] ^ mask
        encoded[i] = rol8(xored, (i % 5) + 1)
    return bytes(encoded)

def layer_a_decode(encoded, seed):
    """Inverse of Layer A."""
    decoded = bytearray(len(encoded))
    for i in range(len(encoded)):
        mask = (seed + i * 0x3D + ((i >> 2) * 0x17)) & 0xFF
        rored = ror8(encoded[i], (i % 5) + 1)
        decoded[i] = rored ^ mask
    return bytes(decoded)

# Register index constants
REG_BANKSEL = 8

# Initial decode key base for bootstrap stage
INITIAL_KEY_BASE = 0x12345678

def compute_effective_key(key_base, pc):
    """VM's per-PC effective decode key."""
    eff_key = rol32(key_base + pc * 0x9E3779B9, (pc * 3) & 31)
    return eff_key

def decode_opcode_effective(raw_opcode, pc, key_base):
    """VM's stateful decode using per-PC effective key."""
    eff_key = compute_effective_key(key_base, pc)
    key_byte = (eff_key >> ((pc * 5) % 28)) & 0xFF
    mixed = raw_opcode ^ key_byte
    rot = (eff_key >> 16) & 7
    return rol8(mixed, rot) % NUM_OPCODES

def find_raw_for_semantic(semantic, pc, key_base):
    """Find a raw byte that decodes to the given semantic at this position."""
    eff_key = compute_effective_key(key_base, pc)
    key_byte = (eff_key >> ((pc * 5) % 28)) & 0xFF
    rot = (eff_key >> 16) & 7
    
    for v in range(semantic, 256, NUM_OPCODES):
        raw_xor_key = ror8(v, rot)
        raw = raw_xor_key ^ key_byte
        if decode_opcode_effective(raw, pc, key_base) == semantic:
            return raw
    
    raise ValueError(f"Cannot find raw byte for semantic={semantic} at pc={pc}")

def encode_program(instructions, data_section, seed):
    """Encode a full bytecode program with per-PC stateful opcode encoding.
    
    Walks instructions linearly, tracking decode_key_base (updated by SETKEY)
    to compute the correct raw opcode byte for each semantic opcode.
    """
    # Build code map: address -> (semantic_opcode, operands, mnemonic)
    code_map = {}
    max_addr = 0
    
    for addr, raw_bytes, mnemonic, operands in instructions:
        sem_op = None
        for op, name in OPCODE_NAMES.items():
            if name == mnemonic:
                sem_op = op
                break
        code_map[addr] = (sem_op, operands, mnemonic)
        max_addr = max(max_addr, addr + len(raw_bytes))
    
    code_size = max_addr
    code_stream = bytearray(code_size)
    
    # Walk instructions linearly, tracking decode key base
    key_base = INITIAL_KEY_BASE
    reg_values = {}  # Track register values set by MOVI
    
    sorted_addrs = sorted(code_map.keys())
    
    for addr in sorted_addrs:
        sem_op, operands, mnemonic = code_map[addr]
        
        # Position for decode is pc after fetch = addr + 1
        decode_pos = addr + 1
        
        # Find raw byte that decodes to sem_op at this position
        raw_op = find_raw_for_semantic(sem_op, decode_pos, key_base)
        
        # Use the assembler's raw bytes, but replace byte 0 with
        # the statefully-encoded opcode
        # Find the raw bytes for this instruction
        instr_raw = None
        for a, rb, m, o in instructions:
            if a == addr:
                instr_raw = bytearray(rb)
                break
        
        if instr_raw is None:
            continue
        
        instr_raw[0] = raw_op
        code_stream[addr:addr+len(instr_raw)] = instr_raw
        
        # Track register state for SETKEY target resolution
        if mnemonic == 'MOVI' and len(operands) >= 2:
            reg_values[operands[0]] = operands[1] & 0xFFFFFFFF
        
        # Update decode key base on SETKEY
        if mnemonic == 'SETKEY' and len(operands) >= 1:
            reg_idx = operands[0]
            if reg_idx in reg_values:
                key_base = reg_values[reg_idx] & 0xFFFFFFFF
            else:
                key_base = INITIAL_KEY_BASE
    
    # Apply Layer A encoding to code stream
    encoded_code = layer_a_encode(bytes(code_stream), seed)
    
    # Apply Layer A encoding to data section
    encoded_data = layer_a_encode(data_section, seed)
    
    # Build blob header
    header = struct.pack('<I', BLOB_MAGIC)      # magic
    header += struct.pack('<H', BLOB_VERSION)   # version
    header += struct.pack('<I', code_size)      # code length
    header += struct.pack('<I', len(data_section))  # data length
    header += struct.pack('<I', seed)           # decoder seed
    
    blob = header + encoded_code + encoded_data
    return blob

def decode_blob(blob):
    """Decode a blob and return (code_stream, data_section, seed, header_info)."""
    if len(blob) < 18:
        raise ValueError("Blob too short")
    
    magic, version = struct.unpack_from('<IH', blob, 0)
    if magic != BLOB_MAGIC:
        raise ValueError(f"Invalid magic: {magic:#x}")
    if version != BLOB_VERSION:
        raise ValueError(f"Unsupported version: {version}")
    
    code_size, data_size, seed = struct.unpack_from('<III', blob, 6)
    
    expected_size = 18 + code_size + data_size
    if len(blob) != expected_size:
        raise ValueError(f"Blob size mismatch: expected {expected_size}, got {len(blob)}")
    
    encoded_code = blob[18:18+code_size]
    encoded_data = blob[18+code_size:18+code_size+data_size]
    
    # Inverse Layer A
    code_stream = layer_a_decode(encoded_code, seed)
    data_section = layer_a_decode(encoded_data, seed)
    
    return code_stream, data_section, seed, {
        'magic': magic,
        'version': version,
        'code_size': code_size,
        'data_size': data_size,
        'seed': seed,
    }

if __name__ == '__main__':
    # Quick self-test
    test_data = bytes(range(256))
    seed = 0x1234
    encoded = layer_a_encode(test_data, seed)
    decoded = layer_a_decode(encoded, seed)
    assert decoded == test_data, "Layer A roundtrip failed"
    print("Layer A encode/decode roundtrip OK")
    
    # Test stateful decode
    key_base = 0x12345678
    raw = find_raw_for_semantic(0x01, 1, key_base)  # MOVI at position 1
    sem = decode_opcode_effective(raw, 1, key_base)
    assert sem == 0x01, f"Expected sem=0x01, got 0x{sem:02x}"
    print("Stateful encode/decode roundtrip OK")