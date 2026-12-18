#!/usr/bin/env python3
"""Tests for the custom VM assembler."""
import sys
import os
import struct

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))
from assembler import assemble, AssemblerError, Instruction
from isa import ISA, OPCODE_NAMES, SEM_TO_RAW, NUM_REGISTERS, OP_HALT, OPTYPE_REG, OPTYPE_IMM32, OPTYPE_REL16


def test_all_instructions_assemble():
    """Every opcode in the ISA should assemble correctly."""
    source = """
loop:
    HALT
    MOVI R0, 0x12345678
    MOV R1, R0
    LOAD8R R2, R3, R4
    STORE8R R2, R3, R4
    ADD R0, R1
    SUB R0, R1
    MUL R0, R1
    XOR R0, R1
    AND R0, R1
    OR R0, R1
    NOT R0
    ROL R0, R1
    ROR R0, R1
    SHL R0, R1
    SHR R0, R1
    CMP R0, R1
    JMP skip
    JZ skip
    JNZ skip
    CALL skip
    RET
    PUSH R0
    POP R0
skip:
    HALT
"""
    code, labels, encoded = assemble(source.strip().split('\n'))
    assert len(code) > 0
    assert len(encoded) > 20  # Should have many instructions


def test_branch_targets_resolve():
    """Branch targets should resolve to correct relative offsets."""
    source = """
    MOVI R0, 0
    JMP forward
    HALT
forward:
    MOVI R1, 1
    HALT
"""
    code, labels, encoded = assemble(source.strip().split('\n'))
    assert 'forward' in labels
    # Find the JMP instruction and check raw bytes
    for addr, raw, mnem, ops in encoded:
        if mnem == 'JMP':
            target = labels['forward']
            # JMP raw bytes: opcode(1) + rel16(2)
            raw_offset = struct.unpack('<h', raw[1:3])[0]
            next_pc = addr + 3
            offset = target - next_pc
            assert raw_offset == offset, f"JMP offset mismatch: {raw_offset} vs {offset}"


def test_relative_offsets_correct():
    """Relative offsets should point to the correct target addresses."""
    source = """
start:
    MOVI R0, 0
    JZ end
    HALT
end:
    MOVI R1, 1
"""
    code, labels, encoded = assemble(source.strip().split('\n'))
    for addr, raw, mnem, ops in encoded:
        if mnem == 'JZ':
            target = labels['end']
            # JZ raw bytes: opcode(1) + rel16(2)
            raw_offset = struct.unpack('<h', raw[1:3])[0]
            next_pc = addr + 3
            offset = target - next_pc
            assert raw_offset == offset


def test_instruction_lengths():
    """Each instruction should have the correct encoded length."""
    source = """
    HALT        ; 1 byte
    RET         ; 1 byte
    NOT R0      ; 2 bytes
    PUSH R0     ; 2 bytes
    POP R0      ; 2 bytes
    MOV R0, R1  ; 3 bytes
    ADD R0, R1  ; 3 bytes
    CMP R0, R1  ; 3 bytes
    JMP skip    ; 3 bytes
skip:
    MOVI R0, 0x12345678  ; 6 bytes
    LOAD8R R0, R1, R2    ; 4 bytes
    STORE8R R0, R1, R2   ; 4 bytes
"""
    code, labels, encoded = assemble(source.strip().split('\n'))
    expected_sizes = {
        'HALT': 1, 'RET': 1, 'NOT': 2, 'PUSH': 2, 'POP': 2,
        'MOV': 3, 'ADD': 3, 'CMP': 3, 'JMP': 3, 'MOVI': 6,
        'LOAD8R': 4, 'STORE8R': 4,
    }
    for addr, raw, mnem, ops in encoded:
        assert len(raw) == expected_sizes[mnem], f"{mnem}: expected {expected_sizes[mnem]} bytes, got {len(raw)}"


def test_disassembly_roundtrip():
    """Opcodes should map correctly between semantic and raw values."""
    from isa import RAW_TO_SEM
    for sem in range(len(ISA)):
        raw = SEM_TO_RAW[sem]
        back = RAW_TO_SEM[raw]
        assert back == sem, f"Opcode mapping broken: {sem} -> {raw} -> {back}"


def test_register_range_validated():
    """Register numbers outside 0-15 should be rejected."""
    source = """
    MOVI R16, 0
"""
    try:
        assemble(source.strip().split('\n'))
        assert False, "Should have raised AssemblerError for R16"
    except AssemblerError:
        pass


def test_immediate_encoding():
    """32-bit immediates should be encoded little-endian."""
    source = """
    MOVI R0, 0xDEADBEEF
"""
    code, labels, encoded = assemble(source.strip().split('\n'))
    for addr, raw, mnem, ops in encoded:
        if mnem == 'MOVI':
            assert ops[1] == 0xDEADBEEF
            # Check raw bytes are little-endian
            imm_bytes = raw[2:6]
            assert struct.unpack('<I', imm_bytes)[0] == 0xDEADBEEF


def test_instruction_count():
    """The assembler should handle programs of various sizes."""
    source = "\n".join(["HALT"] * 100)
    code, labels, encoded = assemble(source.strip().split('\n'))
    assert len(encoded) == 100
    assert len(code) == 100


if __name__ == '__main__':
    test_all_instructions_assemble()
    test_branch_targets_resolve()
    test_relative_offsets_correct()
    test_instruction_lengths()
    test_disassembly_roundtrip()
    test_register_range_validated()
    test_immediate_encoding()
    test_instruction_count()
    print("All assembler tests passed!")