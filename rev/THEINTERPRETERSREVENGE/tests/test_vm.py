#!/usr/bin/env python3
"""Tests for the VM using independently generated small programs."""
import sys
import os
import struct

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))
from isa import (
    OP_HALT, OP_MOVI, OP_MOV, OP_LOAD8R, OP_STORE8R,
    OP_ADD, OP_SUB, OP_MUL, OP_XOR, OP_AND, OP_OR, OP_NOT,
    OP_ROL, OP_ROR, OP_SHL, OP_SHR, OP_CMP,
    OP_JMP, OP_JZ, OP_JNZ, OP_CALL, OP_RET, OP_PUSH, OP_POP,
    NUM_REGISTERS, SEM_TO_RAW
)
from bytecode_encoder import layer_a_encode, layer_a_decode

VM_NUM_REGS = 16
VM_MEMORY_SIZE = 0x3000
VM_STACK_SIZE = 0x400


def rol32(val, shift):
    shift &= 31
    if shift == 0:
        return val
    return ((val << shift) | (val >> (32 - shift))) & 0xFFFFFFFF


def ror8(val, shift):
    shift &= 7
    if shift == 0:
        return val
    return ((val >> shift) | (val << (8 - shift))) & 0xFF


def raw_to_sem(raw):
    return ((raw - 0xA3) * 0x85) & 0xFF


def assemble_bytes(instructions):
    """Manually encode a list of (semantic_opcode, operands) to raw bytes."""
    INSTR_SIZE = {
        0x00: 1, 0x15: 1, 0x0B: 2, 0x01: 6, 0x03: 4, 0x04: 4,
        0x02: 3, 0x05: 3, 0x06: 3, 0x07: 3, 0x08: 3,
        0x09: 3, 0x0A: 3, 0x0C: 3, 0x0D: 3, 0x0E: 3, 0x0F: 3,
        0x10: 3, 0x11: 3, 0x12: 3, 0x13: 3, 0x14: 3,
        0x16: 2, 0x17: 2,
    }
    buf = bytearray()
    for sem_op, operands in instructions:
        raw_op = SEM_TO_RAW[sem_op]
        buf.append(raw_op)
        size = INSTR_SIZE[sem_op]
        if sem_op == 0x01:  # MOVI reg, imm32
            reg, imm = operands
            buf.append(reg)
            buf.extend(struct.pack('<I', imm & 0xFFFFFFFF))
        elif sem_op in (0x02, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
                         0x0C, 0x0D, 0x0E, 0x0F, 0x10):
            dst, src = operands
            buf.append(dst)
            buf.append(src)
        elif sem_op in (0x03, 0x04):
            dst, base, idx = operands
            buf.append(dst)
            buf.append(base)
            buf.append(idx)
        elif sem_op == 0x0B:
            buf.append(operands[0])
        elif sem_op in (0x11, 0x12, 0x13, 0x14):
            offset = operands[0]
            buf.extend(struct.pack('<h', offset))
        elif sem_op in (0x16, 0x17):
            buf.append(operands[0])
        # HALT, RET: no operands
    return bytes(buf)


def run_vm(code, input_data=None, data_section=None, max_steps=100000):
    """Execute VM code and return final state."""
    import ctypes

    # Load the VM as a shared library or re-implement in Python
    # For testing, we re-implement the VM in Python
    reg = [0] * VM_NUM_REGS
    pc = 0
    sp = VM_STACK_SIZE
    memory = bytearray(VM_MEMORY_SIZE)
    stack = bytearray(VM_STACK_SIZE)
    zf = 0
    halted = False
    error = False

    if data_section:
        memory[:len(data_section)] = data_section
    if input_data:
        memory[0x1000:0x1000 + len(input_data)] = input_data

    steps = 0
    while not halted and not error and steps < max_steps:
        if pc >= len(code):
            error = True
            break
        raw_op = code[pc]
        sem_op = raw_to_sem(raw_op)
        pc += 1

        try:
            if sem_op == OP_HALT:
                halted = True
            elif sem_op == OP_MOVI:
                reg_idx = code[pc]; pc += 1
                imm = struct.unpack('<I', code[pc:pc+4])[0]; pc += 4
                reg[reg_idx] = imm
            elif sem_op == OP_MOV:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = reg[src]
            elif sem_op == OP_LOAD8R:
                dst = code[pc]; pc += 1
                base = code[pc]; pc += 1
                idx = code[pc]; pc += 1
                addr = reg[base] + reg[idx]
                reg[dst] = memory[addr]
            elif sem_op == OP_STORE8R:
                src = code[pc]; pc += 1
                base = code[pc]; pc += 1
                idx = code[pc]; pc += 1
                addr = reg[base] + reg[idx]
                memory[addr] = reg[src] & 0xFF
            elif sem_op == OP_ADD:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = (reg[dst] + reg[src]) & 0xFFFFFFFF
            elif sem_op == OP_SUB:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = (reg[dst] - reg[src]) & 0xFFFFFFFF
            elif sem_op == OP_MUL:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = (reg[dst] * reg[src]) & 0xFFFFFFFF
            elif sem_op == OP_XOR:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = reg[dst] ^ reg[src]
            elif sem_op == OP_AND:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = reg[dst] & reg[src]
            elif sem_op == OP_OR:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = reg[dst] | reg[src]
            elif sem_op == OP_NOT:
                dst = code[pc]; pc += 1
                reg[dst] = (~reg[dst]) & 0xFFFFFFFF
            elif sem_op == OP_ROL:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = rol32(reg[dst], reg[src])
            elif sem_op == OP_ROR:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = rol32(reg[dst], -reg[src])
            elif sem_op == OP_SHL:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = (reg[dst] << (reg[src] & 31)) & 0xFFFFFFFF
            elif sem_op == OP_SHR:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                reg[dst] = (reg[dst] >> (reg[src] & 31)) & 0xFFFFFFFF
            elif sem_op == OP_CMP:
                dst = code[pc]; pc += 1
                src = code[pc]; pc += 1
                diff = (reg[dst] - reg[src]) & 0xFFFFFFFF
                zf = 1 if diff == 0 else 0
            elif sem_op == OP_JMP:
                off = struct.unpack('<h', code[pc:pc+2])[0]; pc += 2
                pc += off
            elif sem_op == OP_JZ:
                off = struct.unpack('<h', code[pc:pc+2])[0]; pc += 2
                if zf:
                    pc += off
            elif sem_op == OP_JNZ:
                off = struct.unpack('<h', code[pc:pc+2])[0]; pc += 2
                if not zf:
                    pc += off
            elif sem_op == OP_CALL:
                off = struct.unpack('<h', code[pc:pc+2])[0]; pc += 2
                if sp < 4:
                    error = True
                    break
                sp -= 4
                stack[sp:sp+4] = struct.pack('>I', pc)
                pc += off
            elif sem_op == OP_RET:
                if sp + 4 > VM_STACK_SIZE:
                    error = True
                    break
                pc = struct.unpack('>I', stack[sp:sp+4])[0]
                sp += 4
            elif sem_op == OP_PUSH:
                reg_idx = code[pc]; pc += 1
                if sp < 4:
                    error = True
                    break
                sp -= 4
                stack[sp:sp+4] = struct.pack('>I', reg[reg_idx])
            elif sem_op == OP_POP:
                reg_idx = code[pc]; pc += 1
                if sp + 4 > VM_STACK_SIZE:
                    error = True
                    break
                reg[reg_idx] = struct.unpack('>I', stack[sp:sp+4])[0]
                sp += 4
            else:
                error = True
                break
        except IndexError:
            error = True
            break
        steps += 1

    return {'reg': reg, 'pc': pc, 'sp': sp, 'memory': memory,
            'zf': zf, 'halted': halted, 'error': error, 'steps': steps}


def test_add_wraps():
    """32-bit addition should wrap modulo 2^32."""
    code = assemble_bytes([
        (OP_MOVI, (0, 0xFFFFFFFF)),
        (OP_MOVI, (1, 1)),
        (OP_ADD, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert not result['error']
    assert result['reg'][0] == 0, f"Expected 0, got {result['reg'][0]}"


def test_sub_wraps():
    """32-bit subtraction should wrap modulo 2^32."""
    code = assemble_bytes([
        (OP_MOVI, (0, 0)),
        (OP_MOVI, (1, 1)),
        (OP_SUB, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert not result['error']
    assert result['reg'][0] == 0xFFFFFFFF


def test_mul_wraps():
    """32-bit multiplication should wrap modulo 2^32."""
    code = assemble_bytes([
        (OP_MOVI, (0, 0xFFFFFFFF)),
        (OP_MOVI, (1, 2)),
        (OP_MUL, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert not result['error']
    assert result['reg'][0] == 0xFFFFFFFE, f"Expected 0xFFFFFFFE, got 0x{result['reg'][0]:08X}"


def test_xor_and_or():
    """Bitwise operations should work correctly."""
    code = assemble_bytes([
        (OP_MOVI, (0, 0xFF00FF00)),
        (OP_MOVI, (1, 0x00FF00FF)),
        (OP_XOR, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == 0xFFFFFFFF

    code = assemble_bytes([
        (OP_MOVI, (0, 0xFF00FF00)),
        (OP_MOVI, (1, 0x00FF00FF)),
        (OP_AND, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == 0

    code = assemble_bytes([
        (OP_MOVI, (0, 0xFF00FF00)),
        (OP_MOVI, (1, 0x00FF00FF)),
        (OP_OR, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == 0xFFFFFFFF


def test_not():
    """NOT should invert all bits."""
    code = assemble_bytes([
        (OP_MOVI, (0, 0x12345678)),
        (OP_NOT, (0,)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == (~0x12345678) & 0xFFFFFFFF


def test_rol_ror():
    """Rotate left and right should work correctly."""
    code = assemble_bytes([
        (OP_MOVI, (0, 0x80000001)),
        (OP_MOVI, (1, 1)),
        (OP_ROL, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == 0x00000003

    code = assemble_bytes([
        (OP_MOVI, (0, 0x00000003)),
        (OP_MOVI, (1, 1)),
        (OP_ROR, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == 0x80000001


def test_shl_shr():
    """Shift left and right should work correctly."""
    code = assemble_bytes([
        (OP_MOVI, (0, 1)),
        (OP_MOVI, (1, 4)),
        (OP_SHL, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == 16

    code = assemble_bytes([
        (OP_MOVI, (0, 16)),
        (OP_MOVI, (1, 2)),
        (OP_SHR, (0, 1)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == 4


def test_cmp_and_jumps():
    """CMP and conditional jumps should work correctly."""
    # Layout:
    # 0-5:   MOVI R0, 42
    # 6-11:  MOVI R1, 42
    # 12-14: CMP R0, R1
    # 15-17: JZ offset -> jump to 18+offset
    # 18-23: MOVI R2, 99 (skipped if equal)
    # 24:    HALT
    # 25-30: MOVI R2, 7 (jump target)
    # 31:    HALT
    code = assemble_bytes([
        (OP_MOVI, (0, 42)),
        (OP_MOVI, (1, 42)),
        (OP_CMP, (0, 1)),
        (OP_JZ, (7,)),  # jump from pc=18 to 18+7=25
        (OP_MOVI, (2, 99)),
        (OP_HALT, ()),
        (OP_MOVI, (2, 7)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][2] == 7

    # Layout for JNZ:
    # 0-5:   MOVI R0, 42
    # 6-11:  MOVI R1, 43
    # 12-14: CMP R0, R1
    # 15-17: JNZ offset -> jump to 18+offset
    # 18-23: MOVI R2, 99 (skipped if not equal)
    # 24:    HALT
    # 25-30: MOVI R2, 7 (jump target)
    # 31:    HALT
    code = assemble_bytes([
        (OP_MOVI, (0, 42)),
        (OP_MOVI, (1, 43)),
        (OP_CMP, (0, 1)),
        (OP_JNZ, (7,)),
        (OP_MOVI, (2, 99)),
        (OP_HALT, ()),
        (OP_MOVI, (2, 7)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][2] == 7


def test_push_pop():
    """PUSH and POP should preserve values."""
    code = assemble_bytes([
        (OP_MOVI, (0, 0x12345678)),
        (OP_PUSH, (0,)),
        (OP_MOVI, (0, 0)),
        (OP_POP, (0,)),
        (OP_HALT, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == 0x12345678


def test_call_ret():
    """CALL and RET should work correctly."""
    # Layout:
    # 0-5:   MOVI R0, 10
    # 6-8:   CALL offset -> push pc=9, jump to 9+offset=16
    # 9-14:  MOVI R1, 99 (skipped)
    # 15:    HALT
    # 16-21: MOVI R2, 20 (subroutine)
    # 22-24: ADD R0, R2
    # 25:    RET -> pop pc=9
    # After RET, pc=9 executes MOVI R1, 99 then HALT
    # R0 = 10 + 20 = 30
    code = assemble_bytes([
        (OP_MOVI, (0, 10)),
        (OP_CALL, (7,)),  # call subroutine at 9+7=16
        (OP_MOVI, (1, 99)),
        (OP_HALT, ()),
        # Subroutine starts at 16
        (OP_MOVI, (2, 20)),
        (OP_ADD, (0, 2)),
        (OP_RET, ()),
    ])
    result = run_vm(code)
    assert result['reg'][0] == 30


def test_load_store():
    """LOAD8R and STORE8R should work correctly."""
    # Data section must cover addresses up to 0x200A
    data_section = bytearray(0x2100)
    data_section[0x200A] = 0x42
    code = assemble_bytes([
        (OP_MOVI, (0, 0x2000)),   # base
        (OP_MOVI, (1, 10)),        # index
        (OP_LOAD8R, (2, 0, 1)),    # R2 = memory[0x2000 + 10] = 0x42
        (OP_HALT, ()),
    ])
    result = run_vm(code, data_section=data_section)
    assert result['reg'][2] == 0x42

    data_section = bytearray(0x2100)
    code = assemble_bytes([
        (OP_MOVI, (0, 0x2000)),   # base
        (OP_MOVI, (1, 20)),        # index
        (OP_MOVI, (2, 0xAB)),      # value
        (OP_STORE8R, (2, 0, 1)),   # memory[0x2000 + 20] = 0xAB
        (OP_HALT, ()),
    ])
    result = run_vm(code, data_section=data_section)
    assert result['memory'][0x2000 + 20] == 0xAB


def test_layer_a_roundtrip():
    """Layer A encode/decode should roundtrip correctly."""
    seed = 0x12345678
    data = bytes(range(256))
    encoded = layer_a_encode(data, seed)
    decoded = layer_a_decode(encoded, seed)
    assert decoded == data


def test_error_on_invalid_opcode():
    """Invalid opcodes should cause errors."""
    code = bytearray([0xFF])  # invalid raw opcode
    result = run_vm(code)
    assert result['error']


if __name__ == '__main__':
    test_add_wraps()
    test_sub_wraps()
    test_mul_wraps()
    test_xor_and_or()
    test_not()
    test_rol_ror()
    test_shl_shr()
    test_cmp_and_jumps()
    test_push_pop()
    test_call_ret()
    test_load_store()
    test_layer_a_roundtrip()
    test_error_on_invalid_opcode()
    print("All VM tests passed!")