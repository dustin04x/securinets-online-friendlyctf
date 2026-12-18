#!/usr/bin/env python3
"""Assembler for The Interpreter's Revenge custom VM (Hardened Edition)."""
import sys
import struct
from isa import (ISA, OPCODE_NAMES, reg_num, NUM_REGISTERS,
                 OP_HALT, OPTYPE_REG, OPTYPE_IMM32, OPTYPE_REL16)

class AssemblerError(Exception):
    pass

class Instruction:
    def __init__(self, opcode, operands, line=0, size=None):
        self.opcode = opcode
        self.operands = operands
        self.line = line
        self.size = size

    def encoded_size(self):
        if self.size:
            return self.size
        return ISA[self.opcode][2]

def parse_operand(tok, symbol_table=None):
    """Parse an operand token into (type, value)."""
    tok = tok.strip()
    if tok.startswith('R') and tok[1:].isdigit():
        r = int(tok[1:])
        if 0 <= r < NUM_REGISTERS:
            return ('reg', r)
    if tok.startswith('0x') or tok.startswith('0X'):
        return ('imm', int(tok, 16))
    if tok.isdigit() or (tok.startswith('-') and tok[1:].isdigit()):
        return ('imm', int(tok))
    if symbol_table and tok in symbol_table:
        return ('imm', symbol_table[tok])
    raise AssemblerError(f"Invalid operand: {tok}")

def assemble_line(tokens, line=0, symbol_table=None):
    """Assemble a single line into an Instruction object."""
    if not tokens:
        return None
    mnemonic = tokens[0].upper()
    opcode = None
    for op, name in OPCODE_NAMES.items():
        if name == mnemonic:
            opcode = op
            break
    if opcode is None:
        raise AssemblerError(f"Unknown mnemonic: {mnemonic}")

    info = ISA[opcode]
    expected_types = info[1]
    raw_operands = tokens[1:]

    if len(raw_operands) != len(expected_types):
        raise AssemblerError(
            f"{mnemonic} expects {len(expected_types)} operands, got {len(raw_operands)}"
        )

    operands = []
    for tok, exp_type in zip(raw_operands, expected_types):
        if exp_type == OPTYPE_REL16:
            operands.append(tok)  # Keep as label string for resolution
        else:
            typ, val = parse_operand(tok, symbol_table)
            if exp_type == OPTYPE_REG and typ != 'reg':
                raise AssemblerError(f"{mnemonic} expects register, got {tok}")
            if exp_type == OPTYPE_IMM32 and typ != 'imm':
                raise AssemblerError(f"{mnemonic} expects immediate, got {tok}")
            operands.append(val)

    return Instruction(opcode, operands, line=line)

def encode_instruction(instr, label_addresses=None, current_address=0):
    """Encode an instruction to bytes."""
    opcode = instr.opcode
    operands = instr.operands
    info = ISA[opcode]
    expected_types = info[1]

    buf = bytearray()
    buf.append(opcode)  # Semantic opcode (Layer B applied later)

    for val, exp_type in zip(operands, expected_types):
        if exp_type == OPTYPE_REG:
            buf.append(val)
        elif exp_type == OPTYPE_IMM32:
            buf.extend(struct.pack('<I', val & 0xFFFFFFFF))
        elif exp_type == OPTYPE_REL16:
            if isinstance(val, str):
                if label_addresses and val in label_addresses:
                    target = label_addresses[val]
                    instr_size = ISA[opcode][2]
                    offset = target - (current_address + instr_size)
                    if offset < -32768 or offset > 32767:
                        raise AssemblerError(f"Branch offset out of range: {offset}")
                    buf.extend(struct.pack('<h', offset))
                else:
                    raise AssemblerError(f"Undefined label: {val}")
            else:
                buf.extend(struct.pack('<h', val))

    return bytes(buf)

def assemble(source_lines):
    """Assemble source lines into a list of (address, Instruction) pairs."""
    instructions = []
    address = 0
    labels = {}

    for line_idx, line in enumerate(source_lines):
        for comment_char in ('#', ';'):
            if comment_char in line:
                line = line[:line.index(comment_char)]
        line = line.strip()
        if not line:
            continue

        # Handle equates: NAME = VALUE
        if '=' in line:
            first_tok = line.split()[0] if line.split() else ""
            is_mnemonic = first_tok.upper() in [OPCODE_NAMES[o] for o in OPCODE_NAMES]
            if not is_mnemonic:
                eq_idx = line.index('=')
                name = line[:eq_idx].strip()
                val_str = line[eq_idx + 1:].strip()
                try:
                    labels[name] = int(val_str, 0)
                except ValueError:
                    pass
                continue

        # Check for label definition
        if ':' in line and not line[0].isspace():
            colon_idx = line.index(':')
            label_name = line[:colon_idx].strip()
            rest = line[colon_idx + 1:].strip()
            labels[label_name] = address
            if rest:
                tokens = rest.replace(',', ' ').split()
                instr = assemble_line(tokens, line_idx, labels)
                if instr:
                    instructions.append((address, instr))
                    address += instr.encoded_size()
            continue

        tokens = line.replace(',', ' ').split()
        instr = assemble_line(tokens, line_idx, labels)
        if instr:
            instructions.append((address, instr))
            address += instr.encoded_size()

    # Second pass: encode instructions with label resolution
    code = bytearray()
    encoded_instructions = []

    for addr, instr in instructions:
        raw_bytes = encode_instruction(instr, labels, addr)
        mnemonic = OPCODE_NAMES[instr.opcode]
        encoded_instructions.append((addr, raw_bytes, mnemonic, instr.operands))
        code.extend(raw_bytes)

    return bytes(code), labels, encoded_instructions

def assemble_file(src_path, out_path=None):
    """Assemble a source file."""
    with open(src_path, 'r') as f:
        lines = f.readlines()
    code, labels, encoded = assemble(lines)
    if out_path:
        with open(out_path, 'wb') as f:
            f.write(code)
    return code, labels, encoded

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <source.asm> [output.bin]")
        sys.exit(1)
    src = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else None
    code, labels, encoded = assemble_file(src, out)
    print(f"Assembled {len(code)} bytes, {len(encoded)} instructions")
    for addr, raw, mnem, ops in encoded:
        ops_str = ', '.join(str(o) for o in ops)
        print(f"  {addr:04x}: {raw.hex():<16s} {mnem:8s} {ops_str}")