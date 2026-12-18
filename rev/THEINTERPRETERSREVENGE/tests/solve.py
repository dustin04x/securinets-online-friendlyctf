#!/usr/bin/env python3
"""
Independent author-side solver for The Interpreter's Revenge.

Operates ONLY on dist/interpreter. Does not import any generator tools,
does not hardcode the flag, tables, or expected output. Performs genuine
static recovery from the distributed ELF binary.

Usage: python3 tests/solve.py
"""
import struct
import sys
import os

# ---------------------------------------------------------------------------
# Layer A: position-dependent XOR + ROL8 (inverse)
# ---------------------------------------------------------------------------
def ror8(val, shift):
    shift &= 7
    if shift == 0:
        return val
    return ((val >> shift) | (val << (8 - shift))) & 0xFF

def layer_a_decode(data, seed):
    out = bytearray(len(data))
    for i in range(len(data)):
        mask = (seed + i * 0x3D + ((i >> 2) * 0x17)) & 0xFF
        rored = ror8(data[i], (i % 5) + 1)
        out[i] = rored ^ mask
    return bytes(out)

# ---------------------------------------------------------------------------
# ELF parsing: locate the .rodata section containing the blob
# ---------------------------------------------------------------------------
def parse_elf(elf_path):
    with open(elf_path, 'rb') as f:
        elf = f.read()

    # ELF header
    assert elf[:4] == b'\x7fELF', "Not an ELF file"
    ei_class = elf[4]  # 1=32-bit, 2=64-bit
    assert ei_class == 2, "Only 64-bit ELF supported"

    # e_shoff, e_shentsize, e_shnum, e_shstrndx (64-bit offsets)
    e_shoff = struct.unpack_from('<Q', elf, 0x28)[0]
    e_shentsize = struct.unpack_from('<H', elf, 0x3A)[0]
    e_shnum = struct.unpack_from('<H', elf, 0x3C)[0]
    e_shstrndx = struct.unpack_from('<H', elf, 0x3E)[0]

    # Read section headers
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from('<I', elf, off)[0]
        sh_type = struct.unpack_from('<I', elf, off + 4)[0]
        sh_flags = struct.unpack_from('<Q', elf, off + 0x8)[0]
        sh_addr = struct.unpack_from('<Q', elf, off + 0x10)[0]
        sh_offset = struct.unpack_from('<Q', elf, off + 0x18)[0]
        sh_size = struct.unpack_from('<Q', elf, off + 0x20)[0]
        sections.append({
            'name': sh_name, 'type': sh_type, 'flags': sh_flags,
            'addr': sh_addr, 'offset': sh_offset, 'size': sh_size,
        })

    # Section name string table
    shstrtab = sections[e_shstrndx]
    shstr_offset = shstrtab['offset']

    def sec_name(idx):
        end = elf.index(b'\x00', shstr_offset + idx)
        return elf[shstr_offset + idx:end].decode('ascii', errors='replace')

    # Find .rodata section (read-only data where the blob lives)
    rodata = None
    for sec in sections:
        name = sec_name(sec['name'])
        if name == '.rodata':
            rodata = sec
            break

    if rodata is None:
        raise RuntimeError("Could not find .rodata section")

    rodata_bytes = elf[rodata['offset']:rodata['offset'] + rodata['size']]
    return elf, rodata_bytes, sections, sec_name

# ---------------------------------------------------------------------------
# Blob format: magic(4) + version(2) + code_size(4) + data_size(4) + seed(4)
# ---------------------------------------------------------------------------
BLOB_MAGIC = 0x4952564D  # 'IRVM'
BLOB_VERSION = 1

def find_blob(data):
    """Scan data for the blob magic and parse the header."""
    for i in range(len(data) - 18):
        magic = struct.unpack_from('<I', data, i)[0]
        if magic == BLOB_MAGIC:
            version = struct.unpack_from('<H', data, i + 4)[0]
            if version != BLOB_VERSION:
                continue
            code_size = struct.unpack_from('<I', data, i + 6)[0]
            data_size = struct.unpack_from('<I', data, i + 10)[0]
            seed = struct.unpack_from('<I', data, i + 14)[0]
            if i + 18 + code_size + data_size <= len(data):
                return i, code_size, data_size, seed
    raise RuntimeError("Blob not found in .rodata")

# ---------------------------------------------------------------------------
# Opcode remapping (Layer B): raw = (semantic * 0x4D + 0xA3) % 256
# Inverse: semantic = (raw - 0xA3) * 0x85 % 256  (0x85 = inv(0x4D) mod 256)
# ---------------------------------------------------------------------------
def raw_to_semantic(raw):
    return ((raw - 0xA3) * 0x85) & 0xFF

# Instruction sizes by semantic opcode
INSTR_SIZE = {
    0x00: 1, 0x15: 1,   # HALT, RET
    0x0B: 2,             # NOT
    0x01: 6,             # MOVI
    0x03: 4, 0x04: 4,    # LOAD8R, STORE8R
    0x02: 3, 0x05: 3, 0x06: 3, 0x07: 3, 0x08: 3,
    0x09: 3, 0x0A: 3, 0x0C: 3, 0x0D: 3, 0x0E: 3, 0x0F: 3,
    0x10: 3,             # CMP
    0x11: 3, 0x12: 3, 0x13: 3, 0x14: 3,  # JMP, JZ, JNZ, CALL
    0x16: 2, 0x17: 2,    # PUSH, POP
}

OPCODE_NAMES = {
    0x00: "HALT", 0x01: "MOVI", 0x02: "MOV", 0x03: "LOAD8R", 0x04: "STORE8R",
    0x05: "ADD", 0x06: "SUB", 0x07: "MUL", 0x08: "XOR", 0x09: "AND",
    0x0A: "OR", 0x0B: "NOT", 0x0C: "ROL", 0x0D: "ROR", 0x0E: "SHL",
    0x0F: "SHR", 0x10: "CMP", 0x11: "JMP", 0x12: "JZ", 0x13: "JNZ",
    0x14: "CALL", 0x15: "RET", 0x16: "PUSH", 0x17: "POP",
}

def scan_instructions(code):
    """Scan code stream, apply Layer B inverse, return instruction list."""
    instrs = []
    pc = 0
    while pc < len(code):
        raw_op = code[pc]
        sem_op = raw_to_semantic(raw_op)
        code[pc] = sem_op  # patch in place
        size = INSTR_SIZE.get(sem_op, 1)
        instrs.append((pc, sem_op, code[pc+1:pc+size]))
        pc += size
    return instrs

# ---------------------------------------------------------------------------
# Disassembler
# ---------------------------------------------------------------------------
def disassemble(instrs):
    lines = []
    for addr, sem_op, operands in instrs:
        name = OPCODE_NAMES.get(sem_op, f"UNK_{sem_op:#x}")
        if sem_op == 0x01:  # MOVI reg, imm32
            reg = operands[0]
            imm = struct.unpack('<I', operands[1:5])[0]
            lines.append(f"  {addr:04x}: MOVI R{reg}, 0x{imm:08x}")
        elif sem_op == 0x02:  # MOV dst, src
            lines.append(f"  {addr:04x}: MOV R{operands[0]}, R{operands[1]}")
        elif sem_op in (0x03, 0x04):  # LOAD8R/STORE8R
            opname = "LOAD8R" if sem_op == 0x03 else "STORE8R"
            lines.append(f"  {addr:04x}: {opname} R{operands[0]}, R{operands[1]}, R{operands[2]}")
        elif sem_op in (0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
                        0x0C, 0x0D, 0x0E, 0x0F, 0x10):  # reg, reg
            opname = OPCODE_NAMES[sem_op]
            lines.append(f"  {addr:04x}: {opname} R{operands[0]}, R{operands[1]}")
        elif sem_op == 0x0B:  # NOT reg
            lines.append(f"  {addr:04x}: NOT R{operands[0]}")
        elif sem_op in (0x11, 0x12, 0x13, 0x14):  # JMP/JZ/JNZ/CALL rel16
            off = struct.unpack('<h', operands[:2])[0]
            target = addr + len(operands) + 2 + off
            opname = OPCODE_NAMES[sem_op]
            lines.append(f"  {addr:04x}: {opname} 0x{target:04x} (offset {off})")
        elif sem_op in (0x16, 0x17):  # PUSH/POP reg
            lines.append(f"  {addr:04x}: {OPCODE_NAMES[sem_op]} R{operands[0]}")
        else:  # HALT, RET
            lines.append(f"  {addr:04x}: {name}")
    return '\n'.join(lines)

# ---------------------------------------------------------------------------
# VM Emulator (for executing and observing)
# ---------------------------------------------------------------------------
VM_NUM_REGS = 16
VM_MEMORY_SIZE = 0x3000
VM_STACK_SIZE = 0x400
VM_INPUT_BASE = 0x1000
VM_SBOX_BASE = 0x2000
VM_TARGET_BASE = 0x2100
VM_PERM_BASE = 0x2128
VM_SHIFT_BASE = 0x2150
VM_FLAG_ADDR = 0x2190

def rol32(val, shift):
    shift &= 31
    if shift == 0:
        return val
    return ((val << shift) | (val >> (32 - shift))) & 0xFFFFFFFF

class SimpleVM:
    def __init__(self, code, data):
        self.reg = [0] * VM_NUM_REGS
        self.pc = 0
        self.sp = VM_STACK_SIZE
        self.memory = bytearray(VM_MEMORY_SIZE)
        self.stack = bytearray(VM_STACK_SIZE)
        self.zf = 0
        self.halted = False
        self.error = False
        self.memory[:len(data)] = data

    def set_input(self, data):
        self.memory[VM_INPUT_BASE:VM_INPUT_BASE + len(data)] = data

    def run(self, max_steps=1000000):
        steps = 0
        while not self.halted and not self.error and steps < max_steps:
            if self.pc >= len(self.code):
                self.error = True
                break
            raw_op = self.code[self.pc]
            sem_op = raw_to_semantic(raw_op)
            self.pc += 1

            try:
                if sem_op == 0x00:  # HALT
                    self.halted = True
                elif sem_op == 0x01:  # MOVI
                    reg = self.code[self.pc]; self.pc += 1
                    imm = struct.unpack('<I', self.code[self.pc:self.pc+4])[0]; self.pc += 4
                    self.reg[reg] = imm
                elif sem_op == 0x02:  # MOV
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = self.reg[src]
                elif sem_op == 0x03:  # LOAD8R
                    dst = self.code[self.pc]; self.pc += 1
                    base = self.code[self.pc]; self.pc += 1
                    idx = self.code[self.pc]; self.pc += 1
                    addr = self.reg[base] + self.reg[idx]
                    self.reg[dst] = self.memory[addr]
                elif sem_op == 0x04:  # STORE8R
                    src = self.code[self.pc]; self.pc += 1
                    base = self.code[self.pc]; self.pc += 1
                    idx = self.code[self.pc]; self.pc += 1
                    addr = self.reg[base] + self.reg[idx]
                    self.memory[addr] = self.reg[src] & 0xFF
                elif sem_op == 0x05:  # ADD
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = (self.reg[dst] + self.reg[src]) & 0xFFFFFFFF
                elif sem_op == 0x06:  # SUB
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = (self.reg[dst] - self.reg[src]) & 0xFFFFFFFF
                elif sem_op == 0x07:  # MUL
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = (self.reg[dst] * self.reg[src]) & 0xFFFFFFFF
                elif sem_op == 0x08:  # XOR
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = self.reg[dst] ^ self.reg[src]
                elif sem_op == 0x09:  # AND
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = self.reg[dst] & self.reg[src]
                elif sem_op == 0x0A:  # OR
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = self.reg[dst] | self.reg[src]
                elif sem_op == 0x0B:  # NOT
                    dst = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = (~self.reg[dst]) & 0xFFFFFFFF
                elif sem_op == 0x0C:  # ROL
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = rol32(self.reg[dst], self.reg[src])
                elif sem_op == 0x0D:  # ROR
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = rol32(self.reg[dst], -self.reg[src])
                elif sem_op == 0x0E:  # SHL
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = (self.reg[dst] << (self.reg[src] & 31)) & 0xFFFFFFFF
                elif sem_op == 0x0F:  # SHR
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    self.reg[dst] = (self.reg[dst] >> (self.reg[src] & 31)) & 0xFFFFFFFF
                elif sem_op == 0x10:  # CMP
                    dst = self.code[self.pc]; self.pc += 1
                    src = self.code[self.pc]; self.pc += 1
                    diff = (self.reg[dst] - self.reg[src]) & 0xFFFFFFFF
                    self.zf = 1 if diff == 0 else 0
                elif sem_op == 0x11:  # JMP
                    off = struct.unpack('<h', self.code[self.pc:self.pc+2])[0]; self.pc += 2
                    self.pc += off
                elif sem_op == 0x12:  # JZ
                    off = struct.unpack('<h', self.code[self.pc:self.pc+2])[0]; self.pc += 2
                    if self.zf:
                        self.pc += off
                elif sem_op == 0x13:  # JNZ
                    off = struct.unpack('<h', self.code[self.pc:self.pc+2])[0]; self.pc += 2
                    if not self.zf:
                        self.pc += off
                elif sem_op == 0x14:  # CALL
                    off = struct.unpack('<h', self.code[self.pc:self.pc+2])[0]; self.pc += 2
                    if self.sp < 4:
                        self.error = True; break
                    self.sp -= 4
                    self.stack[self.sp:self.sp+4] = struct.pack('>I', self.pc)
                    self.pc += off
                elif sem_op == 0x15:  # RET
                    if self.sp + 4 > VM_STACK_SIZE:
                        self.error = True; break
                    self.pc = struct.unpack('>I', self.stack[self.sp:self.sp+4])[0]
                    self.sp += 4
                elif sem_op == 0x16:  # PUSH
                    reg = self.code[self.pc]; self.pc += 1
                    if self.sp < 4:
                        self.error = True; break
                    self.sp -= 4
                    self.stack[self.sp:self.sp+4] = struct.pack('>I', self.reg[reg])
                elif sem_op == 0x17:  # POP
                    reg = self.code[self.pc]; self.pc += 1
                    if self.sp + 4 > VM_STACK_SIZE:
                        self.error = True; break
                    self.reg[reg] = struct.unpack('>I', self.stack[self.sp:self.sp+4])[0]
                    self.sp += 4
                else:
                    self.error = True
                    break
            except IndexError:
                self.error = True
                break
            steps += 1
        return steps

# ---------------------------------------------------------------------------
# Main solving routine
# ---------------------------------------------------------------------------
def solve():
    elf_path = os.path.join(os.path.dirname(__file__), '..', 'dist', 'interpreter')
    elf_path = os.path.abspath(elf_path)

    print(f"[*] Parsing ELF: {elf_path}")
    elf, rodata, sections, sec_name = parse_elf(elf_path)

    print("[*] Locating blob in .rodata...")
    blob_offset, code_size, data_size, seed = find_blob(rodata)
    blob = rodata[blob_offset:blob_offset + 18 + code_size + data_size]
    print(f"    Blob found at offset {blob_offset} in .rodata")
    print(f"    Seed: 0x{seed:08x}, Code size: {code_size}, Data size: {data_size}")

    print("[*] Decoding Layer A (code section)...")
    encoded_code = blob[18:18 + code_size]
    code = bytearray(layer_a_decode(encoded_code, seed))

    print("[*] Decoding Layer A (data section)...")
    encoded_data = blob[18 + code_size:18 + code_size + data_size]
    data = bytearray(layer_a_decode(encoded_data, seed))

    print("[*] Applying Layer B opcode remapping (code section)...")
    instrs = scan_instructions(code)

    print(f"    Recovered {len(instrs)} VM instructions")

    # Disassemble for analysis
    disasm = disassemble(instrs)
    print("\n[*] VM Disassembly:")
    print(disasm)

    # Extract tables from VM memory (data section starts at VM address 0x2000)
    # data_offset_in_memory = 0x2000
    sbox = bytes(data[0x000:0x100])
    target = bytes(data[0x100:0x128])
    perm = list(data[0x128:0x150])
    shift_table = list(data[0x150:0x178])

    # Verify SBOX is a bijection
    assert len(set(sbox)) == 256, "SBOX is not a bijection!"
    # Verify PERM is a bijection over 0-39
    assert sorted(perm) == list(range(40)), "PERM is not a bijection over 0-39!"

    print(f"[*] Extracted tables:")
    print(f"    SBOX[0]={sbox[0]}, SBOX[1]={sbox[1]}, ...")
    print(f"    TARGET[0]={target[0]}, TARGET[1]={target[1]}, ...")
    print(f"    PERM={perm[:10]}...")
    print(f"    SHIFT={shift_table[:10]}...")

    # Build inverse SBOX
    inv_sbox = [0] * 256
    for i, v in enumerate(sbox):
        inv_sbox[v] = i

    # -------------------------------------------------------------------
    # Reverse the validation transformation
    # Forward: y = TARGET[i], recover x
    #   u = inv_sbox[v] where v = ROR8(rotated, shift)
    #   rotated = ((y - offset) & 0xFF)
    #   v = ROR8(rotated, shift)
    #   u = inv_sbox[v]
    #   x = u XOR key
    #   key = (state ^ (i * 0x045D9F3B)) & 0xFF
    # -------------------------------------------------------------------
    state = 0x6D2B79F5
    flag_bytes = bytearray(40)

    for i in range(40):
        index = perm[i]
        y = target[i]
        shift = shift_table[i]

        # Reverse: y = (rotated + offset) & 0xFF
        offset = ((state >> 8) + i * 0x3D) & 0xFF
        rotated = (y - offset) & 0xFF

        # Reverse: rotated = ROL8(v, shift)  =>  v = ROR8(rotated, shift)
        v = ror8(rotated, shift)

        # Reverse: v = SBOX[u]  =>  u = inv_sbox[v]
        u = inv_sbox[v]

        # Reverse: key = (state ^ (i * 0x045D9F3B)) & 0xFF
        key = (state ^ (i * 0x045D9F3B)) & 0xFF

        # Reverse: u = x XOR key  =>  x = u XOR key
        x = u ^ key

        flag_bytes[index] = x

        # Update state (same as forward)
        state = (rol32((state + 0x9E3779B9 + y * 0x045D9F3B + i) & 0xFFFFFFFF, 7) ^ 0xA5A5A5A5)

    flag = bytes(flag_bytes).decode('ascii')
    print(f"\n[+] Recovered flag: {flag}")

    # Verify final state
    print(f"    Final state: 0x{state:08x}")

    # Dynamic confirmation: run the binary with the recovered flag
    import subprocess
    result = subprocess.run([elf_path], input=flag.encode(), capture_output=True)
    output = result.stdout.decode().strip()
    print(f"[*] Binary output: {output}")
    assert "Validation successful." in output, "Flag verification failed!"
    print("[+] Flag verified dynamically!")

    return flag

if __name__ == '__main__':
    flag = solve()
    print(f"\nFlag: {flag}")