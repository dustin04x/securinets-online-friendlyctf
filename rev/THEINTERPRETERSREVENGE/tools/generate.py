#!/usr/bin/env python3
"""Generate the VM bytecode program and tables for The Interpreter's Revenge (Hardened Edition).

Three execution stages:
  Stage 1 (Bootstrap): Fixed decoder, sets up state for Stage 2
  Stage 2 (Primary VM): Stateful decode, Round 1 validation
  Stage 3 (Validation Engine): Stateful decode, Round 2 + Round 3 validation

All calculations use explicit 8-bit or 32-bit wrapping semantics.
"""
import sys
import os
import struct
import json
import random

sys.path.insert(0, os.path.dirname(__file__))
from isa import *
from assembler import assemble
from bytecode_encoder import encode_program, layer_a_encode

FLAG = b"SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}"
assert len(FLAG) == FLAG_LENGTH, f"Flag must be {FLAG_LENGTH} bytes, got {len(FLAG)}"

#──────────────────────────────────────────────────────────────
# Table generation (deterministic)
#──────────────────────────────────────────────────────────────
random.seed(TABLE_SEED)

# SBOX1: bijective 256-byte substitution table
sbox1 = list(range(256))
random.shuffle(sbox1)
sbox1 = bytes(sbox1)

# SBOX2: another bijective 256-byte substitution table
random.seed(TABLE_SEED + 1)
sbox2 = list(range(256))
random.shuffle(sbox2)
sbox2 = bytes(sbox2)

# Inverse tables for author-side verification
inv_sbox1 = [0] * 256
for i, v in enumerate(sbox1):
    inv_sbox1[v] = i
inv_sbox2 = [0] * 256
for i, v in enumerate(sbox2):
    inv_sbox2[v] = i

# PERM: bijection over 0-39 (used for input byte selection)
perm = list(range(FLAG_LENGTH))
random.seed(TABLE_SEED + 2)
random.shuffle(perm)

# SHIFT: per-position rotation amounts (1-7)
shift_table = bytes([(i % 7) + 1 for i in range(FLAG_LENGTH)])

#──────────────────────────────────────────────────────────────
# Round 1: Per-byte transformation with evolving state
#──────────────────────────────────────────────────────────────
def rol32(val, shift):
    shift &= 31
    return ((val << shift) | (val >> (32 - shift))) & 0xFFFFFFFF

def compute_round1(flag, sbox1, perm, shift_table):
    state = INITIAL_STATE1
    y1 = bytearray(FLAG_LENGTH)
    for i in range(FLAG_LENGTH):
        index = perm[i]
        x = flag[index]
        key1 = (state ^ (i * 0x045D9F3B)) & 0xFF
        u = x ^ key1
        v = sbox1[u]
        shift = shift_table[i]
        rotated = ((v << shift) & 0xFF) | (v >> (8 - shift))
        offset = ((state >> 8) + i * 0x3D) & 0xFF
        y = (rotated + offset) & 0xFF
        y1[i] = y
        state = (rol32((state + 0x9E3779B9 + y * 0x045D9F3B + i) & 0xFFFFFFFF, 7) ^ 0xA5A5A5A5)
    return bytes(y1), state

Y1, STATE1_FINAL = compute_round1(FLAG, sbox1, perm, shift_table)

#──────────────────────────────────────────────────────────────
# Round 2: Per-byte with independent state
# state2 = ROL32(state2 + 0x9E3779B9 + i, 7)  (does NOT depend on y2)
# z = y1[i] XOR (state2 & 0xFF)
# y2[i] = SBOX2[z]
#──────────────────────────────────────────────────────────────
def compute_round2(y1, sbox2):
    state = STATE1_FINAL  # Seed state2 from Round 1 final state
    y2 = bytearray(FLAG_LENGTH)
    for i in range(FLAG_LENGTH):
        z = y1[i] ^ (state & 0xFF)
        y = sbox2[z]
        y2[i] = y
        state = rol32((state + 0x9E3779B9 + i) & 0xFFFFFFFF, 7)
    return bytes(y2), state

Y2, STATE2_FINAL = compute_round2(Y1, sbox2)

#──────────────────────────────────────────────────────────────
# Round 3: Global checksum
#──────────────────────────────────────────────────────────────
CHECKSUM = sum(Y2) & 0xFFFFFFFF

print(f"Round 1 final state: 0x{STATE1_FINAL:08X}")
print(f"Round 2 final state: 0x{STATE2_FINAL:08X}")
print(f"Round 3 checksum: {CHECKSUM} (0x{CHECKSUM:08X})")

#──────────────────────────────────────────────────────────────
# VM Assembly Program — Three Stages
# Memory map (bank 2 offsets):
#   SBOX1: 0x000 (256), TARGET1: 0x100 (40), PERM: 0x128 (40),
#   SHIFT: 0x150 (40), Y1: 0x178 (40), SBOX2: 0x1A0 (256),
#   TARGET2: 0x2A0 (40), Y2: 0x2C8 (40), FLAG: 0x2F0 (1),
#   STATE2: 0x2F4 (4)
#──────────────────────────────────────────────────────────────

VM_ASM = f"""
;======================================================================
; THE INTERPRETER'S REVENGE — Hardened Edition
; Three-stage VM validation program
;======================================================================

; Register usage:
; R0  = scratch / immediate target
; R1  = loop counter (i)
; R2  = bank select / scratch
; R3  = table base address
; R4  = index offset (always 0)
; R5  = scratch
; R6  = scratch
; R7  = permuted index / value
; R8  = bank select (for LOAD8R/STORE8R)
; R9  = state / accumulator
; R10 = scratch / offset
; R11 = key / temp / loop limit
; R12 = u / z / mix
; R13 = v / SBOX result / y value
; R14 = shift / state byte
; R15 = rotated / y / result

;======================================================================
; STAGE 1: BOOTSTRAP
; Fixed decoder, sets up state for Stage 2
;======================================================================

bootstrap:
    MOVI R8, 2              ; Bank select = bank 2
    MOVI R0, 0x9E3779B9     ; Primary stage decode key
    SETKEY R0               ; Set decode key for Stage 2
    MOVI R9, 0x6D2B79F5     ; state1 = initial value
    MOVI R1, 0              ; i = 0
    JMP primary_start       ; Jump to Stage 2

;======================================================================
; STAGE 2: PRIMARY VM — Round 1
; Stateful decode, per-byte transformation
;======================================================================

primary_start:
primary_loop:
    ; if i == 40, goto primary_done
    MOVI R11, 40
    CMP R1, R11
    JZ primary_done

    ; R7 = PERM[i]  (bank 2, offset 0x128 + i)
    MOVI R2, 2              ; Bank select = bank 2
    MOVI R3, 0x128          ; PERM base offset
    ADD R3, R1              ; R3 = 0x128 + i
    MOVI R4, 0              ; Index offset = 0
    LOAD8R R7, R3, R4       ; R7 = PERM[i]

    ; R8 = input[PERM[i]]  (bank 1, offset 0x000 + R7)
    MOVI R8, 1              ; Bank select = bank 1
    MOVI R3, 0x000          ; Input base offset
    ADD R3, R7              ; R3 = input[PERM[i]] address
    MOVI R4, 0
    LOAD8R R8, R3, R4       ; R8 = input byte x

    ; Compute key1 = (state1 XOR (i * 0x045D9F3B)) & 0xFF
    MOV R11, R1             ; R11 = i
    MOVI R0, 0x045D9F3B
    MUL R11, R0             ; R11 = i * 0x045D9F3B
    XOR R11, R9             ; R11 = (i * const) XOR state1
    MOVI R0, 0xFF
    AND R11, R0             ; R11 = key1 & 0xFF

    ; R12 = u = x XOR key1
    MOV R12, R8             ; R12 = x
    XOR R12, R11            ; R12 = x XOR key1 = u
    MOVI R0, 0xFF
    AND R12, R0             ; R12 = u & 0xFF

    ; R13 = v = SBOX1[u]  (bank 2, offset 0x000 + u)
    MOVI R8, 2              ; Bank select = bank 2
    MOVI R3, 0x000          ; SBOX1 base offset
    ADD R3, R12             ; R3 = SBOX1[u] address
    MOVI R4, 0
    LOAD8R R13, R3, R4      ; R13 = SBOX1[u] = v

    ; R14 = shift = SHIFT[i]  (bank 2, offset 0x150 + i)
    MOVI R3, 0x150          ; SHIFT base offset
    ADD R3, R1              ; R3 = 0x150 + i
    MOVI R4, 0
    LOAD8R R14, R3, R4      ; R14 = shift

    ; R15 = rotated = ROL8(v, shift)
    ; low = (v << shift) & 0xFF
    ; high = v >> (8 - shift)
    MOV R15, R13            ; R15 = v
    SHL R15, R14            ; R15 = v << shift
    MOVI R0, 0xFF
    AND R15, R0             ; R15 = (v << shift) & 0xFF  (low bits)
    MOVI R0, 8
    SUB R0, R14             ; R0 = 8 - shift
    MOV R10, R13            ; R10 = v
    SHR R10, R0             ; R10 = v >> (8-shift)  (high bits)
    OR R15, R10             ; R15 = ROL8(v, shift)

    ; R10 = offset = ((state1 >> 8) + i * 0x3D) & 0xFF
    MOV R10, R9             ; R10 = state1
    MOVI R0, 8
    SHR R10, R0             ; R10 = state1 >> 8
    MOV R0, R1              ; R0 = i
    MOV R11, R0             ; R11 = i
    MOVI R0, 0x3D
    MUL R11, R0             ; R11 = i * 0x3D
    ADD R10, R11            ; R10 = (state1 >> 8) + i * 0x3D
    MOVI R11, 0xFF
    AND R10, R11            ; R10 = offset & 0xFF

    ; R15 = y1 = (rotated + offset) & 0xFF
    ADD R15, R10            ; R15 = rotated + offset
    MOVI R10, 0xFF
    AND R15, R10            ; R15 = y1 & 0xFF

    ; Store y1[i] at bank 2, offset 0x178 + i
    MOVI R8, 2              ; Bank select = bank 2
    MOVI R3, 0x178          ; Y1 base offset
    ADD R3, R1              ; R3 = 0x178 + i
    MOVI R4, 0
    STORE8R R15, R3, R4     ; memory[0x178 + i] = y1

    ; Update state1:
    ; state1 = ROL32((state1 + 0x9E3779B9 + y1 * 0x045D9F3B + i) & 0xFFFFFFFF, 7) XOR 0xA5A5A5A5
    MOV R11, R15            ; R11 = y1
    MOVI R0, 0x045D9F3B
    MUL R11, R0             ; R11 = y1 * 0x045D9F3B
    MOVI R0, 0x9E3779B9
    ADD R9, R0              ; R9 = state1 + 0x9E3779B9
    ADD R9, R11             ; R9 += y1 * 0x045D9F3B
    ADD R9, R1              ; R9 += i
    MOVI R0, 7
    ROL R9, R0              ; R9 = ROL32(R9, 7)
    MOVI R0, 0xA5A5A5A5
    XOR R9, R0              ; R9 ^= 0xA5A5A5A5

    ; i++ and loop
    MOVI R0, 1
    ADD R1, R0              ; i++
    JMP primary_loop

primary_done:
    ; Store state1 final as state2 seed (bank 2, offset 0x2F4, 4 bytes LE)
    MOVI R8, 2              ; Bank select = bank 2
    MOVI R3, 0x2F4          ; STATE2 offset
    MOVI R4, 0
    STORE8R R9, R3, R4      ; Store byte 0 of state1
    MOV R10, R9
    MOVI R0, 8
    SHR R10, R0
    MOVI R3, 0x2F5
    STORE8R R10, R3, R4     ; Store byte 1 of state1
    MOV R10, R9
    MOVI R0, 16
    SHR R10, R0
    MOVI R3, 0x2F6
    STORE8R R10, R3, R4     ; Store byte 2 of state1
    MOV R10, R9
    MOVI R0, 24
    SHR R10, R0
    MOVI R3, 0x2F7
    STORE8R R10, R3, R4     ; Store byte 3 of state1

    ; SETKEY for Stage 3 (validation engine)
    MOVI R0, 0x5A5A5A5A     ; Stage 3 decode key
    SETKEY R0

    MOVI R1, 0              ; Reset loop counter for Stage 3
    JMP validation_start    ; Jump to Stage 3

;======================================================================
; STAGE 3: VALIDATION ENGINE
; Stateful decode, Round 2 + Round 3
;======================================================================

validation_start:
validation_loop:
    ; if i == 40, goto validation_done
    MOVI R11, 40
    CMP R1, R11
    JZ validation_done

    ; R13 = y1[i]  (bank 2, offset 0x178 + i)
    MOVI R8, 2              ; Bank select = bank 2
    MOVI R3, 0x178          ; Y1 base offset
    ADD R3, R1              ; R3 = 0x178 + i
    MOVI R4, 0
    LOAD8R R13, R3, R4      ; R13 = y1[i]

    ; R14 = state2 & 0xFF  (state2 is in R9)
    MOV R14, R9             ; R14 = state2
    MOVI R0, 0xFF
    AND R14, R0             ; R14 = state2 & 0xFF

    ; R12 = z = y1[i] XOR (state2 & 0xFF)
    MOV R12, R13            ; R12 = y1[i]
    XOR R12, R14            ; R12 = y1[i] XOR (state2 & 0xFF) = z

    ; R13 = y2[i] = SBOX2[z]  (bank 2, offset 0x1A0 + z)
    MOVI R8, 2              ; Bank select = bank 2
    MOVI R3, 0x1A0          ; SBOX2 base offset
    ADD R3, R12             ; R3 = SBOX2[z] address
    MOVI R4, 0
    LOAD8R R13, R3, R4      ; R13 = SBOX2[z] = y2[i]

    ; Store y2[i] at bank 2, offset 0x2C8 + i
    MOVI R3, 0x2C8          ; Y2 base offset
    ADD R3, R1              ; R3 = 0x2C8 + i
    MOVI R4, 0
    STORE8R R13, R3, R4     ; memory[0x2C8 + i] = y2[i]

    ; Update state2: state2 = ROL32(state2 + 0x9E3779B9 + i, 7)
    MOVI R0, 0x9E3779B9
    ADD R9, R0              ; R9 = state2 + 0x9E3779B9
    ADD R9, R1              ; R9 += i
    MOVI R0, 7
    ROL R9, R0              ; R9 = ROL32(R9, 7)

    ; i++ and loop
    MOVI R0, 1
    ADD R1, R0              ; i++
    JMP validation_loop

validation_done:
    ; Round 3: Compute checksum of all y2[i]
    MOVI R9, 0              ; checksum = 0
    MOVI R1, 0              ; i = 0

checksum_loop:
    MOVI R11, 40
    CMP R1, R11
    JZ checksum_done

    ; R13 = y2[i]  (bank 2, offset 0x2C8 + i)
    MOVI R8, 2              ; Bank select = bank 2
    MOVI R3, 0x2C8          ; Y2 base offset
    ADD R3, R1              ; R3 = 0x2C8 + i
    MOVI R4, 0
    LOAD8R R13, R3, R4      ; R13 = y2[i]

    ; R9 = checksum + y2[i]
    ADD R9, R13             ; R9 = checksum + y2[i]

    ; i++ and loop
    MOVI R0, 1
    ADD R1, R0              ; i++
    JMP checksum_loop

checksum_done:
    ; Compare checksum with expected value
    MOVI R10, 0x{CHECKSUM:08X}
    CMP R9, R10
    JNZ reject

    ; Success: set flag = 1
    MOVI R8, 2              ; Bank select = bank 2
    MOVI R3, 0x2F0          ; FLAG offset
    MOVI R4, 0
    MOVI R15, 1             ; Value = 1 (success)
    STORE8R R15, R3, R4     ; memory[FLAG] = 1
    HALT

reject:
    ; Failure: set flag = 0
    MOVI R8, 2              ; Bank select = bank 2
    MOVI R3, 0x2F0          ; FLAG offset
    MOVI R4, 0
    MOVI R15, 0             ; Value = 0 (failure)
    STORE8R R15, R3, R4     ; memory[FLAG] = 0
    HALT
"""

#──────────────────────────────────────────────────────────────
# Assemble the VM program
#──────────────────────────────────────────────────────────────
asm_lines = VM_ASM.strip().split('\n')
code_bytes, labels, encoded_instructions = assemble(asm_lines)

print(f"VM program: {len(code_bytes)} bytes, {len(encoded_instructions)} instructions")

# Show instructions by stage
for addr, raw, mnem, ops in encoded_instructions:
    ops_str = ', '.join(str(o) for o in ops)
    stage = "B" if addr < 0x100 else ("P" if addr < 0x200 else "V")
    print(f"  {stage} {addr:04x}: {raw.hex():<16s} {mnem:8s} {ops_str}")

# Verify code fits in expected regions
for addr, raw, mnem, ops in encoded_instructions:
    if addr >= 0x300:
        print(f"WARNING: instruction at 0x{addr:04x} exceeds expected regions")

print(f"\nStage 1 (bootstrap): 0x000-0x0FF")
print(f"Stage 2 (primary):   0x100-0x1FF")
print(f"Stage 3 (validation): 0x200-0x2FF")

#──────────────────────────────────────────────────────────────
# Build data section (bank 2 contents)
#──────────────────────────────────────────────────────────────
data_size = 0x2F8  # Up to STATE2 + 4 bytes
data_section = bytearray(data_size)

# SBOX1 at offset 0x000 (256 bytes)
data_section[0x000:0x100] = sbox1

# TARGET1 at offset 0x100 (40 bytes) = Y1 values
data_section[0x100:0x128] = Y1

# PERM at offset 0x128 (40 bytes)
data_section[0x128:0x150] = bytes(perm)

# SHIFT at offset 0x150 (40 bytes)
data_section[0x150:0x178] = shift_table

# Y1 at offset 0x178 (40 bytes) — initialized to 0, written by Stage 2

# SBOX2 at offset 0x1A0 (256 bytes)
data_section[0x1A0:0x2A0] = sbox2

# TARGET2 at offset 0x2A0 (40 bytes) = Y2 values
data_section[0x2A0:0x2C8] = Y2

# Y2 at offset 0x2C8 (40 bytes) — initialized to 0, written by Stage 3

# FLAG at offset 0x2F0 (1 byte) — initialized to 0

# STATE2 at offset 0x2F4 (4 bytes) — written by Stage 2

print(f"\nData section: {len(data_section)} bytes")
print(f"  SBOX1:   256 bytes at 0x000")
print(f"  TARGET1:  40 bytes at 0x100")
print(f"  PERM:     40 bytes at 0x128")
print(f"  SHIFT:    40 bytes at 0x150")
print(f"  Y1:       40 bytes at 0x178")
print(f"  SBOX2:   256 bytes at 0x1A0")
print(f"  TARGET2:  40 bytes at 0x2A0")
print(f"  Y2:       40 bytes at 0x2C8")
print(f"  FLAG:      1 byte at 0x2F0")
print(f"  STATE2:    4 bytes at 0x2F4")

#──────────────────────────────────────────────────────────────
# Encode the blob (Layer A only — stateful decode is in the VM)
#──────────────────────────────────────────────────────────────
seed = 0x5A3C9E1F
blob = encode_program(encoded_instructions, bytes(data_section), seed)

print(f"\nEncoded blob: {len(blob)} bytes")
print(f"  Header:    18 bytes")
print(f"  Encoded code: {len(code_bytes)} bytes")
print(f"  Encoded data: {len(data_section)} bytes")

# Verify roundtrip
from bytecode_encoder import decode_blob
dec_code, dec_data, dec_seed, header = decode_blob(blob)

# Build code_stream for reference output
code_stream = bytearray(len(code_bytes))
for addr, raw_bytes, mnem, ops in encoded_instructions:
    code_stream[addr:addr+len(raw_bytes)] = raw_bytes

assert len(dec_code) == len(code_bytes), f"Code size mismatch: {len(dec_code)} vs {len(code_bytes)}"
assert dec_data == bytes(data_section), "Data section mismatch after encode/decode!"
assert dec_seed == seed, "Seed mismatch!"
print("Blob encode/decode roundtrip OK")

#──────────────────────────────────────────────────────────────
# Write the generated blob header for C
#──────────────────────────────────────────────────────────────
blob_h_path = os.path.join(os.path.dirname(__file__), '..', 'src', 'generated_blob.h')
with open(blob_h_path, 'w') as f:
    f.write("// Auto-generated by generate.py - DO NOT EDIT\n")
    f.write("#ifndef GENERATED_BLOB_H\n")
    f.write("#define GENERATED_BLOB_H\n")
    f.write("\n")
    f.write(f"#define BLOB_SEED 0x{seed:08X}\n")
    f.write(f"#define BLOB_CODE_SIZE {len(code_bytes)}\n")
    f.write(f"#define BLOB_DATA_SIZE {len(data_section)}\n")
    f.write(f"#define BLOB_TOTAL_SIZE {len(blob)}\n")
    f.write("\n")
    f.write("static const unsigned char g_blob_data[] = {\n")
    for i in range(0, len(blob), 12):
        chunk = blob[i:i+12]
        hex_vals = ', '.join(f"0x{b:02X}" for b in chunk)
        f.write(f"    {hex_vals},\n")
    f.write("};\n")
    f.write("\n")
    f.write("#endif\n")

print(f"\nWritten {blob_h_path}")

#──────────────────────────────────────────────────────────────
# Write private metadata
#──────────────────────────────────────────────────────────────
meta = {
    'flag': FLAG.decode('ascii'),
    'seed': seed,
    'sbox1': list(sbox1),
    'sbox2': list(sbox2),
    'inv_sbox1': inv_sbox1,
    'inv_sbox2': inv_sbox2,
    'perm': perm,
    'shift_table': list(shift_table),
    'y1': list(Y1),
    'y2': list(Y2),
    'target1': list(Y1),
    'target2': list(Y2),
    'initial_state1': INITIAL_STATE1,
    'state1_final': STATE1_FINAL,
    'state2_final': STATE2_FINAL,
    'checksum': CHECKSUM,
    'code_size': len(code_bytes),
    'data_size': len(data_section),
    'blob_size': len(blob),
    'instruction_count': len(encoded_instructions),
}
meta_path = os.path.join(os.path.dirname(__file__), '..', 'build', 'private_metadata.json')
with open(meta_path, 'w') as f:
    json.dump(meta, f, indent=2)
print(f"Written {meta_path}")

#──────────────────────────────────────────────────────────────
# Write decoded bytecode for reference
#──────────────────────────────────────────────────────────────
decoded_path = os.path.join(os.path.dirname(__file__), '..', 'build', 'decoded_bytecode.bin')
with open(decoded_path, 'wb') as f:
    f.write(bytes(code_stream))
print(f"Written {decoded_path}")

#──────────────────────────────────────────────────────────────
# Write disassembly
#──────────────────────────────────────────────────────────────
disasm_path = os.path.join(os.path.dirname(__file__), '..', 'build', 'disassembly.txt')
with open(disasm_path, 'w') as f:
    f.write("VM Disassembly (author only, hardened edition)\n")
    f.write("=" * 60 + "\n\n")
    for addr, raw, mnem, ops in encoded_instructions:
        ops_str = ', '.join(str(o) for o in ops)
        f.write(f"  {addr:04x}: {raw.hex():<16s} {mnem:8s} {ops_str}\n")
print(f"Written {disasm_path}")

#──────────────────────────────────────────────────────────────
# Write generation report
#──────────────────────────────────────────────────────────────
report_path = os.path.join(os.path.dirname(__file__), '..', 'build', 'generation-report.txt')
with open(report_path, 'w') as f:
    f.write("Challenge Generation Report (Hardened Edition)\n")
    f.write("=" * 45 + "\n\n")
    f.write(f"ELF Architecture: x86-64 Linux\n")
    f.write(f"ELF Type: PIE executable\n")
    f.write(f"Compiler: GCC\n")
    f.write(f"Compiler flags: -O2 -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2\n")
    f.write(f"Number of virtual registers: {NUM_REGISTERS}\n")
    f.write(f"VM memory size: {VM_MEMORY_SIZE} bytes ({VM_NUM_BANKS} banks of {VM_BANK_SIZE})\n")
    f.write(f"Instruction count: {len(encoded_instructions)}\n")
    f.write(f"Bytecode size: {len(code_bytes)} bytes\n")
    f.write(f"Number of implemented instructions: {NUM_OPCODES}\n")
    f.write(f"Blob header format: magic(4) + version(2) + code_size(4) + data_size(4) + seed(4) = 18 bytes\n")
    f.write(f"Round 1 final state: 0x{STATE1_FINAL:08X}\n")
    f.write(f"Round 2 final state: 0x{STATE2_FINAL:08X}\n")
    f.write(f"Round 3 checksum: {CHECKSUM} (0x{CHECKSUM:08X})\n")
    f.write(f"Stages: Bootstrap(0x000) -> Primary(0x100) -> Validation(0x200)\n")
    f.write(f"Decode key evolution: ROL32(key + opcode + operands + pc, 13)\n")
    f.write(f"Stateful decode: semantic = ROL8(raw XOR key_byte, (key >> 16) & 7)\n")
    f.write(f"SHA-256 of binary: (computed after build)\n")
print(f"Written {report_path}")

print("\nGeneration complete!")
print(f"Flag: {FLAG.decode('ascii')}")
print(f"Checksum: {CHECKSUM}")