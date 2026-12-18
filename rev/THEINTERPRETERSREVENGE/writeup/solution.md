# The Interpreter's Revenge — Private Author Solution

**AUTHOR ONLY — DO NOT DISTRIBUTE**

## Challenge Overview

- **Name:** The Interpreter's Revenge
- **Category:** Reverse Engineering
- **Difficulty:** Very Hard (500 points)
- **Author:** dustin04x
- **Flag:** `SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}` (40 bytes)

The participant receives a single stripped x86-64 Linux ELF (`dist/interpreter`)
containing an embedded custom virtual machine. The VM validates a 40-byte flag
through a stateful transformation. The flag is not stored as plaintext anywhere
in the binary.

---

## 1. ELF Inspection

The distributed binary is a stripped, position-independent x86-64 ELF.

### Basic properties

```
$ file dist/interpreter
ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked,
interpreter /lib64/ld-linux-x86-64.so.2, stripped

$ readelf -h dist/interpreter
Type: DYN (Position-Independent Executable file)
Machine: Advanced Micro Devices X86-64
Entry point: 0x1480
```

### Sections of interest

The `.rodata` section (at file offset 0x2000, size 1116 bytes) contains the
encoded VM blob. The blob magic `0x4952564D` (`'IRVM'` little-endian) is found
at `.rodata+0x60`.

### Imported functions

`fgets`, `puts`, `__printf_chk`, `free`, `fflush`, `strlen`, `stdout`, `malloc`,
`memset`, `memcpy`, `fwrite`, `__stack_chk_fail` — standard C I/O and memory
functions. No anti-debugging, no ptrace, no network.

---

## 2. Blob Extraction

### Blob header format (18 bytes)

| Offset | Size | Field | Description |
|--------|------|-------|-------------|
| 0x00   | 4    | Magic | `0x4952564D` ('IRVM') |
| 0x04   | 2    | Version | 1 |
| 0x06   | 4    | Code size | Encoded bytecode length |
| 0x0A   | 4    | Data size | VM memory initialization data length |
| 0x0E   | 4    | Seed | Layer A decoder seed |

### Blob contents (from the final binary)

- Seed: `0x5A3C9E1F`
- Code size: 644 bytes
- Data size: 404 bytes
- Total blob: 18 + 644 + 404 = 1066 bytes

The blob resides entirely within `.rodata`. No decoded bytecode or tables appear
elsewhere in the binary.

---

## 3. Bytecode Decoding

### Layer A: Position-dependent XOR + ROL8

**Encoding** (applied at build time):
```
mask = (seed + i * 0x3D + (i >> 2) * 0x17) & 0xFF
encoded[i] = ROL8(decoded[i] XOR mask, (i % 5) + 1)
```

**Decoding** (inverse, performed at runtime):
```
mask = (seed + i * 0x3D + (i >> 2) * 0x17) & 0xFF
rored = ROR8(encoded[i], (i % 5) + 1)
decoded[i] = rored XOR mask
```

Both code and data sections are decoded with Layer A using the same seed.

### Layer B: Opcode remapping

**Encoding** (semantic -> raw):
```
raw = (semantic * 0x4D + 0xA3) & 0xFF
```

**Decoding** (raw -> semantic):
```
semantic = (raw - 0xA3) * 0x85 & 0xFF   ; 0x85 = modular inverse of 0x4D mod 256
```

Only the opcode byte (first byte of each instruction) is remapped. Instruction
boundaries are determined by scanning the decoded code stream and using fixed
instruction sizes per opcode.

---

## 4. VM Architecture

### Registers
- 16 general-purpose registers (R0-R15), each 32 bits
- Arithmetic wraps modulo 2^32
- Register R0 is writable (no special zero register)

### Memory
- 12 KB byte-addressable little-endian VM memory
- Memory regions:
  - `0x1000`: Input buffer (40 bytes)
  - `0x2000`: SBOX (256 bytes)
  - `0x2100`: TARGET table (40 bytes)
  - `0x2128`: PERM table (40 bytes)
  - `0x2150`: SHIFT table (40 bytes)
  - `0x2190`: Flag result (1 byte, 0=fail, 1=success)

### Stack
- Separate 1 KB virtual stack
- Stack pointer grows downward
- PUSH/POP operate on 32-bit values
- CALL pushes return address, RET pops it

### Program Counter
- Byte-addressed virtual PC
- Variable-length instructions (1-6 bytes)
- Relative branch offsets (signed 16-bit)
- Branch targets validated against code size

### Flags
- Zero flag (ZF): set by CMP when operands are equal
- Used by JZ and JNZ conditional branches

---

## 5. Instruction Set (24 opcodes)

| Semantic | Raw | Mnemonic | Operands | Size | Description |
|----------|-----|----------|----------|------|-------------|
| 0x00 | computed | HALT | none | 1 | Stop execution |
| 0x01 | computed | MOVI | reg, imm32 | 6 | Load 32-bit immediate |
| 0x02 | computed | MOV | dst, src | 3 | Register copy |
| 0x03 | computed | LOAD8R | dst, base, idx | 4 | Load byte from memory[base+idx] |
| 0x04 | computed | STORE8R | src, base, idx | 4 | Store byte to memory[base+idx] |
| 0x05 | computed | ADD | dst, src | 3 | dst = (dst + src) mod 2^32 |
| 0x06 | computed | SUB | dst, src | 3 | dst = (dst - src) mod 2^32 |
| 0x07 | computed | MUL | dst, src | 3 | dst = (dst * src) mod 2^32 |
| 0x08 | computed | XOR | dst, src | 3 | dst = dst XOR src |
| 0x09 | computed | AND | dst, src | 3 | dst = dst AND src |
| 0x0A | computed | OR | dst, src | 3 | dst = dst OR src |
| 0x0B | computed | NOT | dst | 2 | dst = NOT dst |
| 0x0C | computed | ROL | dst, src | 3 | dst = ROL32(dst, src) |
| 0x0D | computed | ROR | dst, src | 3 | dst = ROR32(dst, src) |
| 0x0E | computed | SHL | dst, src | 3 | dst = dst << src |
| 0x0F | computed | SHR | dst, src | 3 | dst = dst >> src |
| 0x10 | computed | CMP | dst, src | 3 | ZF = (dst == src) |
| 0x11 | computed | JMP | rel16 | 3 | PC += offset |
| 0x12 | computed | JZ | rel16 | 3 | If ZF, PC += offset |
| 0x13 | computed | JNZ | rel16 | 3 | If !ZF, PC += offset |
| 0x14 | computed | CALL | rel16 | 3 | Push PC, PC += offset |
| 0x15 | computed | RET | none | 1 | Pop PC |
| 0x16 | computed | PUSH | reg | 2 | Push register |
| 0x17 | computed | POP | reg | 2 | Pop register |

Raw opcode = `(semantic * 0x4D + 0xA3) & 0xFF`.

---

## 6. Bytecode Program Structure

The VM program (~180 instructions) consists of:

### Main loop (executes 40 times, i = 0..39)

1. Load `PERM[i]` into R7
2. Load `input[PERM[i]]` into R8
3. Compute `key = (state XOR (i * 0x045D9F3B)) & 0xFF` via `compute_key`
4. Compute `u = x XOR key` into R12
5. Compute `v = SBOX[u]` via `apply_sbox`
6. Load `SHIFT[i]` into R14
7. Compute `rotated = ROL8(v, shift)` via `rol8_byte`
8. Compute `offset = ((state >> 8) + i * 0x3D) & 0xFF` via `compute_offset`
9. Compute `y = (rotated + offset) & 0xFF` via `compute_y`
10. Compare `y` with `TARGET[i]`; reject if mismatch
11. Update state via `update_state`
12. Increment i, loop

### Helper subroutines

- `compute_key` / `compute_key_multiply` / `compute_key_xor` / `compute_key_part2`
- `compute_perm_index` / `compute_shift` (table lookups)
- `apply_sbox_part1` / `apply_sbox_part2` (SBOX lookup)
- `rol8_byte_part1` / `rol8_byte_part2` (byte rotation)
- `compute_offset_part1` / `compute_offset_part2a` / `compute_offset_part2b`
- `compute_y_part1` / `compute_y_part2a` / `compute_y_part2b`
- `update_state_part1` / `update_state_part2`
- `verify_byte` (bounds checking)
- `load_input_byte_part1` / `load_input_byte_part2`

### Termination

- `reject`: sets `memory[0x2190] = 0`, HALT
- `loop_done`: checks final state against `0x5D7398B1`; if match, sets
  `memory[0x2190] = 1`, HALT

---

## 7. Tables

### SBOX (256 bytes, at VM 0x2000)

A bijective substitution table generated with `random.seed(0x1A2B3C4D)`.
Not an identity permutation. Verified: `len(set(sbox)) == 256`.

### TARGET (40 bytes, at VM 0x2100)

Derived from the exact flag using the forward transformation. Each `TARGET[i]`
is the expected output value for position `i`.

### PERM (40 bytes, at VM 0x2128)

A bijection over indices 0-39. `PERM[i] = (13 * i + 7) % 40` was NOT used;
instead a random shuffle with the same seed was used. Verified:
`sorted(perm) == list(range(40))`.

### SHIFT (40 bytes, at VM 0x2150)

`SHIFT[i] = (i % 7) + 1` for i = 0..39.

---

## 8. Validation Algorithm

### Forward transformation

Initial state: `state = 0x6D2B79F5`

For each position `i` from 0 to 39:

1. `index = PERM[i]`
2. `x = input[index]`
3. `key = (state XOR (i * 0x045D9F3B)) & 0xFF`
4. `u = x XOR key`
5. `v = SBOX[u]`
6. `shift = SHIFT[i]`
7. `rotated = ROL8(v, shift)`
8. `offset = ((state >> 8) + i * 0x3D) & 0xFF`
9. `y = (rotated + offset) & 0xFF`
10. If `y != TARGET[i]`, reject
11. `state = ROL32((state + 0x9E3779B9 + y * 0x045D9F3B + i) & 0xFFFFFFFF, 7) XOR 0xA5A5A5A5`

After all 40 positions, check `state == 0x5D7398B1`.

### Reversibility

All operations before the comparison are invertible:
- XOR is self-inverse
- SBOX is bijective (inverse table exists)
- ROL8 is invertible via ROR8
- Modular addition is invertible via modular subtraction
- The state update is deterministic and invertible given the output `y`

### Mathematical inversion

For each position `i` from 0 to 39 (in order):

1. `index = PERM[i]`
2. `y = TARGET[i]`
3. `shift = SHIFT[i]`
4. `offset = ((state >> 8) + i * 0x3D) & 0xFF`
5. `rotated = (y - offset) & 0xFF`  (reverse modular addition)
6. `v = ROR8(rotated, shift)`  (reverse ROL8)
7. `u = inv_SBOX[v]`  (reverse SBOX lookup)
8. `key = (state XOR (i * 0x045D9F3B)) & 0xFF`
9. `x = u XOR key`  (reverse XOR)
10. `input[index] = x`
11. Update state using the same forward formula with the known `y`

---

## 9. Flag Recovery

Applying the inversion to the extracted tables yields:

```
input = SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}
```

Final state after processing all 40 bytes: `0x5D7398B1` (matches the expected
final state check).

---

## 10. Dynamic Confirmation

```
$ echo -n "SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}" | ./dist/interpreter
Enter flag:
>Validation successful.

$ echo -n "SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurX}" | ./dist/interpreter
Enter flag:
>Invalid input.
```

Only the exact 40-byte flag is accepted. All other inputs are rejected.

---

## 11. Reproducible Commands

### Extract blob from binary

```python
import struct
with open('dist/interpreter', 'rb') as f:
    elf = f.read()
# Parse ELF sections, find .rodata, locate blob magic 0x4952564D
# Decode Layer A, then Layer B, then disassemble
```

### Decode and solve

```python
# See tests/solve.py for the complete independent solver
python3 tests/solve.py
# Output: Recovered flag: SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}
```

---

## 12. Useful Analysis Commands

```bash
# ELF inspection
file dist/interpreter
readelf -h dist/interpreter
readelf -S dist/interpreter
readelf -l dist/interpreter
strings dist/interpreter
objdump -d -M intel dist/interpreter

# SHA-256
sha256sum dist/interpreter

# Run with test input
echo -n "test_input" | ./dist/interpreter
```

---

## 13. Difficulty Assessment

**Very Hard / 500 points**

The challenge requires:
1. ELF analysis to locate the embedded blob in `.rodata`
2. Reversing two encoding layers (position-dependent XOR+ROT, opcode permutation)
3. Reconstructing a 24-opcode custom VM from native code
4. Building a disassembler/emulator for the VM
5. Extracting SBOX, TARGET, PERM, and SHIFT tables from VM memory
6. Reversing a stateful transformation with modular arithmetic, rotations, and substitution
7. Mathematical inversion without brute force

No packing, anti-debugging, or decoy code is used. The difficulty comes
entirely from reconstructing the execution environment.

---

## 14. Verification Results

- [x] Correct flag accepted: `Validation successful.`
- [x] Wrong character rejected: `Invalid input.`
- [x] Wrong length rejected
- [x] Empty input rejected
- [x] Non-ASCII input rejected
- [x] No plaintext flag in binary
- [x] Binary is stripped (no .symtab)
- [x] Binary is PIE
- [x] Deterministic behavior
- [x] Clean-room solve recovers the exact flag
- [x] All 54 automated tests pass