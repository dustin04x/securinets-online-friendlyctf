# Solution: The Interpreter's Revenge (Reverse Engineering)

**Challenge:** THEINTERPRETERSREVENGE  
**Category:** Reverse Engineering  
**Difficulty:** Very Hard  
**Points:** 500  
**Flag:** `SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}`

---

## What this challenge is about

You received a single stripped Linux x86-64 ELF executable (`dist/interpreter`).
It contains an embedded **custom virtual machine (VM)**. The VM reads your input,
runs it through a stateful transformation, and accepts only one exact 40-byte
flag. The flag is not stored as plaintext anywhere in the binary.

This is a "reverse the VM" challenge: you must rebuild the VM's architecture,
decode its embedded bytecode, extract its secret tables, and mathematically
invert the validation to recover the flag.

---

## What you received (in `dist/`)

- `interpreter` — a stripped, position-independent x86-64 ELF executable.

---

## Step-by-step solve (high level)

This is a Very Hard challenge. The intended path is:

### Step 1 — Inspect the ELF

```bash
file dist/interpreter
readelf -h dist/interpreter
readelf -S dist/interpreter
strings dist/interpreter
sha256sum dist/interpreter
```

You will confirm it is a stripped PIE ELF with no useful strings (no plaintext
flag, no symbols). The secret is hidden inside the `.rodata` section as an
encoded blob.

### Step 2 — Find and extract the embedded blob

Inside `.rodata` there is a custom blob with magic `IRVM` (`0x4952564D`). It
contains:

- A seed
- An encoded code section (VM bytecode)
- An encoded data section (VM memory: SBOX, TARGET, PERM, SHIFT tables)

### Step 3 — Decode the blob (two encoding layers)

**Layer A:** position-dependent XOR + byte rotation. Reversible with the seed.

**Layer B:** opcode remapping (`raw = (semantic * 0x4D + 0xA3) & 0xFF`). The
inverse is `semantic = (raw - 0xA3) * 0x85 & 0xFF` (0x85 is the modular inverse
of 0x4D mod 256). Only the opcode byte of each instruction is remapped.

After both layers, you have the raw VM bytecode program.

### Step 4 — Reconstruct the VM architecture

The VM has:
- 16 general-purpose 32-bit registers (R0–R15)
- 12 KB byte-addressable memory (little-endian)
- A separate 1 KB virtual stack
- A program counter
- A zero flag (ZF) for conditional branches
- 24 opcodes (HALT, MOVI, MOV, LOAD8, STORE8, ADD, SUB, MUL, XOR, AND, OR,
  NOT, ROL, ROR, SHL, SHR, CMP, JMP, JZ, JNZ, CALL, RET, PUSH, POP)

### Step 5 — Disassemble the bytecode

Scan the decoded code stream, using fixed instruction sizes per opcode, to
disassemble the program into mnemonics. You will find:

- A main loop that runs 40 times (once per flag byte)
- Table lookups (SBOX, TARGET, PERM, SHIFT)
- Helper subroutines for key computation, SBOX application, rotation, etc.

### Step 6 — Extract the tables

From VM memory you can extract:
- **SBOX** — 256-byte bijective substitution table
- **TARGET** — 40 expected output bytes (one per flag position)
- **PERM** — 40-byte index permutation
- **SHIFT** — 40 rotation amounts

### Step 7 — Understand the validation algorithm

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
11. Update `state` deterministically

After all 40 positions, a final state check must match `0x5D7398B1`.

### Step 8 — Invert mathematically

Every operation is invertible:

1. `y = TARGET[i]`
2. `rotated = (y - offset) & 0xFF`  (reverse modular addition)
3. `v = ROR8(rotated, shift)`      (reverse rotate)
4. `u = inv_SBOX[v]`              (reverse SBOX — build the inverse table)
5. `key = (state XOR (i * 0x045D9F3B)) & 0xFF`
6. `x = u XOR key`                (reverse XOR)
7. `input[PERM[i]] = x`
8. Update state with the known `y`

Walking `i = 0 .. 39` recovers the full input:

```
SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}
```

---

## Verification

Run the binary with the recovered flag:

```bash
echo -n "SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}" | ./dist/interpreter
```

Output:

```
Validation successful.
```

Any other input prints `Invalid input.`

---

## Author-side solver

`tests/solve.py` is a clean-room independent solver that reads only
`dist/interpreter` and recovers the flag:

```bash
python3 tests/solve.py
```

Output:

```
Recovered flag: SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}
```

---

## Final flag

`SecurinetsISITCOM{v1rtu4l_m4ch1n3s_hurt}`
