# Solution: Bro Thinks He's Him (Reverse Engineering)

**Challenge:** bro-thinks-hes-him  
**Category:** Reverse Engineering  
**Difficulty:** Easy  
**Points:** 100  
**Flag:** `SecurinetsISITCOM{br0_th1nk5_h3_1s_h1m}`

---

## What this challenge is about

You received a small Linux x86-64 binary (`dist/bro-thinks-hes-him`). It is a
"secure authentication system" that asks for a username and password. The real
password is not stored as plaintext — it is transformed with XOR, addition,
rotation, and more. Your job is to reverse the transformation, recover the
credentials, log in, and get the flag.

The binary is **unstripped with debug info**, so reversing is straightforward
with `strings`, `readelf`, `objdump`, and `gdb`.

---

## What you received (in `dist/`)

- `bro-thinks-hes-him` — the compiled ELF binary (unstripped, debug info kept).
- `README.txt` — the challenge description for players.

---

## Step-by-step solve

### Step 1 — Identify the binary

```bash
file dist/bro-thinks-hes-him
```

You should see an unstripped ELF executable.

### Step 2 — Look for readable strings

```bash
strings dist/bro-thinks-hes-him
```

There is no plaintext password or flag in the strings — they are transformed.

### Step 3 — Look at the symbols

```bash
readelf -sW dist/bro-thinks-hes-him | grep -E 'verify_|username_seed|reveal_flag|main'
```

You will see functions like:
- `main` — prompts for input and checks credentials
- `verify_credentials` — the REAL password check
- `username_seed` — derives a seed from the username
- `reveal_flag` — prints the flag after a successful login
- `verify_legacy_checksum`, `verify_admin_override`, `verify_military_crypto` — decoys (red herrings)

### Step 4 — Disassemble the real check

```bash
objdump -d -M intel dist/bro-thinks-hes-him
```

Look at `verify_credentials`. It does, per character position `i`:

1. `key = state ^ (0x5d * (i + 1)) ^ 0xa7`
2. `t1 = password[i] XOR key`
3. `t2 = (t1 + 0x23 + 7 * i) mod 256`
4. `rot = (state & 7) + (i & 7)`, mod 8
5. `t3 = rotl8(t2, rot)` (left rotate)
6. `target = t3 XOR 0xc3`  → compared against `g_target[i]`
7. `state = (state * 33 + target + i) mod 256`

The `g_target` array holds 15 transformed bytes (not plaintext). The state
starts as `username_seed("bro")`.

### Step 5 — Reverse the transformation

Since `g_target[i]` is known from the binary and the state evolution is
deterministic, you can invert each step:

1. `t3 = g_target[i] XOR 0xc3`
2. `t2 = rotr8(t3, rot)` (reverse rotate)
3. `t1 = (t2 - 0x23 - 7 * i) mod 256`
4. `password[i] = t1 XOR key`
5. Update state: `state = (state * 33 + g_target[i] + i) mod 256`

Walk through `i = 0 .. 14`. This yields the password:
`m4th_1s_h4rd_42`

The username is `bro`.

### Step 6 — Log in

Run the binary:

```bash
./dist/bro-thinks-hes-him
```

Enter:
- Username: `bro`
- Password: `m4th_1s_h4rd_42`

It will print the flag.

---

## Complete solver (Python)

`tests/solve.py` does the same reversal automatically and prints the flag:

```bash
python3 tests/solve.py
```

Output:

```
SecurinetsISITCOM{br0_th1nk5_h3_1s_h1m}
```

---

## Final flag

`SecurinetsISITCOM{br0_th1nk5_h3_1s_h1m}`
