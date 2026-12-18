# Solution: Prime Time (Crypto)

**Challenge:** flipthescript  
**Category:** Cryptography  
**Difficulty:** Easy–Medium  
**Points:** 150  
**Flag:** `SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}`

---

## What this challenge is about

You are given two RSA public keys that look independent, but they were generated
by the same faulty contractor. Because of a bug, the two keys accidentally share
a prime factor. That shared prime makes it trivial to break one of the keys and
decrypt the flag.

This is a classic **shared-prime RSA** attack.

---

## What you received (in `dist/`)

- `public_keys.txt` — two RSA public keys (Key A and Key B), each with an `n`
  (modulus) and `e` (public exponent).
- `ciphertext.txt` — the flag encrypted under Key A, as a hexadecimal number.

---

## The core idea (plain English)

RSA security depends on the fact that factoring a large number `n = p * q` is
hard. But if you have TWO moduli `n1 = p * q1` and `n2 = p * q2` that share the
same prime `p`, then:

```
gcd(n1, n2) = p
```

The greatest common divisor is computed instantly with the Euclidean algorithm.
Once you know `p`, you can factor `n1`, compute the private key `d`, and
decrypt the ciphertext.

---

## Step-by-step solve

### Step 1 — Read the public keys

Open `dist/public_keys.txt`. It looks like:

```
Key A:
n = <big hex number>
e = 65537

Key B:
n = <big hex number>
e = 65537
```

Copy the `n` values for Key A and Key B, and the `e` value.

### Step 2 — Read the ciphertext

Open `dist/ciphertext.txt`. It contains one big hex number `c` (the encrypted
flag).

### Step 3 — Compute the shared prime

Using Python:

```python
import math

p = math.gcd(n1, n2)
```

This gives you the shared prime `p`.

### Step 4 — Factor Key A

```
q1 = n1 // p
phi = (p - 1) * (q1 - 1)
```

### Step 5 — Compute the private exponent

```
d = pow(e, -1, phi)
```

### Step 6 — Decrypt

```
m = pow(c, d, n1)
flag = m.to_bytes((m.bit_length() + 7) // 8, "big").decode()
```

---

## Complete solver script

Save this as `solve.py` in the challenge folder (next to `dist/`):

```python
import math
from pathlib import Path

# --- Parse public keys ---
text = Path("dist/public_keys.txt").read_text()
keys = {}
current = None
for line in text.splitlines():
    line = line.strip()
    if line.startswith("Key "):
        current = line
        keys[current] = {}
    elif line.startswith("n =") and current:
        keys[current]["n"] = int(line.split("=", 1)[1], 16)
    elif line.startswith("e =") and current:
        keys[current]["e"] = int(line.split("=", 1)[1].strip())

n1 = keys["Key A"]["n"]
n2 = keys["Key B"]["n"]
e = keys["Key A"]["e"]

# --- Parse ciphertext ---
ct_text = Path("dist/ciphertext.txt").read_text()
c = None
for line in ct_text.splitlines():
    line = line.strip()
    if line and all(ch in "0123456789abcdefABCDEF" for ch in line):
        c = int(line, 16)

# --- Shared-prime attack ---
p = math.gcd(n1, n2)
q1 = n1 // p
phi = (p - 1) * (q1 - 1)
d = pow(e, -1, phi)
m = pow(c, d, n1)
flag = m.to_bytes((m.bit_length() + 7) // 8, "big").decode()

print(flag)
```

Run it:

```bash
python3 solve.py
```

Output:

```
SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}
```

---

## Final flag

`SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}`
