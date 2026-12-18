# Solution: The Missing Signature (Forensics)

**Challenge:** themissingsig  
**Category:** Digital Forensics  
**Difficulty:** Easy–Medium  
**Points:** 150  
**Flag:** `SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}`

---

## What this challenge is about

You received one file: `dist/evidence.dat`. It is a genuine PNG image, but its
first 8 bytes (the PNG magic signature) were zeroed out, so tools like `file`
don't recognize it as a PNG. Inside the image is a QR code containing an
encrypted message, plus metadata clues that reveal the encryption key.

Your job: repair the PNG signature, decode the QR code, derive the key from
metadata, decrypt, and get the flag.

---

## What you received (in `dist/`)

- `evidence.dat` — a corrupted PNG (signature zeroed).

---

## Prerequisites

- `file`, `xxd` — to inspect raw bytes
- `exiftool` — to read PNG metadata
- `zbarimg` (from zbar) — to decode QR codes (any QR decoder works)
- Python 3 — optional, for the Vigenère decryption

---

## Step-by-step solve

### Step 1 — Inspect the file

```bash
file dist/evidence.dat
xxd -g 1 -l 64 dist/evidence.dat
```

`file` will say something like "data" (unrecognized). But in the hex dump, at
offset 8 you will see `IHDR`, which is the PNG chunk type for the image header.
This confirms it is a PNG whose first 8 bytes (the signature) were destroyed.

The real PNG signature is:

```
89 50 4E 47 0D 0A 1A 0A
```

### Step 2 — Repair the PNG signature

Create a repaired copy by prepending the correct signature:

```bash
python3 -c "
data = open('dist/evidence.dat', 'rb').read()
open('repaired.png', 'wb').write(b'\x89PNG\r\n\x1a\n' + data[8:])
"
```

Now verify:

```bash
file repaired.png
```

It should say "PNG image data".

### Step 3 — Read the metadata (clues)

```bash
exiftool repaired.png
```

Look for these tags:

- **Author:** `dustin04x`
- **Comment:** `Caesar's single shift was never enough. Sometimes the alphabet takes turns.`
- **Description:** `A signature can unlock more than a file. Keep only the letters.`

### Step 4 — Decode the QR code

```bash
zbarimg --quiet --raw repaired.png
```

This outputs the QR payload:

```
VyunzvkhnkBAVQFIE{a34l3e5_e1g3_m3uk3bf}
```

### Step 5 — Derive the Vigenère key

The comment hints at a "single shift ... sometimes the alphabet takes turns" —
that's a **Vigenère cipher** (a repeating-key Caesar cipher). The key comes from
the Author field, keeping only letters:

- Author: `dustin04x`
- Letters only: `DUSTINX`

### Step 6 — Decrypt with Vigenère

Decrypt `VyunzvkhnkBAVQFIE{a34l3e5_e1g3_m3uk3bf}` with key `DUSTINX`.

Vigenère rules: shift only alphabetic characters, preserve case, advance the
key only on letters, leave digits/underscores/braces unchanged.

You can do this by hand, or use this Python script:

```python
ciphertext = "VyunzvkhnkBAVQFIE{a34l3e5_e1g3_m3uk3bf}"
key = "DUSTINX"

def vigenere_decrypt(ct, key):
    res = []
    ki = 0
    for ch in ct:
        if ch.isalpha():
            k = key[ki % len(key)]
            shift = ord(k.upper()) - ord('A')
            base = ord('A') if ch.isupper() else ord('a')
            dec = (ord(ch) - base - shift) % 26 + base
            res.append(chr(dec))
            ki += 1
        else:
            res.append(ch)
    return "".join(res)

print(vigenere_decrypt(ciphertext, key))
```

Output:

```
SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}
```

---

## Final flag

`SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}`
