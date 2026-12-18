# The Missing Signature — AUTHOR ONLY writeup

**Challenge:** The Missing Signature  
**Category:** Digital Forensics  
**Difficulty:** Easy–Medium  
**Points:** 150  
**Flag:** `SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}`  
**Author:** dustin04x

This writeup is private and must NOT be distributed with the challenge.

## Concept

The participant receives one file, `dist/evidence.dat`. It is a genuine PNG
containing a QR code, but its first 8 bytes (the PNG magic signature) have
been zeroed out. Everything else — IHDR, pixel data, metadata tEXt chunks,
chunk lengths and CRCs — is untouched.

Intended investigation chain:

1. `file` / `xxd` / `binwalk` reveal the file is unrecognized ("data") but the
   bytes right after offset 8 show `IHDR`, exposing a PNG whose signature was
   damaged.
2. Restore the PNG signature `89 50 4E 47 0D 0A 1A 0A`.
3. The repaired image opens: a QR code.
4. `exiftool` shows metadata clues:
   - Author: dustin04x
   - Comment: "Caesar's single shift was never enough. Sometimes the alphabet
     takes turns."
   - Description: "A signature can unlock more than a file. Keep only the
     letters."
5. The clues point at a repeating-key polyalphabetic cipher (Vigenère), with
   the keyword derived from Author by keeping only letters: `DUSTINX`.
6. `zbarimg` decodes the QR payload:
   `VyunzvkhnkBAVQFIE{a34l3e5_e1g3_m3uk3bf}`
7. Vigenère-decrypt with `DUSTINX` (alphabetic chars only, case preserved,
   key advances only on letters):
   `SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}`

## Build

Requirements: `qrcode[pil]`, `pillow` (see requirements.txt). Player-side
tooling: `zbarimg` (zbar), `exiftool`.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python src/generate.py
```

`src/generate.py`:
1. Computes the Vigenère ciphertext of the flag with key `DUSTINX`.
2. Renders a QR code (error correction H, box_size 10, border 4) containing
   **only** the ciphertext.
3. Embeds Author/Comment/Description as PNG tEXt chunks.
4. Writes `build/original.png` (pristine).
5. Corrupts **only** bytes 0–7 with `00 00 00 00 00 00 00 00` and writes
   `dist/evidence.dat`.

## Ciphertext verification

```
flag      = SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}
key       = DUSTINX
ciphertext = VyunzvkhnkBAVQFIE{a34l3e5_e1g3_m3uk3bf}
```

Vigenère rules: shift only alphabetic characters, preserve case, advance key
only on letters, leave digits/underscores/braces unchanged. Decrypting the
ciphertext with `DUSTINX` reproduces the flag exactly (verified in
`tests/solve.py` and `test_challenge.py`).

## Player-perspective verification (completed)

Run from a clean directory containing only `dist/evidence.dat`:

```bash
file evidence.dat              -> "data"
xxd -g 1 -l 64 evidence.dat    -> zeroed signature, IHDR at offset 12
# repair signature
python3 -c "open('repaired.png','wb').write(b'\x89PNG\r\n\x1a\n'+open('evidence.dat','rb').read()[8:])"
file repaired.png              -> PNG image data, 450x450
# (chunk CRCs validated)
exiftool repaired.png          -> Author dustin04x / Comment / Description
zbarimg --quiet --raw repaired.png -> VyunzvkhnkBAVQFIE{a34l3e5_e1g3_m3uk3bf}
# Vigenère decrypt with key from Author (letters only -> DUSTINX)
-> SecurinetsISITCOM{h34d3r5_h1d3_s3cr3ts}   (verified exact match)
strings dist/evidence.dat      -> no plaintext flag
grep -aF 'SecurinetsISITCOM{' dist/evidence.dat -> no match
```

## Tests

```bash
.venv/bin/python -m pytest tests/ -v        # 9 tests pass
.venv/bin/python tests/solve.py              # full independent solve
```

## Distribution

Upload only:

```
/home/dustin/Projects/securinets-ctf/forensics/themissingsig/dist/evidence.dat
```

## Notes / limitations

- `pngcheck` is not installed on this system; PNG integrity is verified with
  a stdlib chunk/CRC walker in the tests (equivalent to `pngcheck -v`).
- Player-side QR decoding assumes `zbarimg` is available (standard on most
  Linux CTF images); any QR decoder works.
