#!/usr/bin/env python3
"""
tests/solve.py — Independent author-side password solver.

Recovers the challenge password from the binary's validation constants and the
inverse of the arithmetic transform used by verify_credentials().

This does NOT hardcode the password. The constants (g_target, g_flag_encoded)
are the transformed bytes stored in the binary's .rodata; the plaintext
password is derived by reversing the transform.

Run:  python3 tests/solve.py
"""

import struct
import sys

BINARY = "dist/bro-thinks-hes-him"

# ---------------------------------------------------------------------------
# Validation constants extracted from the compiled binary's .rodata.
# These are the transformed (non-plaintext) values stored by the challenge.
# ---------------------------------------------------------------------------

# g_target[15] — transformed password bytes (from src/main.c / .rodata)
G_TARGET = [
    0x29, 0x2A, 0x8F, 0x65, 0xA5, 0xE4, 0x78,
    0xDA, 0x1C, 0xEB, 0x96, 0x91, 0x4D, 0xDF, 0x03,
]

# g_flag_encoded[39] — XOR-masked flag bytes (from src/main.c / .rodata)
G_FLAG_ENCODED = [
    0xD4, 0xDB, 0x96, 0x59, 0x11, 0xF3, 0xBF, 0x6D, 0x4B, 0x05,
    0xE4, 0xB7, 0x52, 0x06, 0xCA, 0x8F, 0xBA, 0x55, 0x07, 0xEE,
    0xE3, 0x55, 0x35, 0x10, 0x9E, 0x88, 0x76, 0x61, 0xD4, 0xAA,
    0xCA, 0x6F, 0x56, 0xED, 0x8A, 0x64, 0x72, 0x17, 0xCC,
]

PASSWORD_LEN = len(G_TARGET)
FLAG_ENC_LEN = len(G_FLAG_ENCODED)
EXPECTED_USER = "bro"


# ---------------------------------------------------------------------------
# Primitives mirroring the C implementation.
# ---------------------------------------------------------------------------

def rotl8(v, n):
    n &= 7
    if n == 0:
        return v & 0xFF
    return ((v << n) | (v >> (8 - n))) & 0xFF


def rotr8(v, n):
    n &= 7
    if n == 0:
        return v & 0xFF
    return ((v >> n) | (v << (8 - n))) & 0xFF


def username_seed(username):
    """FNV-1a 32-bit of the username, folded to one byte (same as C)."""
    h = 2166136261
    for b in username.encode("ascii"):
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return (h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) & 0xFF


# ---------------------------------------------------------------------------
# Forward transform (same as verify_credentials). Used to verify the result.
# ---------------------------------------------------------------------------

def forward_transform(password, seed):
    st = seed
    out = []
    for i, ch in enumerate(password):
        key = st ^ ((0x5D * (i + 1)) & 0xFF) ^ 0xA7
        v = (ch ^ key) & 0xFF
        v = (v + 0x23 + 7 * i) & 0xFF
        rot = (st & 7) + (i & 7)
        v = rotl8(v, rot)
        v ^= 0xC3
        out.append(v)
        st = (st * 33 + v + i) & 0xFF
    return out, st


# ---------------------------------------------------------------------------
# Inverse transform — recovers the password from g_target.
# ---------------------------------------------------------------------------

def recover_password(target, seed):
    st = seed
    chars = []
    for i in range(len(target)):
        key = st ^ ((0x5D * (i + 1)) & 0xFF) ^ 0xA7
        rot = (st & 7) + (i & 7)

        v = target[i] ^ 0xC3          # undo final XOR
        v = rotr8(v, rot)             # undo rotation
        v = (v - 0x23 - 7 * i) & 0xFF # undo addition
        ch = v ^ key                  # undo XOR -> plaintext char

        chars.append(chr(ch))
        st = (st * 33 + target[i] + i) & 0xFF  # state uses known target byte

    return "".join(chars)


# ---------------------------------------------------------------------------
# Flag decoding — same keystream as reveal_flag().
# ---------------------------------------------------------------------------

def decode_flag(encoded, seed):
    out = []
    for i in range(len(encoded)):
        key = (seed + 0x37 * (i + 1)) & 0xFF
        out.append(chr(encoded[i] ^ key))
    return "".join(out)


# ---------------------------------------------------------------------------
# Optional: attempt to read the constants straight from the ELF .rodata.
# If the section cannot be located, fall back to the embedded constants.
# ---------------------------------------------------------------------------

def load_constants_from_binary(path):
    """Best-effort extraction of g_target and g_flag_encoded from the ELF.

    Returns (target, flag_encoded) or None if extraction fails.
    """
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None

    # ELF header
    if data[:4] != b"\x7fELF":
        return None

    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    if ei_class != 2:
        return None
    is_little = data[5] == 1
    endian = "<" if is_little else ">"

    # Section header string table index
    e_shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from(endian + "H", data, 0x3A)[0]
    e_shnum = struct.unpack_from(endian + "H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from(endian + "H", data, 0x3E)[0]

    def shdr(i):
        off = e_shoff + i * e_shentsize
        return struct.unpack_from(endian + "IIQQQQIIQQ", data, off)

    strtab_shdr = shdr(e_shstrndx)
    strtab_off = strtab_shdr[4]

    def sec_name(i):
        name_off = shdr(i)[0]
        end = data.index(b"\x00", strtab_off + name_off)
        return data[strtab_off + name_off:end].decode("utf-8", "replace")

    rodata_off = rodata_size = None
    for i in range(e_shnum):
        if sec_name(i) == ".rodata":
            _, _, _, _, rodata_off, rodata_size, _, _, _, _ = shdr(i)
            break

    if rodata_off is None:
        return None

    rodata = data[rodata_off:rodata_off + rodata_size]

    # Find g_target: scan for the 15-byte pattern.
    target_bytes = bytes(G_TARGET)
    flag_bytes = bytes(G_FLAG_ENCODED)
    target_idx = rodata.find(target_bytes)
    flag_idx = rodata.find(flag_bytes)

    if target_idx != -1 and flag_idx != -1:
        return list(rodata[target_idx:target_idx + PASSWORD_LEN]), \
               list(rodata[flag_idx:flag_idx + FLAG_ENC_LEN])
    return None


def main():
    target = list(G_TARGET)
    flag_enc = list(G_FLAG_ENCODED)

    extracted = load_constants_from_binary(BINARY)
    if extracted is not None:
        target, flag_enc = extracted
        print(f"[+] Loaded validation constants from {BINARY}")
    else:
        print(f"[!] Could not extract constants from {BINARY}; using embedded constants")

    seed = username_seed(EXPECTED_USER)
    print(f"[+] username_seed('{EXPECTED_USER}') = 0x{seed:02X}")

    password = recover_password(target, seed)
    print(f"[+] Recovered password: {password!r}")

    # Verify by re-running the forward transform.
    forward, _ = forward_transform(password.encode("latin-1"), seed)
    if forward == target:
        print("[+] Forward transform matches g_target: password verified")
    else:
        print("[-] Forward transform mismatch!")
        return 1

    flag = decode_flag(flag_enc, seed)
    print(f"[+] Decoded flag: {flag}")

    if not flag.startswith("SecurinetsISITCOM{") or not flag.endswith("}"):
        print("[-] Flag format unexpected")
        return 1

    print("[+] Solve complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
