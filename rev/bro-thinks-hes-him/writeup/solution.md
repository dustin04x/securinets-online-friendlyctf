# Bro Thinks He's Him — Author Solution (REVIEWER / AUTHOR ONLY)

**This file is private author material. Do NOT distribute it to CTF
participants. The player-facing deliverable is `dist/` only.**

- Challenge: Bro Thinks He's Him
- Category: Reverse Engineering
- Difficulty: Easy
- Platform: Linux x86-64 (native ELF)
- Language: C

================================================================================
1. INTENDED CREDENTIALS
================================================================================

Username:  bro
Password:  m4th_1s_h4rd_42   (15 chars: lowercase, digits, underscores)
Flag:      SecurinetsISITCOM{br0_th1nk5_h3_1s_h1m}

================================================================================
2. ELF FILE STRUCTURE (relevant to solving)
================================================================================

Build: `gcc -O0 -g -Wall -Wextra -std=c11 -o dist/bro-thinks-hes-him src/main.c`

The binary is an unstripped PIE ELF, dynamically linked against glibc, with
debug info retained. Useful symbols survive in `.symtab`:

  main              entry point; prompts, input, decoy calls, credential gate
  verify_credentials the REAL password check
  username_seed      FNV-1a hash of the username, folded to one byte (the seed)
  reveal_flag        reconstructs and prints the flag after a successful login
  rotl8 / rotr8      byte rotation helpers
  rotl32             32-bit rotation helper (decoy only)
  verify_legacy_checksum   decoy validator (result unused)
  verify_admin_override    decoy validator (result unused)
  verify_military_crypto   decoy validator (result unused)
  strip_newline      input sanitizer

Key read-only data objects:

  g_expected_user[] = "bro"
  g_target[15]      transformed password bytes (NOT plaintext)
  g_flag_encoded[39] XOR-masked flag bytes (NOT plaintext)

No plaintext flag or password appears in `.rodata`, symbols, or any string.

================================================================================
3. SUGGESTED PARTICIPANT INVESTIGATION COMMANDS
================================================================================

  file dist/bro-thinks-hes-him
  strings dist/bro-thinks-hes-him
  readelf -h dist/bro-thinks-hes-him
  readelf -sW dist/bro-thinks-hes-him | grep -E 'verify_|username_seed|reveal_flag|g_target|g_flag|main'
  objdump -d -M intel dist/bro-thinks-hes-him
  objdump -s -j .rodata dist/bro-thinks-hes-him
  gdb ./dist/bro-thinks-hes-him

Ghidra is not required.

================================================================================
4. THE REAL AUTHENTICATION FUNCTION — `verify_credentials`
================================================================================

Source (src/main.c):

  int verify_credentials(const char *username, const char *password)
  {
      size_t i;
      uint8_t state;

      if (strlen(password) != PASSWORD_LEN) {   // PASSWORD_LEN == 15
          return 0;
      }

      state = username_seed(username);          // seed derived from username

      for (i = 0; i < PASSWORD_LEN; i++) {
          uint8_t key = (uint8_t)(state ^ (uint8_t)(0x5du * (i + 1u)) ^ 0xa7u);
          uint8_t value = (uint8_t)password[i];
          unsigned int rotation;

          value ^= key;                          (1) XOR with per-position key
          value = (uint8_t)(value + 0x23u + 7u * i);  (2) add position offset
          rotation = ((unsigned int)(state & 7u) + (unsigned int)(i & 7u)) & 7u;
          value = rotl8(value, rotation);        (3) data-dependent left rotate
          value ^= 0xc3u;                        (4) final XOR

          if (value != g_target[i]) {
              return 0;
          }

          state = (uint8_t)(state * 33u + value + i);   (5) evolving state
      }

      return 1;
  }

`username_seed` computes a 32-bit FNV-1a of the username and folds it:

  hash = 2166136261
  for each byte b: hash ^= b; hash = (hash * 16777619) mod 2^32
  seed = hash ^ (hash>>8) ^ (hash>>16) ^ (hash>>24)

For username "bro", seed = 0x50.

main() also calls three decoy validators
(`verify_legacy_checksum`, `verify_admin_override`, `verify_military_crypto`)
on the password and combines their results into `decoy_sink`, which is never
used to gate access. They are red herrings present in the binary.

The gate in main():

  if (strcmp(username, g_expected_user) != 0 ||
      !verify_credentials(username, password)) {
      -> ACCESS DENIED. SKILL ISSUE.
  }

================================================================================
5. ARITHMETIC TRANSFORMATIONS (forward, per position i)
================================================================================

Given seed `s` and evolving state `st` (st0 = seed):

  key_i   = st ^ (0x5d * (i+1)) ^ 0xa7              (all mod 256)
  t1      = p[i] XOR key_i
  t2      = (t1 + 0x23 + 7*i) mod 256
  rot_i   = (st & 7) + (i & 7), mod 8
  t3      = rotl8(t2, rot_i)
  target  = t3 XOR 0xc3                             == g_target[i]
  st_next = (st * 33 + target + i) mod 256

Note: `st_next` uses `target` (== g_target[i] on a successful path), which is
known from the binary, so the state sequence is fully deterministic and can be
recomputed without knowing the password.

================================================================================
6. REVERSING THE TRANSFORMATIONS (per position i)
================================================================================

Inverse, using known `g_target[i]` and the current state `st`:

  key_i   = st ^ (0x5d * (i+1)) ^ 0xa7
  t3      = g_target[i] XOR 0xc3
  t2      = rotr8(t3, rot_i)          where rot_i = (st & 7) + (i & 7) mod 8
  t1      = (t2 - 0x23 - 7*i) mod 256
  p[i]    = t1 XOR key_i
  st_next = (st * 33 + g_target[i] + i) mod 256

Iterate i = 0 .. 14, carrying `st` forward. This yields the plaintext
password `m4th_1s_h4rd_42`.

================================================================================
7. REPRODUCING WITH PYTHON
================================================================================

See tests/solve.py. It:

  1. Hardcodes `g_target` (the 15 transformed bytes from the binary's .rodata)
     and `g_flag_encoded` (the 39 XOR-masked flag bytes).
  2. Recomputes `username_seed("bro")` = 0x50.
  3. Walks the inverse transform above to recover `m4th_1s_h4rd_42`.
  4. Decodes the flag with the same XOR keystream used by `reveal_flag`.

`tests/solve.py` does NOT hardcode the password — it derives it from the
binary's constants and the inverse math.

================================================================================
8. FLAG RECONSTRUCTION AT RUNTIME
================================================================================

`reveal_flag(username)`:

  seed = username_seed(username)
  for i in 0 .. FLAG_ENC_LEN-1 (FLAG_ENC_LEN == 39):
      key = (seed + 0x37 * (i+1)) mod 256
      flag[i] = g_flag_encoded[i] XOR key
  flag[39] = '\0'
  print(flag)

The flag is never stored in plaintext. `g_flag_encoded` holds XOR-masked
bytes; the original text is rebuilt only after `verify_credentials` succeeds
and `strcmp(username, "bro") == 0`.

Decoded flag: SecurinetsISITCOM{br0_th1nk5_h3_1s_h1m}

================================================================================
9. DECOY FUNCTIONS
================================================================================

  verify_legacy_checksum   polynomial rolling hash, compares to 0x4242
  verify_admin_override    rotate+xor hash, compares to 0x9d
  verify_military_crypto   rotl32-based mixing, compares low byte to 0xa5

All three are real functions present in the ELF, invoked from main() into an
unused sink variable. None contains the flag, the password, or a shortcut to
the real check.

================================================================================
10. SECURITY / FAIRNESS NOTES
================================================================================

- No packing, anti-debugging, VM detection, self-modifying code, or network.
- Safe input: fgets with bounded buffers + newline stripping.
- Empty and overlong input handled without crashing.
- Deterministic, fully reproducible; solvable with strings/readelf/objdump/gdb.
- Easy difficulty: one real check, transparent arithmetic, no guessing required.
