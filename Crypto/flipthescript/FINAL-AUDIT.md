# FINAL-AUDIT.md — Prime Time Pre-Deployment Audit

**Challenge:** Prime Time  
**Category:** Cryptography  
**Difficulty:** Easy–Medium  
**Points:** 150  
**Author:** dustin04x  
**Expected flag:** `SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}`  
**Audit date:** 2026-12-17  
**Auditor:** Independent pre-deployment audit  

---

## Overall Verdict

**READY FOR DEPLOYMENT**

All critical checks verified independently. A real CTF participant can recover the shared prime via `gcd(n1, n2)`, reconstruct the RSA private key, decrypt the ciphertext, and obtain the exact flag using only the two distributed files.

---

## A. Artifact Integrity

| Check | Status | Method | Evidence | Limitation |
|-------|--------|--------|----------|------------|
| Both files exist | `[x] PASS` | `ls -lah dist/` | `public_keys.txt` (292 bytes), `ciphertext.txt` (555 bytes) | None |
| Files readable | `[x] PASS` | `file`, `cat` | ASCII text, readable | None |
| Public key formatting correct | `[x] PASS` | `cat dist/public_keys.txt` | Key A / Key B blocks with `n =` and `e =` | None |
| Moduli parse as integers | `[x] PASS` | `int(hex, 16)` | Both parsed successfully | None |
| Public exponents present | `[x] PASS` | `cat dist/public_keys.txt` | `e = 65537` for both keys | None |
| Ciphertext parses | `[x] PASS` | `int(hex, 16)` | Valid hex integer parsed | None |
| Ciphertext associated with Key A | `[x] PASS` | `cat dist/ciphertext.txt` | "Encrypted with: Key A" | None |
| No private factors/exponents in dist | `[x] PASS` | grep | No prime factors or `d` values in either file | None |
| No plaintext flag in dist | `[x] PASS` | grep | "SecurinetsISITCOM" absent from both files | None |
| `dist/` contains exactly two files | `[x] PASS` | `ls dist/` | Only `public_keys.txt`, `ciphertext.txt` | None |

### SHA-256 Comparison

| File | Previously Recorded | Actual | Match |
|------|---------------------|--------|-------|
| `dist/public_keys.txt` | `8c99720a3cbf9941b21d54fc57a4234fe9c59de02f700ad3539cd38f0bb037a7` | `8c99720a3cbf9941b21d54fc57a4234fe9c59de02f700ad3539cd38f0bb037a7` | `[x] PASS` |
| `dist/ciphertext.txt` | `02d6b11993be14a6dc550e48ffbda74a9f1e420b25c3d28235dc055c83efdcdf` | `02d6b11993be14a6dc550e48ffbda74a9f1e420b25c3d28235dc055c83efdcdf` | `[x] PASS` |

Both hashes match exactly. No discrepancy.

---

## B. RSA Mathematics

| Check | Status | Method | Evidence | Limitation |
|-------|--------|--------|----------|------------|
| Moduli positive integers | `[x] PASS` | Python `int > 0` | Both > 0 | None |
| Moduli distinct | `[x] PASS` | `n1 != n2` | Distinct | None |
| Public exponents = 65537 | `[x] PASS` | Parse `e =` lines | Both 65537 | None |
| n1 actual bit_length | `[x] PASS` | `.bit_length()` | 1024 bits | None |
| n2 actual bit_length | `[x] PASS` | `.bit_length()` | 1024 bits | None |
| Approx 1024 bits | `[x] PASS` | bit_length in {1024, 1025} | Both exactly 1024 | None |
| Shared prime via GCD | `[x] PASS` | `math.gcd(n1, n2)` | Nontrivial factor recovered | None |
| GCD > 1 | `[x] PASS` | `p > 1` | True | None |
| GCD < both moduli | `[x] PASS` | `p < n1 and p < n2` | True | None |
| Recovered factor is prime | `[x] PASS` | Miller-Rabin (40 rounds) | Prime | Probabilistic primality test |
| `n1 % p == 0` | `[x] PASS` | Modulo | True | None |
| `n2 % p == 0` | `[x] PASS` | Modulo | True | None |
| `q1 = n1 // p`, `p*q1 == n1` | `[x] PASS` | Multiplication check | True | None |
| `q2 = n2 // p`, `p*q2 == n2` | `[x] PASS` | Multiplication check | True | None |
| All three factors distinct | `[x] PASS` | `len({p,q1,q2}) == 3` | True | None |
| q1 prime | `[x] PASS` | Miller-Rabin | Prime | Probabilistic |
| q2 prime | `[x] PASS` | Miller-Rabin | Prime | Probabilistic |

**Actual modulus bit lengths:** n1 = 1024 bits, n2 = 1024 bits (both exactly 1024, verified via `.bit_length()`).

---

## C. Private-Key Reconstruction

| Check | Status | Method | Evidence | Limitation |
|-------|--------|--------|----------|------------|
| `gcd(e, phi1) == 1` | `[x] PASS` | `math.gcd` | True | None |
| Modular inverse exists | `[x] PASS` | `pow(e, -1, phi)` | Computed successfully | None |
| `(e * d1) % phi1 == 1` | `[x] PASS` | Modulo check | True | None |
| RSA decryption succeeds | `[x] PASS` | `pow(c, d1, n1)` | Plaintext recovered | None |

Private exponent `d1` calculated independently from public files only; its value is not disclosed in this report.

---

## D. Ciphertext Validation

| Check | Status | Method | Evidence | Limitation |
|-------|--------|--------|----------|------------|
| Valid integer | `[x] PASS` | `int(hex, 16)` | Parsed | None |
| `0 <= c < n1` | `[x] PASS` | Comparison | True | None |
| Encrypted under Key A | `[x] PASS` | File label + decryption success | Decrypts correctly with Key A params | None |
| Not under Key B | `[x] PASS` | Only Key A params decrypt | Key A successful | None |
| `c_check == c` | `[x] PASS` | `pow(m, e, n1) == c` | True | None |
| Flag integer `m < n1` | `[x] PASS` | Comparison | True | None |
| Plaintext is exact flag | `[x] PASS` | `m.to_bytes().decode()` | `SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}` | None |

---

## E. Participant Solve (Clean-Room)

| Check | Status | Method | Evidence | Limitation |
|-------|--------|--------|----------|------------|
| Clean-room directory | `[x] PASS` | `mkdir` + `cp dist/*` | Only `public_keys.txt` + `ciphertext.txt` | None |
| No private file access | `[x] PASS` | Script reads only two files | No access to generator/metadata | None |
| Independent GCD | `[x] PASS` | `math.gcd(n1, n2)` | Shared prime recovered | None |
| Factor reconstruction | `[x] PASS` | `q1 = n1 // p` | Correct factorization | None |
| Exact flag recovery | `[x] PASS` | Decrypt + `to_bytes` | `SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}` | None |
| Offline operation | `[x] PASS` | Python stdlib only | No internet, server, Docker, or private key needed | None |

Clean-room solve executed successfully from `/tmp/kilo/cleanroom_final/` using only the two participant files and Python standard library (`math.gcd`, `pow`).

---

## F. Information Leakage

| Check | Status | Method | Evidence | Limitation |
|-------|--------|--------|----------|------------|
| No private values in `dist/` | `[x] PASS` | grep | No primes, `d`, or flag | None |
| No plaintext flag in `dist/` | `[x] PASS` | grep | "SecurinetsISITCOM" absent | None |
| Private metadata protected | `[x] PASS` | `ls -l build/private_metadata.json` | Mode 600 (owner-only) | None |
| Private metadata not in `dist/` | `[x] PASS` | `ls dist/` | Only two participant files | None |
| Generation report no secrets | `[x] PASS` | `cat build/generation-report.txt` | No primes, `d`, or flag | None |
| No accidental Git staging | `[x] PASS` | No `.git` directory present | Not a Git repository | N/A |
| Public description no spoilers | `[x] PASS` | `cat challenge/description.md` | No GCD, shared prime, or factoring mentioned | None |
| Solver/writeup private | `[x] PASS` | `ls tests/ writeup/` | Not in `dist/` | None |

---

## G. Automated Tests

**Command:** `.venv/bin/python3 -m pytest tests/ -v`

**Results:** 24 passed, 0 failed, 0 skipped, 0 warnings

| Test File | Tests | Passed | Failed |
|-----------|-------|--------|--------|
| `tests/test_crypto.py` | 11 | 11 | 0 |
| `tests/test_integrity.py` | 13 | 13 | 0 |
| **Total** | **24** | **24** | **0** |

Dependencies: `pycryptodome==3.21.0`, `pytest==8.3.3` (installed in `.venv`, no system Python modification).

---

## H. Deployment Readiness

| Check | Status | Evidence |
|-------|--------|----------|
| Correct author | `[x] PASS` | `dustin04x` |
| Correct challenge title | `[x] PASS` | Prime Time |
| Correct difficulty | `[x] PASS` | Easy–Medium |
| Correct points | `[x] PASS` | 150 |
| Only intended participant files | `[x] PASS` | `dist/` has exactly 2 files |
| Correct flag format | `[x] PASS` | `SecurinetsISITCOM{...}` |
| Exact flag preserved | `[x] PASS` | `SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}` |

---

## Deployment Concerns / Limitations

1. **Textbook RSA:** The challenge intentionally uses unpadded (textbook) RSA for educational purposes. This is a known simplification and does not affect solvability. Documented as intentional, not production-grade.

2. **Not a Git repository:** No `.git` directory exists, so there is no Git staging/tracking risk. If the organizer initializes Git, they must ensure `build/private_metadata.json` is excluded via `.gitignore` (already present).

3. **`.venv/` virtual environment:** Created for testing; not part of the challenge distribution. Participants do not need it.

---

## Exact Participant-Facing Paths

- `dist/public_keys.txt`
- `dist/ciphertext.txt`

These are the ONLY files participants should receive.

---

## Final Flag (AUTHOR ONLY)

`SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}`

---

## Independent Decryption Result

Using only `dist/public_keys.txt` and `dist/ciphertext.txt`:
- `p = gcd(n1, n2)` recovered the shared prime
- `q1 = n1 // p`, `phi1 = (p-1)(q1-1)`, `d1 = e^{-1} mod phi1`
- `m = pow(c, d1, n1)` decrypted to `SecurinetsISITCOM{sh4r3d_pr1m3s_ar3_b4d}`
- Re-encryption check `pow(m, e, n1) == c` confirmed

**Verdict: READY FOR DEPLOYMENT**