#!/usr/bin/env python3
"""
tests/test_challenge.py — Automated pass/fail tests for the challenge binary.

Covers: valid credentials, wrong password, wrong username, empty input, long
input, and the "strings must not leak the flag/password" requirement.

Run:  python3 tests/test_challenge.py
"""

import os
import subprocess
import sys

BINARY = "dist/bro-thinks-hes-him"

USERNAME = "bro"
PASSWORD = "m4th_1s_h4rd_42"
FLAG = "SecurinetsISITCOM{br0_th1nk5_h3_1s_h1m}"

ACCESS_DENIED = "ACCESS DENIED. SKILL ISSUE."


def run(user, pwd):
    """Run the binary with the given username/password on stdin.

    Returns (returncode, stdout, stderr).
    """
    inp = f"{user}\n{pwd}\n".encode()
    proc = subprocess.run(
        [BINARY],
        input=inp,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
    )
    return proc.returncode, proc.stdout.decode(errors="replace"), proc.stderr.decode(errors="replace")


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    msg = f"[{status}] {name}"
    if detail:
        msg += f" — {detail}"
    print(msg)
    return condition


def main():
    results = []

    # 1. Valid credentials produce the exact flag.
    rc, out, err = run(USERNAME, PASSWORD)
    results.append(check("valid credentials return 0", rc == 0, f"rc={rc}"))
    results.append(check("valid credentials print flag", FLAG in out, f"out={out.strip()!r}"))
    results.append(check("valid credentials no access denied", ACCESS_DENIED not in out))

    # 2. Incorrect password is rejected.
    rc, out, err = run(USERNAME, "wrongpassword")
    results.append(check("wrong password rejected", rc != 0, f"rc={rc}"))
    results.append(check("wrong password access denied", ACCESS_DENIED in out))

    # 3. Incorrect username is rejected.
    rc, out, err = run("notbro", PASSWORD)
    results.append(check("wrong username rejected", rc != 0, f"rc={rc}"))
    results.append(check("wrong username access denied", ACCESS_DENIED in out))

    # 4. Empty input handled safely (no crash).
    rc, out, err = run("", "")
    results.append(check("empty input safe", rc != 0, f"rc={rc}"))
    results.append(check("empty input access denied", ACCESS_DENIED in out))

    # 5. Long input handled safely (no crash).
    long_pwd = "A" * 500
    rc, out, err = run(USERNAME, long_pwd)
    results.append(check("long input safe", rc != 0, f"rc={rc}"))
    results.append(check("long input access denied", ACCESS_DENIED in out))

    # 6. strings must not reveal plaintext flag or password.
    proc = subprocess.run(
        ["strings", BINARY],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    strings_out = proc.stdout
    results.append(check("strings: no plaintext flag", FLAG not in strings_out))
    results.append(check("strings: no plaintext password", PASSWORD not in strings_out))
    results.append(check("strings: no 'SecurinetsISITCOM{'", "SecurinetsISITCOM{" not in strings_out))

    # 7. Binary exists and is executable.
    results.append(check("binary exists and executable", os.path.isfile(BINARY) and os.access(BINARY, os.X_OK)))

    passed = sum(results)
    total = len(results)
    print(f"\n{passed}/{total} checks passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
