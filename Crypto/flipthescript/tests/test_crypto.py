import math
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from generate import (
    E,
    FLAG,
    generate_keys,
)


@pytest.fixture
def keys():
    return generate_keys()


def test_moduli_distinct(keys):
    assert keys["n1"] != keys["n2"]


def test_public_exponent(keys):
    assert keys["e"] == E


def test_shared_prime_gcd(keys):
    g = math.gcd(keys["n1"], keys["n2"])
    assert g > 1
    assert g < keys["n1"]
    assert g < keys["n2"]
    assert g == keys["p"]


def test_primes_distinct(keys):
    assert len({keys["p"], keys["q1"], keys["q2"]}) == 3


def test_factors_correct(keys):
    assert keys["p"] * keys["q1"] == keys["n1"]
    assert keys["p"] * keys["q2"] == keys["n2"]


def test_private_exponent_valid(keys):
    assert (keys["e"] * keys["d1"]) % keys["phi1"] == 1


def test_flag_smaller_than_modulus(keys):
    assert keys["m"] < keys["n1"]


def test_rsa_roundtrip(keys):
    c = pow(keys["m"], keys["e"], keys["n1"])
    m2 = pow(c, keys["d1"], keys["n1"])
    assert m2 == keys["m"]


def test_encrypt_matches_ciphertext(keys):
    c = pow(keys["m"], keys["e"], keys["n1"])
    assert c == keys["c"]


def test_decrypt_recovers_flag(keys):
    m = pow(keys["c"], keys["d1"], keys["n1"])
    flag = m.to_bytes((m.bit_length() + 7) // 8, "big").decode()
    assert flag == FLAG


def test_solver_recovers_flag(keys):
    import subprocess
    result = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "solve.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert FLAG in result.stdout