#!/usr/bin/env python3
"""Automated integrity tests for Docker's Dirty Laundry challenge.

Verifies:
- Sensitive file exists in a historical layer
- Sensitive file is absent from the final merged filesystem
- Corresponding whiteout exists in a later layer
- Whiteout semantics are correct
- No flag leakage in image configuration, env, or labels
- Flag occurs only in the intended historical file entry
- The exact flag is recovered from the distributed archive
"""

import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

ARCHIVE = Path("dist/deployment.tar")
EXPECTED_FLAG = "SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}"


def load_archive_members():
    """Return (manifest, config_dict, layers_list) from the archive."""
    with tarfile.open(ARCHIVE, "r") as outer:
        manifest = None
        config_dict = None
        layer_blobs = []
        for m in outer.getmembers():
            if not m.isfile():
                continue
            if m.name.endswith("manifest.json"):
                manifest = json.loads(outer.extractfile(m).read())
            elif m.name.startswith("blobs/sha256/"):
                pass  # resolved via manifest below
        entry = manifest[0]
        config_ref = entry["Config"]
        layer_refs = entry["Layers"]

        # Re-open to extract config and layers
        with tarfile.open(ARCHIVE, "r") as outer2:
            config_dict = json.loads(outer2.extractfile(config_ref).read())
            for ref in layer_refs:
                layer_blobs.append(outer2.extractfile(ref).read())
    return manifest, config_dict, layer_blobs


def files_in_layer(layer_data):
    """Return dict of {path: bytes} for all regular files in a layer tar."""
    result = {}
    tf = tarfile.open(fileobj=io.BytesIO(layer_data))
    for m in tf.getmembers():
        if m.isfile():
            f = tf.extractfile(m)
            result[m.name] = f.read() if f else b""
    tf.close()
    return result


def find_flag(data: bytes):
    idx = data.find(b"SecurinetsISITCOM{")
    if idx == -1:
        return None
    end = data.find(b"}", idx)
    if end == -1:
        return None
    return data[idx:end + 1].decode("utf-8", errors="replace")


def test_secret_in_historical_layer():
    _, _, layers = load_archive_members()
    found = False
    for i, layer in enumerate(layers):
        files = files_in_layer(layer)
        for path, content in files.items():
            if find_flag(content):
                found = True
                break
        if found:
            break
    assert found, "Secret file with flag not found in any historical layer"


def test_secret_absent_from_final_filesystem():
    """Verify the secret file is not in the running container's merged FS."""
    result = subprocess.run(
        ["docker", "run", "--rm", "laundry-service:latest",
         "sh", "-c", "test -f /opt/app/config/runtime.env && echo EXISTS || echo ABSENT"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "ABSENT" in result.stdout, "Secret file should be absent from final FS"


def test_whiteout_in_later_layer():
    _, _, layers = load_archive_members()
    secret_layer_idx = None
    whiteout_layer_idx = None
    whiteout_path = None

    # Find the layer containing runtime.env
    for i, layer in enumerate(layers):
        files = files_in_layer(layer)
        if "opt/app/config/runtime.env" in files:
            secret_layer_idx = i
            break

    assert secret_layer_idx is not None, "Secret layer not found"

    # Find a later layer with .wh.runtime.env
    for i in range(secret_layer_idx + 1, len(layers)):
        files = files_in_layer(layers[i])
        for path in files:
            if path.endswith("/.wh.runtime.env"):
                whiteout_layer_idx = i
                whiteout_path = path
                break
        if whiteout_layer_idx is not None:
            break

    assert whiteout_layer_idx is not None, "Whiteout marker not found in later layer"
    assert whiteout_path is not None
    assert whiteout_layer_idx > secret_layer_idx, "Whiteout must be in a later layer"


def test_whiteout_semantics_correct():
    _, config_dict, layers = load_archive_members()
    # The final merged config dir should list app.conf and database.conf but not runtime.env
    result = subprocess.run(
        ["docker", "run", "--rm", "laundry-service:latest",
         "sh", "-c", "ls /opt/app/config/"],
        capture_output=True, text=True,
    )
    assert "app.conf" in result.stdout
    assert "database.conf" in result.stdout
    assert "runtime.env" not in result.stdout


def test_no_flag_in_image_config():
    _, config_dict, _ = load_archive_members()
    config_json = json.dumps(config_dict)
    assert EXPECTED_FLAG not in config_json, "Flag leaked into image configuration"
    assert "SecurinetsISITCOM" not in config_json


def test_no_flag_in_env_or_labels():
    _, config_dict, _ = load_archive_members()
    env = config_dict.get("config", {}).get("Env", [])
    for e in env:
        assert "SecurinetsISITCOM" not in e, f"Flag in env var: {e}"
    labels = config_dict.get("config", {}).get("Labels", {}) or {}
    for k, v in labels.items():
        assert "SecurinetsISITCOM" not in str(v), f"Flag in label {k}"


def test_flag_only_in_intended_file():
    _, _, layers = load_archive_members()
    occurrences = []
    for i, layer in enumerate(layers):
        files = files_in_layer(layer)
        for path, content in files.items():
            flag = find_flag(content)
            if flag:
                occurrences.append((i, path, flag))
    assert len(occurrences) == 1, f"Expected 1 flag occurrence, found {len(occurrences)}"
    layer_idx, path, flag = occurrences[0]
    assert path == "opt/app/config/runtime.env", f"Flag in wrong file: {path}"
    assert flag == EXPECTED_FLAG, f"Flag mismatch: {flag}"


def test_flag_recovered_from_archive():
    """End-to-end: recover flag from dist/deployment.tar only."""
    _, _, layers = load_archive_members()
    for layer in layers:
        files = files_in_layer(layer)
        for path, content in files.items():
            if path == "opt/app/config/runtime.env":
                flag = find_flag(content)
                if flag:
                    assert flag == EXPECTED_FLAG
                    return
    assert False, "Could not recover flag from archive"


if __name__ == "__main__":
    tests = [
        test_secret_in_historical_layer,
        test_secret_absent_from_final_filesystem,
        test_whiteout_in_later_layer,
        test_whiteout_semantics_correct,
        test_no_flag_in_image_config,
        test_no_flag_in_env_or_labels,
        test_flag_only_in_intended_file,
        test_flag_recovered_from_archive,
    ]
    passed = 0
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS: {t.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"FAIL: {t.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"ERROR: {t.__name__}: {e}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed out of {len(tests)}")
    sys.exit(1 if failed else 0)
