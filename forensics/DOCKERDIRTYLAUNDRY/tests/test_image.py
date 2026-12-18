#!/usr/bin/env python3
"""Automated tests for Docker image archive validity."""

import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ARCHIVE = Path("dist/deployment.tar")


def load_archive():
    with tarfile.open(ARCHIVE, "r") as outer:
        names = outer.getnames()
        manifest_data = None
        config_data = None
        layers = []
        for m in outer.getmembers():
            if m.name.endswith("manifest.json"):
                manifest_data = outer.extractfile(m).read()
            elif m.name.startswith("blobs/sha256/") and not m.isdir():
                # Could be config or layer; we'll sort via manifest
                pass
        manifest = json.loads(manifest_data)
        entry = manifest[0]
        config_ref = entry["Config"]
        layer_refs = entry["Layers"]
        config_data = outer.extractfile(config_ref).read()
        for ref in layer_refs:
            layers.append(outer.extractfile(ref).read())
    return manifest, config_data, layers, names


def test_archive_exists():
    assert ARCHIVE.exists(), f"{ARCHIVE} not found"
    assert ARCHIVE.is_file()


def test_archive_is_tar():
    assert tarfile.is_tarfile(ARCHIVE), "Not a valid tar archive"


def test_manifest_valid_json():
    manifest, _, _, _ = load_archive()
    assert isinstance(manifest, list)
    assert len(manifest) == 1
    entry = manifest[0]
    assert "Config" in entry
    assert "Layers" in entry
    assert isinstance(entry["Layers"], list)
    assert len(entry["Layers"]) >= 2


def test_config_exists_and_valid():
    _, config_data, _, _ = load_archive()
    config = json.loads(config_data)
    assert "config" in config
    assert "rootfs" in config
    assert "history" in config


def test_layers_exist():
    _, _, layers, _ = load_archive()
    assert len(layers) >= 2
    for layer in layers:
        assert len(layer) > 0


def test_each_layer_is_valid_tar():
    _, _, layers, _ = load_archive()
    for layer in layers:
        tf = tarfile.open(fileobj=io.BytesIO(layer))
        names = tf.getnames()
        tf.close()
        assert len(names) > 0


def test_multiple_real_layers():
    _, _, layers, _ = load_archive()
    # Base image + app layers + secret layer + deletion layer = at least 5
    assert len(layers) >= 5, f"Expected at least 5 layers, got {len(layers)}"


def test_image_can_be_loaded():
    result = subprocess.run(
        ["docker", "load", "-i", str(ARCHIVE)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, f"docker load failed: {result.stderr}"


def test_docker_history_available():
    result = subprocess.run(
        ["docker", "history", "--no-trunc", "laundry-service:latest"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, f"docker history failed: {result.stderr}"
    output = result.stdout
    assert "runtime.env" in output, "History should mention runtime.env"


def test_container_starts():
    result = subprocess.run(
        ["docker", "run", "--rm", "laundry-service:latest"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, f"Container failed: {result.stderr}"
    assert "deployment healthy" in result.stdout


def test_app_files_present():
    result = subprocess.run(
        ["docker", "run", "--rm", "laundry-service:latest",
         "sh", "-c", "ls /opt/app/config/"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "app.conf" in result.stdout
    assert "database.conf" in result.stdout


if __name__ == "__main__":
    tests = [
        test_archive_exists,
        test_archive_is_tar,
        test_manifest_valid_json,
        test_config_exists_and_valid,
        test_layers_exist,
        test_each_layer_is_valid_tar,
        test_multiple_real_layers,
        test_image_can_be_loaded,
        test_docker_history_available,
        test_container_starts,
        test_app_files_present,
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
