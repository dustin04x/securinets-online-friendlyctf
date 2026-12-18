#!/usr/bin/env python3
"""Independent player-perspective solver for Docker's Dirty Laundry.

Reads ONLY dist/deployment.tar and recovers the flag from the historical
Docker image layer. No hardcoded layer indices or preselected filenames.
"""

import io
import json
import sys
import tarfile
from pathlib import Path

ARCHIVE = Path("dist/deployment.tar")
FLAG_PREFIX = "SecurinetsISITCOM{"


def find_flag_in_bytes(data: bytes) -> str | None:
    """Search raw bytes for the flag prefix and extract the full flag."""
    text = data.decode("utf-8", errors="replace")
    idx = text.find(FLAG_PREFIX)
    if idx == -1:
        return None
    end = text.find("}", idx)
    if end == -1:
        return None
    return text[idx : end + 1]


def main() -> int:
    if not ARCHIVE.exists():
        print(f"ERROR: {ARCHIVE} not found", file=sys.stderr)
        return 1

    with tarfile.open(ARCHIVE, "r") as outer:
        members = outer.getnames()

        manifest_names = [m for m in members if m.endswith("manifest.json")]
        if not manifest_names:
            print("ERROR: manifest.json not found in archive", file=sys.stderr)
            return 1

        manifest_file = outer.extractfile(manifest_names[0])
        if manifest_file is None:
            print("ERROR: could not read manifest.json", file=sys.stderr)
            return 1
        manifest = json.load(manifest_file)

        if not isinstance(manifest, list) or len(manifest) == 0:
            print("ERROR: invalid manifest structure", file=sys.stderr)
            return 1

        entry = manifest[0]
        layer_refs = entry.get("Layers", [])
        config_ref = entry.get("Config", "")

        if not layer_refs:
            print("ERROR: no layers referenced in manifest", file=sys.stderr)
            return 1

        print(f"Image config: {config_ref}")
        print(f"Number of layers: {len(layer_refs)}")

        # Inspect the image configuration for flag leaks
        config_file = outer.extractfile(config_ref)
        if config_file is not None:
            config_data = config_file.read()
            if b"SecurinetsISITCOM" in config_data:
                print("WARNING: flag found in image configuration!", file=sys.stderr)

        # Walk through layers in order, looking for the sensitive file
        secret_path = None
        secret_layer = None
        whiteout_layer = None
        whiteout_path = None
        recovered_flag = None

        for i, layer_ref in enumerate(layer_refs):
            layer_file = outer.extractfile(layer_ref)
            if layer_file is None:
                continue

            layer_data = layer_file.read()

            layer_tar = tarfile.open(fileobj=io.BytesIO(layer_data))
            names = layer_tar.getnames()

            # Check each file for the flag
            for name in names:
                if name.endswith("/"):
                    continue
                f = layer_tar.extractfile(name)
                if f is None:
                    continue
                content = f.read()
                found = find_flag_in_bytes(content)
                if found:
                    secret_path = name
                    secret_layer = layer_ref
                    recovered_flag = found
                    print(f"\n[+] Found flag in layer {i}: {layer_ref}")
                    print(f"    File: {name}")
                    print(f"    Flag: {found}")
                    break

            layer_tar.close()

            # Also look for whiteout markers (.wh.*)
            for name in names:
                basename = name.rsplit("/", 1)[-1]
                if basename.startswith(".wh.") and secret_path is not None:
                    target = basename[4:]
                    secret_basename = secret_path.rsplit("/", 1)[-1]
                    if target == secret_basename:
                        whiteout_layer = layer_ref
                        whiteout_path = name
                        print(f"\n[+] Found whiteout in layer {i}: {layer_ref}")
                        print(f"    Whiteout: {name}")
                        break

            if secret_path and whiteout_layer:
                break

        if not secret_path:
            print("ERROR: could not recover the secret file", file=sys.stderr)
            return 1

        print(f"\nSecret file: {secret_path}")
        print(f"Historical layer: {secret_layer}")
        print(f"Deletion layer: {whiteout_layer}")
        print(f"Whiteout marker: {whiteout_path}")
        print(f"\nFLAG: {recovered_flag}")

        expected = "SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}"
        if recovered_flag == expected:
            print("\n[+] Flag matches expected value exactly.")
        else:
            print(f"\n[-] Flag mismatch! Expected: {expected}", file=sys.stderr)
            return 1

        return 0


if __name__ == "__main__":
    sys.exit(main())
