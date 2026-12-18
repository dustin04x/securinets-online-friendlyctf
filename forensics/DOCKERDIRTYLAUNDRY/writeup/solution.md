# Docker's Dirty Laundry — Author Writeup

**AUTHOR ONLY — DO NOT DISTRIBUTE**

## Challenge Overview

- **Name:** Docker's Dirty Laundry
- **Category:** Digital Forensics / Container Forensics
- **Difficulty:** Medium
- **Points:** 150
- **Author:** dustin04x
- **Flag:** `SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}`

Participants receive a single file: `dist/deployment.tar`, a genuine Docker image
archive produced by `docker save`. The image contains a multi-layer filesystem
where a sensitive configuration file (`/opt/app/config/runtime.env`) was copied
into an early layer and then deleted in a later layer via `rm -f`. The deletion
produced a Docker whiteout marker (`.wh.runtime.env`) in the deletion layer,
but the original file remains intact in the earlier layer. Participants must
inspect the image manifest, identify the ordered layers, locate the historical
secret-bearing layer, and extract the file to recover the flag.

## Docker Image Architecture

- **Base image:** `busybox:1.36.1` (digest: `sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662`)
- **Image name/tag:** `laundry-service:latest`
- **Total layers:** 5 (1 base + 4 application layers)
- **Meaningful application layers:** 4

Layer breakdown:

| Layer | Instruction | Contents |
|-------|-------------|----------|
| 1 | `FROM busybox:1.36.1` | Base filesystem |
| 2 | `WORKDIR /opt/app` | Empty `/opt/app/` directory |
| 3 | `COPY app/ /opt/app/` | `README.md`, `bin/start.sh`, `config/app.conf`, `config/database.conf` |
| 4 | `COPY secrets/runtime.env /opt/app/config/runtime.env` | `runtime.env` containing the flag |
| 5 | `RUN rm -f /opt/app/config/runtime.env` | Whiteout `.wh.runtime.env`, plus `/proc`, `/sys` |

## Difference Between `docker save` and `docker export`

- `docker save` exports an **image** with all its layers, manifest, and config.
  It preserves the layer history, which is essential for this forensics
  challenge. The archive produced is loadable with `docker load`.
- `docker export` exports a **container's flattened filesystem** as a single
  tar stream. It destroys layer history and whiteout markers, making
  forensics impossible. `docker export` must NOT be used for this challenge.

## Docker Whiteout Files

When a file is deleted in a Docker image layer (via `RUN rm`, `RUN rm -f`,
etc.), BuildKit/docker does not modify the earlier layer. Instead, the new
layer contains a **whiteout marker**: an empty file named `.wh.<filename>` in
the same directory. When the container filesystem is assembled by overlaying
layers, the whiteout causes the original file to be hidden. The original file
still exists intact in the earlier layer.

In this challenge, layer 5 contains:
```
opt/app/config/.wh.runtime.env
```
This whiteout hides `/opt/app/config/runtime.env` from the final merged
filesystem, but layer 4 still has the original file.

## Inspecting `manifest.json`

The outer archive contains `manifest.json` at its root. It is a JSON array
with one entry per image. Each entry has:

- `Config`: path to the image configuration blob
- `Layers`: ordered list of layer archive paths (bottom to top)
- `RepoTags`: image tags

The `Layers` array is ordered from the base layer upward. Participants must
use this order — not filesystem sorting — to determine layer sequence.

## Inspecting Image History

After loading the image:

```bash
docker load -i deployment.tar
docker history --no-trunc laundry-service:latest
```

The history shows each Dockerfile instruction that created a layer, including
the `COPY secrets/runtime.env ...` and `RUN rm -f ...` instructions. This
tells participants that a file was added and later removed.

## Mapping Manifest Entries to Layer Archives

Extract the outer archive:

```bash
mkdir extracted
tar -xf deployment.tar -C extracted
```

Read `extracted/manifest.json` to get the ordered `Layers` list. Each entry is
a path like `blobs/sha256/<hex>`. Extract each layer:

```bash
tar -tf extracted/blobs/sha256/<layer-hash>
```

## Identifying the Original File

Participants scan each layer's contents for `runtime.env`. Layer 4 contains
`opt/app/config/runtime.env`. They extract it:

```bash
tar -xOf extracted/blobs/sha256/<layer-4-hash> opt/app/config/runtime.env
```

This reveals the file contents including the flag.

## Extracting the Historical File

Use `tar -xOf` to extract to stdout without writing to disk:

```bash
tar -xOf extracted/blobs/sha256/6d828f3b... opt/app/config/runtime.env
```

Output:
```
APP_MODE=production
LOG_LEVEL=info
FEATURE_CACHE=true
RECOVERY_TOKEN=SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}
```

## Exact Final Flag

`SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}`

## Participant-Facing Artifact

The only file participants receive:

```
dist/deployment.tar
```

All other files (Dockerfile, source files, tests, solver, writeup, report)
must remain private.
