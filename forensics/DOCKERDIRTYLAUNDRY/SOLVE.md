# Solution: Docker's Dirty Laundry (Forensics)

**Challenge:** DOCKERDIRTYLAUNDRY  
**Category:** Digital Forensics / Container Forensics  
**Difficulty:** Medium  
**Points:** 150  
**Flag:** `SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}`

---

## What this challenge is about

You received a Docker image archive (`dist/deployment.tar`). The developer claims
all secrets were removed before shipping, but they don't understand Docker
layers. When a file is deleted from a Docker image, it is NOT actually removed
from earlier layers — it is only hidden by a "whiteout" marker in a later layer.
The original file still exists intact in the older layer.

Your job: inspect the image layers, find the deleted secret file, and recover
the flag.

---

## What you received (in `dist/`)

- `deployment.tar` — a Docker image archive created with `docker save`.

---

## Prerequisites

- Docker Engine installed
- `tar` command

---

## Step-by-step solve

### Step 1 — Load the image

```bash
docker load -i dist/deployment.tar
```

This loads the image as `laundry-service:latest`.

### Step 2 — Look at the image history

```bash
docker history --no-trunc laundry-service:latest
```

You will see the Dockerfile instructions that created each layer, including:

```
COPY secrets/runtime.env /opt/app/config/runtime.env
RUN rm -f /opt/app/config/runtime.env
```

This tells you a secret file was added in one layer and deleted in a later
layer. The deletion only hides it — it does not destroy it.

### Step 3 — Extract the archive

```bash
mkdir extracted
tar -xf dist/deployment.tar -C extracted
```

### Step 4 — Read the manifest

```bash
cat extracted/manifest.json
```

`manifest.json` is a JSON array. Each entry has a `Layers` list, ordered from
the bottom (base) layer to the top. Each layer is a path like
`blobs/sha256/<hex>`.

### Step 5 — Find the layer containing the secret

Inspect each layer's contents to find `runtime.env`:

```bash
for layer in extracted/blobs/sha256/*; do
  echo "=== $layer ==="
  tar -tf "$layer" | grep -i runtime.env || true
done
```

One layer will contain `opt/app/config/runtime.env`. That is the layer where the
secret was originally added.

### Step 6 — Extract the secret file

Use `tar -xOf` to print the file to stdout:

```bash
tar -xOf extracted/blobs/sha256/<layer-hash> opt/app/config/runtime.env
```

Replace `<layer-hash>` with the actual hash from Step 5.

You will see output like:

```
APP_MODE=production
LOG_LEVEL=info
FEATURE_CACHE=true
RECOVERY_TOKEN=SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}
```

---

## Final flag

`SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}`
