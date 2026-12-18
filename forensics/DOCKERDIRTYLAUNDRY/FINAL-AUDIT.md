# FINAL-AUDIT.md — Docker's Dirty Laundry

**Audit date:** 2026-12-17  
**Auditor:** Independent pre-deployment audit  
**Challenge:** Docker's Dirty Laundry  
**Author:** dustin04x  
**Expected flag:** `SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}`  
**Participant artifact:** `dist/deployment.tar`

---

## A. Artifact Integrity

| Check | Status | Method | Output/Observation | Explanation |
|-------|--------|--------|-------------------|-------------|
| Artifact exists | [x] PASS | `ls dist/deployment.tar` | File present, 2.2 MB | File exists and is readable |
| SHA-256 match | [x] PASS | `sha256sum dist/deployment.tar` | `0597648d61c673b4c31c4b2ae4bf5ee518e4317fb6af849d0d55525380a78adf` | Matches previously recorded hash exactly |
| Valid archive | [x] PASS | `file dist/deployment.tar` | `POSIX tar archive` | Valid tar archive |
| Size ~2.2 MB | [x] PASS | `ls -lh dist/deployment.tar` | 2.2M | Within expected range |
| dist/ contents | [x] PASS | `ls -la dist/` | Only `deployment.tar` | No other files in dist/ |
| SHA-256 recorded | [x] PASS | `sha256sum dist/deployment.tar` | `0597648d61c673b4c31c4b2ae4bf5ee518e4317fb6af849d0d55525380a78adf` | Hash recorded in build/generation-report.txt |

---

## B. Image Structure

| Check | Status | Method | Output/Observation | Explanation |
|-------|--------|--------|-------------------|-------------|
| Archive format | [x] PASS | Inspect `manifest.json`, `index.json`, `oci-layout` | OCI image layout archive with Docker-format `manifest.json`; produced by `docker save` (Docker 29.x BuildKit) | `oci-layout` = `{"imageLayoutVersion":"1.0.0"}`, `index.json` references manifest `sha256:4a45016c40f165a7afe45d6cbfdd596af63db955aac7568bff24376f37827940`, `manifest.json` present at root |
| `docker load` works | [x] PASS | `docker load -i dist/deployment.tar` | `Loaded image: laundry-service:latest` | Docker can load the archive |
| Image name/tag | [x] PASS | `manifest.json` | `laundry-service:latest` | Correct tag |
| Image ID | [x] PASS | `docker image inspect` | `sha256:4a45016c40f165a7afe45d6cbfdd596af63db955aac7568bff24376f37827940` | Matches index digest |
| Base image | [x] PASS | History + config | `busybox:1.36.1` (digest `sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662`) | Confirmed from history first entry |
| Layer count | [x] PASS | `manifest.json` Layers array | 5 layers | 5 filesystem layers |
| Metadata-only history | [x] PASS | Config `history` array | 1 empty_layer entry (CMD) | CMD entry has `"empty_layer": true` |
| Layer ordering | [x] PASS | `manifest.json` Layers | 5 ordered references bottom-to-top | Order: base → workdir → app copy → secret copy → deletion |
| Build instructions | [x] PASS | Config `history` | WORKDIR, COPY app/, COPY secrets/runtime.env, RUN rm -f, CMD | Each layer maps to a Dockerfile instruction |

Layer sequence from manifest:
1. `blobs/sha256/034d6572...` — Base (busybox)
2. `blobs/sha256/a3c519dd...` — WORKDIR /opt/app
3. `blobs/sha256/caab98d1...` — COPY app/ → README.md, start.sh, app.conf, database.conf
4. `blobs/sha256/6d828f3b...` — COPY secrets/runtime.env → `opt/app/config/runtime.env`
5. `blobs/sha256/5c838ab9...` — RUN rm -f → `.wh.runtime.env` whiteout

---

## C. Historical Secret

| Check | Status | Method | Output/Observation | Explanation |
|-------|--------|--------|-------------------|-------------|
| File exists in historical layer | [x] PASS | `tar -tf layer4` | `opt/app/config/runtime.env` present | Found in layer 4 |
| Contents intact | [x] PASS | `tar -xOf layer4 opt/app/config/runtime.env` | Full file contents recovered | All 4 lines present |
| Flag present | [x] PASS | Extract layer 4 | `RECOVERY_TOKEN=SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}` | Exact expected flag |
| Regular file (not symlink) | [x] PASS | `tar -tf layer4` | Listed as regular file entry | Not a link or device |
| Exclusive location | [x] PASS | Grep all other layers | No flag in any other layer | Only layer 4 contains it |
| Not in image metadata | [x] PASS | Parse config JSON | Flag absent from Env, Labels, Cmd, history | Verified programmatically |
| Not in env vars | [x] PASS | Config JSON | Env = `["PATH=..."]` only | No flag leakage |
| Not in labels | [x] PASS | Config JSON | Labels = `{}` | Empty |

Secret file contents:
```
APP_MODE=production
LOG_LEVEL=info
FEATURE_CACHE=true
RECOVERY_TOKEN=SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}
```

Historical layer: `blobs/sha256/6d828f3b5d07df7af346bd1d0d4dc85805d42b64b771df57711bd2e886c8fb20`

---

## D. Whiteout Deletion

| Check | Status | Method | Output/Observation | Explanation |
|-------|--------|--------|-------------------|-------------|
| Whiteout exists | [x] PASS | `tar -tf layer5` | `opt/app/config/.wh.runtime.env` | Found in layer 5 |
| Later than original | [x] PASS | Manifest order | Layer 5 > Layer 4 | Deletion layer comes after secret layer |
| Correct parent directory | [x] PASS | `tar -tf layer5` | Path is `opt/app/config/.wh.runtime.env` | Same parent as original file |
| Valid whiteout semantics | [x] PASS | Docker layer application | Whiteout hides `runtime.env` in merged FS | Standard Docker/OCI whiteout |
| Not merely overwritten | [x] PASS | Layer 4 vs Layer 5 comparison | Layer 4 has full file; layer 5 has only whiteout marker | Original intact in layer 4 |

Whiteout path: `opt/app/config/.wh.runtime.env`  
Deletion layer: `blobs/sha256/5c838ab98e0f11aa1f1cb6013c3f4f7980a5f41e5e797e92c378126bafbfa1cd`

---

## E. Final Filesystem

| Check | Status | Method | Output/Observation | Explanation |
|-------|--------|--------|-------------------|-------------|
| Secret absent from final FS | [x] PASS | `docker run --rm ... test -f /opt/app/config/runtime.env` | `Secret file absent` | Whiteout correctly applied |
| App files present | [x] PASS | `docker run --rm ... ls /opt/app/config/` | `app.conf`, `database.conf` | Normal config files accessible |
| App starts | [x] PASS | `docker run --rm laundry-service:latest` | `deployment healthy` | Correct output |
| No collateral damage | [x] PASS | `ls /opt/app/config/` | Only app.conf and database.conf | Whiteout only affected runtime.env |

---

## F. Player-Perspective Solution

Conducted in clean-room directory with ONLY `dist/deployment.tar`. No access to source files, solver, or writeup.

**Step A — Identify archive:**
```bash
file deployment.tar
# → POSIX tar archive
tar -tf deployment.tar
# → Shows blobs/sha256/, manifest.json, index.json, oci-layout
```

**Step B — Inspect manifest:**
```bash
mkdir extracted && tar -xf deployment.tar -C extracted
python3 -c "import json; m=json.load(open('extracted/manifest.json')); [print(l) for l in m[0]['Layers']]"
# → 5 ordered layer references
```

**Step C — Find historical file:**
```bash
for f in extracted/blobs/sha256/*; do tar -tf "$f" 2>/dev/null | grep -q "runtime.env$" && echo $f; done
# → Found in blobs/sha256/6d828f3b5d07df7af346bd1d0d4dc85805d42b64b771df57711bd2e886c8fb20
```

**Step D — Find whiteout:**
```bash
for f in extracted/blobs/sha256/*; do tar -tf "$f" 2>/dev/null | grep -q "\.wh\.runtime.env" && echo $f; done
# → Found in blobs/sha256/5c838ab98e0f11aa1f1cb6013c3f4f7980a5f41e5e797e92c378126bafbfa1cd
# → Path: opt/app/config/.wh.runtime.env
```

**Step E — Recover the flag:**
```bash
tar -xOf extracted/blobs/sha256/6d828f3b5d07df7af346bd1d0d4dc85805d42b64b771df57711bd2e886c8fb20 opt/app/config/runtime.env
# → RECOVERY_TOKEN=SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}
```

**Step F — Verify flag:**
Result: `SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}` — EXACT MATCH.

[Status: [x] PASS — Independent player-perspective solve succeeded]

---

## G. Information Leakage

| Check | Status | Method | Output/Observation |
|-------|--------|--------|-------------------|
| Not in config JSON | [x] PASS | `json.dumps(config)` search | No flag found |
| Not in Env | [x] PASS | Config Env array | Only `PATH` |
| Not in Labels | [x] PASS | Config Labels | Empty `{}` |
| Not in Cmd | [x] PASS | Config Cmd | `["/bin/sh", "-c", "echo deployment healthy"]` |
| Not in history | [x] PASS | Each history entry | No flag in any `created_by` string |
| Not in other layers | [x] PASS | Grep all non-secret layers | No flag found |
| Not in public description | [x] PASS | Read `challenge/description.md` | No spoilers, no flag |
| Not in dist/ | [x] PASS | `ls dist/` | Only `deployment.tar` |

---

## H. Automated Verification

Command: `python3 tests/test_image.py && python3 tests/test_integrity.py`

Result: **19/19 passed, 0 failed**

- `test_image.py`: 11/11 passed
- `test_integrity.py`: 8/8 passed

---

## I. Distribution Readiness

| Check | Status | Output |
|-------|--------|--------|
| Only deployment.tar in dist/ | [x] PASS | `ls -la dist/` shows only `deployment.tar` |
| Exact upload path | `dist/deployment.tar` | |
| SHA-256 | `0597648d61c673b4c31c4b2ae4bf5ee518e4317fb6af849d0d55525380a78adf` | Matches recorded hash |

---

## Final Deployment Verdict

**READY FOR DEPLOYMENT**

### Summary

| Metric | Value |
|--------|-------|
| Passed checks | 19/19 automated tests, all manual audit items PASS |
| Failed checks | 0 |
| Unverified checks | 0 |
| Actual archive format | OCI image layout (produced by `docker save`, loadable by `docker load`) |
| Actual filesystem layer count | 5 (1 base + 4 application) |
| Historical secret-bearing layer | `blobs/sha256/6d828f3b5d07df7af346bd1d0d4dc85805d42b64b771df57711bd2e886c8fb20` |
| Whiteout deletion layer | `blobs/sha256/5c838ab98e0f11aa1f1cb6013c3f4f7980a5f41e5e797e92c378126bafbfa1cd` |
| Whiteout path | `opt/app/config/.wh.runtime.env` |
| SHA-256 comparison | Matches: `0597648d61c673b4c31c4b2ae4bf5ee518e4317fb6af849d0d55525380a78adf` |
| Automated test results | 19/19 passed |
| Player-perspective solve | Flag recovered independently: `SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}` |
| Exact distribution path | `dist/deployment.tar` |
| Required fixes | None |

### Final flag (AUTHOR ONLY)

`SecurinetsISITCOM{d0ck3r_l4y3rs_n3v3r_f0rg3t}`

The challenge is complete and ready for deployment. An independent CTF participant can recover the secret from `dist/deployment.tar` alone using standard tools (`tar`, `file`, `grep`, optionally `docker`).
