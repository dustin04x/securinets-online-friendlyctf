# Docker's Dirty Laundry — CTF Challenge

**Author:** dustin04x  
**Category:** Digital Forensics / Container Forensics  
**Difficulty:** Medium  
**Points:** 150

## Project Structure

```
.
├── dist/
│   └── deployment.tar          # Participant-facing Docker image archive
├── src/
│   ├── Dockerfile              # Builds the multi-layer Docker image
│   ├── app/
│   │   ├── bin/
│   │   │   └── start.sh        # Startup script
│   │   ├── config/
│   │   │   ├── app.conf        # Harmless app config
│   │   │   └── database.conf   # Harmless database config
│   │   └── README.md           # App description
│   └── secrets/
│       └── runtime.env         # PRIVATE: secret file with flag (never distributed)
├── tests/
│   ├── solve.py                # Player-perspective independent solver
│   ├── test_image.py           # Image validity tests
│   └── test_integrity.py       # Integrity and flag-recovery tests
├── writeup/
│   └── solution.md             # AUTHOR ONLY — private author writeup
├── challenge/
│   └── description.md          # Public challenge description
├── build/
│   └── generation-report.txt   # Build metadata
├── README.md
├── Makefile
└── .gitignore
```

## Participant-Facing Artifact

The ONLY file participants receive:

```
dist/deployment.tar
```

This is a genuine Docker image archive created with `docker save`. Everything
else in the repository is private author material.

## Prerequisites

- Docker Engine (tested with Docker 29.10.1)
- Python 3 (for tests and solver)
- `make`

## How to Build the Image

```bash
make build
```

Builds `laundry-service:latest` from `src/Dockerfile` using `src/` as the
build context.

## How to Generate the Artifact

```bash
make generate
```

Exports the image to `dist/deployment.tar` using `docker save`.

## How to Run Automated Tests

```bash
make test
```

Runs `tests/test_image.py` and `tests/test_integrity.py`.

## How to Run the Private Solver

```bash
make solve
```

Runs `tests/solve.py` against `dist/deployment.tar`.

## How to Inspect the Image

```bash
make inspect
```

Loads the image and shows `docker history`.

## Privacy

- **Private** (do not distribute): `src/`, `tests/`, `writeup/`, `build/`
- **Public** (distribute to participants): `dist/deployment.tar` only
