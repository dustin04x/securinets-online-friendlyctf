# Not Much to Hear

A beginner-friendly audio steganography CTF challenge. The flag is drawn
directly into the spectrogram of a WAV recording — visible only when the file
is viewed in a spectrogram viewer (Audacity, Sonic Visualiser, etc.).

## Challenge

- **Name:** Not Much to Hear
- **Category:** Steganography
- **Difficulty:** Easy
- **Points:** 100

Participants receive a single file: `dist/recording.wav`. Opening it in a
spectrogram viewer reveals the complete flag.

## Project structure

```
.
├── dist/                 # Participant-facing artifact (recording.wav only)
├── src/                  # Challenge generator
│   └── generate.py
├── tests/                # Author-side verification (private)
│   ├── solve.py          # Independent signal-analysis solver
│   ├── test_audio.py     # Audio format + recoverability tests
│   └── test_integrity.py # WAV header + integrity tests
├── writeup/              # Private solution (AUTHOR ONLY)
│   └── solution.md
├── challenge/            # Public challenge description
│   └── description.md
├── build/                # Private build artifacts (preview, report)
│   ├── spectrogram-preview.png
│   └── generation-report.txt
├── requirements.txt      # Python dependencies
├── Makefile              # Build / test / inspect / clean targets
└── README.md
```

## Dependencies

- Python 3
- NumPy
- SciPy
- Matplotlib

## Setup

Use a Python virtual environment (do not modify the system Python):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Note: activation syntax above is for POSIX shells. On Windows use
`.venv\Scripts\activate`.

## Commands

| Target | Purpose |
|---|---|
| `make generate` | Regenerate `dist/recording.wav`, preview, and report |
| `make test` | Run the author-side audio + integrity tests |
| `make solve` | Run the private signal-analysis solver |
| `make inspect` | Show WAV metadata and preview report |
| `make clean` | Remove generated artifacts |

## Generation

```bash
make generate
```

This deterministically synthesizes the flag into the audio spectrum and writes
`dist/recording.wav` plus private build artifacts in `build/`.

## Testing

```bash
make test
```

Verifies WAV format (PCM 16-bit, mono, 44.1 kHz), duration, no clipping,
valid header/chunk lengths, no appended archive, no flag in metadata, and that
the complete message is recoverable from the spectrogram.

## Solving (author-side verification only)

```bash
make solve
```

Independently analyses the exported WAV and reconstructs the flag from the
spectrogram. Participants do not need this script.

## Distribution

Give participants exactly one file:

```
dist/recording.wav
```

Do not distribute the source code, preview, tests, solver, expected flag, or
private writeup.
