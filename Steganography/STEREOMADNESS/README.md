# Stereo Madness

Steganography CTF challenge for Securinets ISITCOM. A hidden Morse code
transmission is carried in a stereo WAV recording using phase-inverted audio
channels.

## Challenge

- **Name:** Stereo Madness
- **Category:** Steganography
- **Difficulty:** Easy–Medium
- **Points:** 150
- **Author:** dustin04x
- **Flag:** `SecurinetsISITCOM{st3r30_m4dness}` (author-only)

Participants receive exactly one file: `dist/recording.wav`. The recording
contains two channels built as:

```
L(t) = B(t) + S(t)
R(t) = B(t) - S(t)
```

where `B(t)` is a shared ordinary background and `S(t)` is a quiet Morse tone
signal with opposite polarity in each channel. Inverting the right channel and
mixing it with the left cancels the background and reveals the Morse message.

## Project structure

```
dist/recording.wav   # participant-facing artifact (the only file to distribute)
src/generate.py      # deterministic challenge generator (author-side)
tests/               # automated verification + independent signal solver
build/               # private diagnostic audio + previews + report
writeup/solution.md  # AUTHOR ONLY solution writeup
challenge/description.md  # public challenge description
requirements.txt     # Python dependencies
Makefile             # build/test/solve/inspect/clean targets
.gitignore
```

## Setup

Use a Python virtual environment (do not touch the system Python):

```bash
python3 -m venv venv
. venv/bin/activate
pip install -r requirements.txt
```

## Targets

```bash
make setup        # create venv and install dependencies
make generate     # regenerate dist/recording.wav and build/ diagnostics
make test         # run the automated test suite
make solve        # run the independent signal-analysis solver
make inspect      # show WAV metadata and the generation report
make clean        # remove generated artifacts (dist/, build/)
```

## Distribution

Distribute ONLY `dist/recording.wav` to participants. Do not include the
generator, solver, writeup, channel dumps, or previews.

## Solving (participant perspective)

Open `recording.wav` in Audacity:

1. Confirm the track is stereo.
2. `Tracks → Mix → Split Stereo to Mono`.
3. Select the right channel; `Effect → Special → Invert` (polarity inversion).
4. Select both mono tracks; `Tracks → Mix → Mix and Render`.
5. Listen to the recovered Morse tone; decode with an International Morse chart.
6. Normalise the payload to lowercase and submit:
   `SecurinetsISITCOM{st3r30_m4dness}`

No Python, custom decoder, internet access, or password is required.
