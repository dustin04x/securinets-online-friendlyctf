#!/usr/bin/env python3
"""
Generate the "Not Much to Hear" steganography challenge WAV.

The flag ``SecurinetsISITCOM{th3_s0und_w4s_th3_m3ss4g3}`` is drawn directly
into the audio spectrum using a 5x7 bitmap font:

  * each bitmap row  -> one fixed frequency (row 0 = highest frequency, so
    glyphs render upright in a spectrogram where low frequency is at the bottom)
  * each bitmap column -> one consecutive time slice
  * every lit pixel   -> a sine tone at that row's frequency for that time slice

The result is a plain mono 16-bit PCM WAV (44.1 kHz, ~31 s). Listening reveals
nothing; opening the file in Audacity / Sonic Visualiser and switching to
spectrogram view shows the complete flag.

Run:
    python3 src/generate.py

Artifacts produced:
    dist/recording.wav          (participant-facing)
    build/spectrogram-preview.png   (private author preview, analysed from the WAV)
    build/generation-report.txt     (private technical report)
"""

from __future__ import annotations

import hashlib
import math
import struct
import sys
import wave
from pathlib import Path

import numpy as np
from scipy import signal
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# --------------------------------------------------------------------------- #
# Challenge constants
# --------------------------------------------------------------------------- #

FLAG = "SecurinetsISITCOM{Th3_S0und_1s_Th3_m3ss4ge}"

SAMPLE_RATE = 44_100          # Hz
CHANNELS = 1                  # mono
SAMPLE_WIDTH = 2              # 16-bit PCM
DTYPE = np.int16

PIXEL_DURATION = 0.12         # seconds per bitmap column
CHAR_GAP_COLUMNS = 1          # silent columns between characters
PAD_START = 1.0               # seconds of silence before the message
PAD_END = 1.5                 # seconds of silence after the message

# Seven clearly separated frequencies (row 0 == top of glyph == highest pitch
# so letters render upright in a spectrogram where low frequency is at the bottom).
FREQUENCIES = [6600, 5700, 4800, 3900, 3000, 2100, 1200]  # Hz, len == 7
FONT_HEIGHT = len(FREQUENCIES)  # 7 rows
FONT_WIDTH = 5                  # 5 columns per glyph

PER_TONE_AMPLITUDE = 0.20       # per illuminated sine (peak), before column cap
COLUMN_PEAK_CAP = 0.70          # max peak amplitude for any single column
TARGET_PEAK = 0.85              # final normalisation peak (well below clipping)
NOISE_AMPLITUDE = 0.001         # subtle background texture
HUM_AMPLITUDE = 0.001           # very low 60 Hz hum
RNG_SEED = 20260116             # deterministic noise

BASE_DIR = Path(__file__).resolve().parent.parent
DIST_DIR = BASE_DIR / "dist"
BUILD_DIR = BASE_DIR / "build"
WAV_PATH = DIST_DIR / "recording.wav"
PREVIEW_PATH = BUILD_DIR / "spectrogram-preview.png"
REPORT_PATH = BUILD_DIR / "generation-report.txt"

FFT_SIZE = 4096                 # reference spectrogram FFT size


# --------------------------------------------------------------------------- #
# 5x7 bitmap font (column-major). Each glyph is FONT_WIDTH columns; each
# column is a 7-bit int where bit 6 is the top row and bit 0 the bottom row.
# --------------------------------------------------------------------------- #

def _col(*rows):
    """Pack 7 booleans (top -> bottom) into one 7-bit column int."""
    value = 0
    for i, lit in enumerate(rows):  # i == 0 is top row
        if lit:
            value |= 1 << (FONT_HEIGHT - 1 - i)
    return value


def _glyph(*columns):
    return list(columns)


# Off / space
SPACE = _glyph(0, 0, 0, 0, 0)

def _col(*rows):
    """Pack 7 booleans (top -> bottom) into one 7-bit column int."""
    value = 0
    for i, lit in enumerate(rows):  # i == 0 is top row
        if lit:
            value |= 1 << (FONT_HEIGHT - 1 - i)
    return value


def _glyph(*columns):
    return list(columns)


# Off / space
SPACE = _glyph(0, 0, 0, 0, 0)

FONT: dict[str, list[int]] = {}
FONT[" "] = [0, 0, 0, 0, 0]


def add(char: str, grid: list[str]):
    """Register a glyph from a 7-row x 5-col grid of '#'/'.' strings."""
    columns: list[int] = []
    for c in range(FONT_WIDTH):
        value = 0
        for r in range(FONT_HEIGHT):
            if grid[r][c] == "#":
                value |= 1 << (FONT_HEIGHT - 1 - r)
        columns.append(value)
    FONT[char] = columns


# Uppercase letters
add("A", [
    "..#..",
    ".#.#.",
    "#...#",
    "#####",
    "#...#",
    "#...#",
    "#...#",
])
add("B", [
    "####.",
    "#...#",
    "####.",
    "#...#",
    "#...#",
    "#...#",
    "####.",
])
add("C", [
    ".###.",
    "#...#",
    "#....",
    "#....",
    "#...#",
    "#...#",
    ".###.",
])
add("D", [
    "####.",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    "####.",
])
add("E", [
    "#####",
    "#....",
    "#####",
    "#....",
    "#....",
    "#....",
    "#####",
])
add("F", [
    "#####",
    "#....",
    "#####",
    "#....",
    "#....",
    "#....",
    "#....",
])
add("G", [
    ".###.",
    "#...#",
    "#....",
    "#..##",
    "#...#",
    "#...#",
    ".###.",
])
add("H", [
    "#...#",
    "#...#",
    "#####",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
])
add("I", [
    "#####",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
    "#####",
])
add("J", [
    "....#",
    "....#",
    "....#",
    "....#",
    "#...#",
    "#...#",
    ".###.",
])
add("K", [
    "#...#",
    "#.#..",
    "##.#.",
    "#.#..",
    "#.#..",
    "#.#..",
    "#...#",
])
add("L", [
    "#....",
    "#....",
    "#....",
    "#....",
    "#....",
    "#....",
    "#####",
])
add("M", [
    "#...#",
    "##.##",
    "#.#.#",
    "#.#.#",
    "#...#",
    "#...#",
    "#...#",
])
add("N", [
    "#...#",
    "##..#",
    "#.#.#",
    "#..##",
    "#...#",
    "#...#",
    "#...#",
])
add("O", [
    ".###.",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    ".###.",
])
add("P", [
    "####.",
    "#...#",
    "####.",
    "#....",
    "#....",
    "#....",
    "#....",
])
add("Q", [
    ".###.",
    "#...#",
    "#...#",
    "#.#.#",
    "#..##",
    "#...#",
    ".###.",
])
add("R", [
    "####.",
    "#...#",
    "####.",
    "#.#..",
    "#.#..",
    "#.#..",
    "#...#",
])
add("S", [
    ".###.",
    "#....",
    ".##..",
    "....#",
    "#...#",
    "#...#",
    ".###.",
])
add("T", [
    "#####",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
])
add("U", [
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    ".###.",
])
add("V", [
    "#...#",
    "#...#",
    "#.#.#",
    "#.#.#",
    "#.#.#",
    ".#.#.",
    ".#.#.",
])
add("W", [
    "#...#",
    "#...#",
    "#.#.#",
    "#.#.#",
    "#.#.#",
    "#.#.#",
    ".#.#.",
])
add("X", [
    "#...#",
    ".#.#.",
    "..#..",
    ".#.#.",
    "#...#",
    "#...#",
    "#...#",
])
add("Y", [
    "#...#",
    ".#.#.",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
])
add("Z", [
    "#####",
    "...#.",
    "..#..",
    ".#.#.",
    "#....",
    "#....",
    "#####",
])

# Lowercase letters
add("a", [
    ".....",
    ".##..",
    "#.#..",
    ".##..",
    "#.#..",
    "#.#..",
    ".##..",
])
add("b", [
    "#....",
    "###..",
    "#.#..",
    "#.#..",
    "#.#..",
    "#.#..",
    "###..",
])
add("c", [
    ".....",
    ".###.",
    "#....",
    "#....",
    "#....",
    "#....",
    ".###.",
])
add("d", [
    "....#",
    "..##.",
    ".#.#.",
    ".#.#.",
    ".#.#.",
    ".#.#.",
    "..##.",
])
add("e", [
    ".....",
    ".###.",
    "#....",
    "####.",
    "#....",
    "#....",
    ".###.",
])
add("f", [
    ".....",
    "..#..",
    ".#...",
    "#####",
    "..#..",
    "..#..",
    "..#..",
])
add("g", [
    ".....",
    ".###.",
    "#...#",
    "#...#",
    ".####",
    "....#",
    ".###.",
])
add("h", [
    "#....",
    "###..",
    "#.#..",
    "#.#..",
    "#.#..",
    "#.#..",
    "#.#..",
])
add("i", [
    ".#...",
    ".#...",
    ".#...",
    ".#...",
    ".#...",
    ".#...",
    ".#.#.",
])
add("j", [
    "....#",
    "....#",
    "....#",
    "....#",
    ".#.#.",
    ".#.#.",
    ".#.#.",
])
add("k", [
    "#....",
    "#.#..",
    "##.#.",
    ".#.#.",
    ".#.#.",
    ".#.#.",
    "#.#..",
])
add("l", [
    "#....",
    "#....",
    "#....",
    "#....",
    "#....",
    "#....",
    "#....",
])
add("m", [
    ".....",
    "##.##",
    "#.#.#",
    "#.#.#",
    "#.#.#",
    "#.#.#",
    "#.#.#",
])
add("n", [
    ".....",
    "###..",
    "#.#..",
    "#.#..",
    "#.#..",
    "#.#..",
    "#.#..",
])
add("o", [
    ".....",
    ".###.",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    ".###.",
])
add("p", [
    ".....",
    "###..",
    "#.#..",
    "###..",
    "#....",
    "#....",
    "#....",
])
add("q", [
    "....#",
    "..##.",
    ".#.#.",
    ".#.#.",
    ".#.#.",
    ".##..",
    "...#.",
])
add("r", [
    ".....",
    "##...",
    "#.#..",
    "#.#..",
    "#.#..",
    "#.#..",
    "#.#..",
])
add("s", [
    ".....",
    ".###.",
    "#....",
    ".##..",
    "....#",
    "#...#",
    ".###.",
])
add("t", [
    "..#..",
    "..#..",
    "#####",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
])
add("u", [
    ".....",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    ".###.",
])
add("v", [
    ".....",
    "#...#",
    "#...#",
    "#.#.#",
    "#.#.#",
    ".#.#.",
    ".#.#.",
])
add("w", [
    ".....",
    "#...#",
    "#...#",
    "#.#.#",
    "#.#.#",
    "#.#.#",
    ".#.#.",
])
add("x", [
    ".....",
    "#...#",
    ".#.#.",
    "..#..",
    ".#.#.",
    "#...#",
    "#...#",
])
add("y", [
    ".....",
    "#...#",
    "#...#",
    ".#.#.",
    "..#..",
    "..#..",
    "..#..",
])
add("z", [
    ".....",
    "#####",
    "...#.",
    "..#..",
    ".#.#.",
    "#....",
    "#####",
])

# Digits
add("0", [
    "#####",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    "#...#",
    "#####",
])
add("1", [
    "..#..",
    ".##..",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
    "..#..",
])
add("2", [
    "#####",
    "...#.",
    "..#..",
    ".#.#.",
    "#....",
    "#....",
    "#####",
])
add("3", [
    "#####",
    "...#.",
    ".###.",
    "...#.",
    "...#.",
    "...#.",
    "#####",
])
add("4", [
    "...#.",
    "..#..",
    ".#.#.",
    "#.#.#",
    "#####",
    "...#.",
    "...#.",
])
add("5", [
    "#####",
    "#....",
    "####.",
    "....#",
    "....#",
    "#...#",
    ".###.",
])
add("6", [
    ".###.",
    "#....",
    "####.",
    "#...#",
    "#...#",
    "#...#",
    ".###.",
])
add("7", [
    "#####",
    "...#.",
    "..#..",
    ".#.#.",
    "#....",
    "#....",
    "#....",
])
add("8", [
    ".###.",
    "#...#",
    ".###.",
    "#...#",
    "#...#",
    "#...#",
    ".###.",
])
add("9", [
    ".###.",
    "#...#",
    "#...#",
    ".####",
    "....#",
    "....#",
    ".###.",
])

# Punctuation / symbols
add("_", [
    ".....",
    ".....",
    ".....",
    ".....",
    ".....",
    ".....",
    "#####",
])
add("{", [
    "..#..",
    ".#.#.",
    "#...#",
    "#....",
    "#...#",
    ".#.#.",
    "..#..",
])
add("}", [
    "..#..",
    ".#.#.",
    "...#.",
    "....#",
    "...#.",
    ".#.#.",
    "..#..",
])


# --------------------------------------------------------------------------- #
# Synthesis
# --------------------------------------------------------------------------- #

def _tone_segment(freq: float, duration: float) -> np.ndarray:
    """One Hann-enveloped sine tone at ``freq`` for ``duration`` seconds."""
    n = int(round(SAMPLE_RATE * duration))
    t = np.arange(n) / SAMPLE_RATE
    env = np.hanning(n)
    return np.sin(2.0 * math.pi * freq * t) * env


def _silence(duration: float) -> np.ndarray:
    return np.zeros(int(round(SAMPLE_RATE * duration)), dtype=np.float64)


def _column_samples(lit_rows: list[int]) -> np.ndarray:
    """Samples for one bitmap column: sum of tones for the lit rows.

    The per-tone amplitude is capped so the column's peak never exceeds
    COLUMN_PEAK_CAP, keeping every lit pixel bright while avoiding clipping
    even when many rows are lit simultaneously (e.g. the middle bar of "B").
    """
    n = int(round(SAMPLE_RATE * PIXEL_DURATION))
    t = np.arange(n) / SAMPLE_RATE
    env = np.hanning(n)
    num_lit = len(lit_rows)
    if num_lit == 0:
        return np.zeros(n, dtype=np.float64)
    per_tone = min(PER_TONE_AMPLITUDE, COLUMN_PEAK_CAP / num_lit)
    seg = np.zeros(n, dtype=np.float64)
    for row in lit_rows:
        seg += np.sin(2.0 * math.pi * FREQUENCIES[row] * t) * env * per_tone
    return seg


def build_waveform() -> np.ndarray:
    """Assemble the full float64 waveform (pre-normalisation)."""
    parts: list[np.ndarray] = []

    parts.append(_silence(PAD_START))

    for ch in FLAG:
        glyph = FONT.get(ch, FONT[" "])
        for col_idx in range(FONT_WIDTH):
            lit_rows = [r for r in range(FONT_HEIGHT) if (glyph[col_idx] >> (FONT_HEIGHT - 1 - r)) & 1]
            parts.append(_column_samples(lit_rows))
        # horizontal gap between characters (silence)
        parts.append(_silence(PIXEL_DURATION * CHAR_GAP_COLUMNS))

    parts.append(_silence(PAD_END))

    waveform = np.concatenate(parts)

    # Subtle background texture so the file does not read as pure tones.
    rng = np.random.RandomState(RNG_SEED)
    noise = rng.uniform(-1.0, 1.0, size=waveform.shape[0]) * NOISE_AMPLITUDE
    t = np.arange(waveform.shape[0]) / SAMPLE_RATE
    hum = np.sin(2.0 * math.pi * 60.0 * t) * HUM_AMPLITUDE
    waveform = waveform + noise + hum

    # Normalise to a safe peak (no clipping).
    peak = float(np.max(np.abs(waveform)))
    if peak > 0:
        waveform = waveform * (TARGET_PEAK / peak)
    return waveform


def to_int16(waveform: np.ndarray) -> bytes:
    clipped = np.clip(waveform, -1.0, 1.0)
    samples = (clipped * 32767.0).astype(np.int16)
    return struct.pack("<" + "h" * len(samples), *samples)


def write_wav(path: Path, samples: bytes) -> None:
    with wave.open(str(path), "wb") as w:
        w.setnchannels(CHANNELS)
        w.setsampwidth(SAMPLE_WIDTH)
        w.setframerate(SAMPLE_RATE)
        w.writeframes(samples)


# --------------------------------------------------------------------------- #
# Preview + report
# --------------------------------------------------------------------------- #

def _analyse_wav(path: Path) -> tuple[np.ndarray, int, np.ndarray, np.ndarray]:
    """Reload the WAV and return (samples_float, fs, freqs, times, Sxx)."""
    with wave.open(str(path), "rb") as w:
        n = w.getnframes()
        raw = w.readframes(n)
    fs = w.getframerate()
    samples = np.frombuffer(raw, dtype="<i2").astype(np.float64) / 32768.0
    freqs, times, Sxx = signal.spectrogram(
        samples, fs=fs, window="hann", nperseg=FFT_SIZE, noverlap=FFT_SIZE // 2,
        scaling="density", mode="magnitude",
    )
    return samples, fs, freqs, times, Sxx


def make_preview(path: Path) -> None:
    samples, fs, freqs, times, Sxx = _analyse_wav(path)
    Sxx_db = 20.0 * np.log10(Sxx + 1e-12)

    fig, ax = plt.subplots(figsize=(16, 4), dpi=150)
    mesh = ax.pcolormesh(
        times, freqs, Sxx_db, shading="auto", cmap="magma", vmin=-60, vmax=-20,
    )
    ax.set_ylim(900, 7100)
    ax.set_xlim(PAD_START - 0.2, PAD_START + 30.0)
    ax.set_xlabel("Time (s)")
    ax.set_ylabel("Frequency (Hz)")
    ax.set_title("Not Much to Hear — spectrogram preview (from exported WAV)")
    fig.colorbar(mesh, ax=ax, label="Magnitude (dB)")
    fig.tight_layout()
    fig.savefig(PREVIEW_PATH)
    plt.close(fig)


def write_report(path: Path, wav_path: Path) -> None:
    samples, fs, freqs, times, Sxx = _analyse_wav(wav_path)
    peak = float(np.max(np.abs(samples)))
    rms = float(np.sqrt(np.mean(samples ** 2)))
    duration = samples.shape[0] / fs

    with open(wav_path, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    size = wav_path.stat().st_size

    lines = [
        "Not Much to Hear — generation report (author-only)",
        "=====================================================",
        f"Output file:        {wav_path}",
        f"File size:          {size} bytes",
        f"Duration:           {duration:.4f} s",
        f"Sample rate:        {fs} Hz",
        f"Channels:           {CHANNELS} (mono)",
        f"PCM format:         signed 16-bit",
        f"Peak amplitude:     {peak:.4f} (of 1.0)",
        f"RMS level:          {rms:.6f}",
        f"FFT size:           {FFT_SIZE}",
        f"Frequency range:    {min(FREQUENCIES)}–{max(FREQUENCIES)} Hz",
        f"SHA-256:            {digest}",
        f"Flag (author only): {FLAG}",
    ]
    path.write_text("\n".join(lines) + "\n")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main() -> None:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    waveform = build_waveform()
    samples = to_int16(waveform)
    write_wav(WAV_PATH, samples)

    # Re-analyse the exported file for the preview and report (never the raw
    # bitmap, so the preview honestly reflects what a participant receives).
    make_preview(WAV_PATH)
    write_report(REPORT_PATH, WAV_PATH)

    duration = waveform.shape[0] / SAMPLE_RATE
    peak = float(np.max(np.abs(waveform)))
    print(f"Wrote {WAV_PATH}")
    print(f"  duration: {duration:.3f} s  |  peak: {peak:.3f}  |  "
          f"sample rate: {SAMPLE_RATE} Hz  |  mono 16-bit PCM")
    print(f"  preview: {PREVIEW_PATH}")
    print(f"  report:  {REPORT_PATH}")


if __name__ == "__main__":
    main()
