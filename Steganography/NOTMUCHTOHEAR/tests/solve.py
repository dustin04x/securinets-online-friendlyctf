#!/usr/bin/env python3
"""
Private author-side solver for "Not Much to Hear".

Independently analyses the exported WAV and reconstructs the flag from the
spectrogram, using only signal processing. It does NOT read the flag from the
generator source or print a stored string.

It mirrors the encoding scheme (frequencies, pixel duration, timing grid) but
recovers every character purely from measured spectral energy.

Usage:
    python3 tests/solve.py [path/to/recording.wav]
"""

from __future__ import annotations

import sys
import wave
from pathlib import Path

import numpy as np
from scipy import signal

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import generate  # noqa: E402  (reuses the public scheme constants + font)

SAMPLE_RATE = generate.SAMPLE_RATE
FONT_HEIGHT = generate.FONT_HEIGHT
FONT_WIDTH = generate.FONT_WIDTH
FREQUENCIES = generate.FREQUENCIES
FONT = generate.FONT
PIXEL_DURATION = generate.PIXEL_DURATION
CHAR_GAP_COLUMNS = generate.CHAR_GAP_COLUMNS

FFT_SIZE = 4096
# A pixel counts as "lit" if its spectral energy exceeds this fraction of the
# loudest frequency row in the same time column.
LIT_FRACTION = 0.25
# Absolute floor below which nothing is lit (guards against noise).
ABSOLUTE_FLOOR = 1e-4


def load_wav(path: Path) -> tuple[np.ndarray, int]:
    with wave.open(str(path), "rb") as w:
        n = w.getnframes()
        raw = w.readframes(n)
        fs = w.getframerate()
    samples = np.frombuffer(raw, dtype="<i2").astype(np.float64) / 32768.0
    return samples, fs


def spectrogram(samples: np.ndarray, fs: int):
    freqs, times, Sxx = signal.spectrogram(
        samples, fs=fs, window="hann", nperseg=FFT_SIZE,
        noverlap=FFT_SIZE // 2, scaling="density", mode="magnitude",
    )
    # Bin index closest to each encoding frequency.
    row_bins = [_nearest_index(freqs, f) for f in FREQUENCIES]
    return freqs, times, Sxx, row_bins


def _nearest_index(values: np.ndarray, target: float) -> int:
    return int(np.argmin(np.abs(values - target)))


def column_energy(Sxx: np.ndarray, times: np.ndarray, row_bins: list[int],
                  t_center: float) -> np.ndarray:
    """Energy at each encoding frequency row for the column centred at t_center."""
    ti = _nearest_index(times, t_center)
    band = Sxx[:, ti]
    return np.array([band[b] for b in row_bins], dtype=np.float64)


def decode_column(band: np.ndarray) -> list[int]:
    """Which frequency rows are lit in this column (top -> bottom)."""
    peak = float(band.max()) if band.size else 0.0
    threshold = max(LIT_FRACTION * peak, ABSOLUTE_FLOOR)
    lit = [1 if band[r] >= threshold else 0 for r in range(FONT_HEIGHT)]
    return lit


def bitmap_to_columns(lit_matrix: list[list[int]]) -> list[int]:
    """Convert a list of lit rows (top->bottom) per column into column ints."""
    columns = []
    for lit in lit_matrix:
        value = 0
        for r, bit in enumerate(lit):  # r == 0 is top row
            if bit:
                value |= 1 << (FONT_HEIGHT - 1 - r)
        columns.append(value)
    return columns


def reverse_font() -> dict[tuple[int, ...], str]:
    return {tuple(cols): ch for ch, cols in FONT.items()}


def solve(path: Path) -> str:
    samples, fs = load_wav(path)
    freqs, times, Sxx, row_bins = spectrogram(samples, fs)

    # Total energy per spectrogram time bin to locate the active message region
    # (the pads are silence + only subtle noise). Use a low percentile as a
    # robust noise-floor estimate so the message itself does not raise the floor.
    total_energy = Sxx.sum(axis=0)
    noise_floor = float(np.percentile(total_energy, 10))
    active = total_energy > noise_floor * 2.0
    if not active.any():
        return ""
    active_times = times[active]
    onset = float(active_times.min())
    offset = float(active_times.max())

    n_columns_per_char = FONT_WIDTH + CHAR_GAP_COLUMNS
    total_columns = int(round((offset - onset) / PIXEL_DURATION))
    # The last column of the message is followed by a silent gap, so add it back
    # to make the column count a whole number of characters.
    total_columns += CHAR_GAP_COLUMNS
    n_chars = total_columns // n_columns_per_char

    rev = reverse_font()
    recovered: list[str] = []

    for ch_idx in range(n_chars):
        glyph_columns: list[int] = []
        for col_in_char in range(FONT_WIDTH):
            col_index = ch_idx * n_columns_per_char + col_in_char
            t_center = onset + (col_index + 0.5) * PIXEL_DURATION
            band = column_energy(Sxx, times, row_bins, t_center)
            lit = decode_column(band)
            glyph_columns.append(bitmap_to_columns([lit])[0])
        glyph_key = tuple(glyph_columns)
        recovered.append(rev.get(glyph_key, "?"))

    return "".join(recovered)


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else \
        Path(__file__).resolve().parent.parent / "dist" / "recording.wav"
    if not path.exists():
        print(f"WAV not found: {path}", file=sys.stderr)
        return 1
    recovered = solve(path)
    print(f"Recovered flag: {recovered}")
    print(f"Expected flag : {generate.FLAG}")
    print(f"Match: {recovered == generate.FLAG}")
    return 0 if recovered == generate.FLAG else 1


if __name__ == "__main__":
    raise SystemExit(main())
