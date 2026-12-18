#!/usr/bin/env python3
"""
Author-side audio integrity tests for "Not Much to Hear".

Run:
    python3 -m unittest tests.test_audio -v
"""

from __future__ import annotations

import struct
import sys
import unittest
import wave
from pathlib import Path

import numpy as np
from scipy import signal

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import generate  # noqa: E402  (reuses the encoding scheme + font, not the flag string)

WAV_PATH = generate.WAV_PATH
FLAG = generate.FLAG
SAMPLE_RATE = generate.SAMPLE_RATE
FFT_SIZE = generate.FFT_SIZE
FONT_HEIGHT = generate.FONT_HEIGHT
FONT_WIDTH = generate.FONT_WIDTH
FREQUENCIES = generate.FREQUENCIES
FONT = generate.FONT
PIXEL_DURATION = generate.PIXEL_DURATION
CHAR_GAP_COLUMNS = generate.CHAR_GAP_COLUMNS
PAD_START = generate.PAD_START


def _load_wav(path: Path):
    with wave.open(str(path), "rb") as w:
        n = w.getnframes()
        raw = w.readframes(n)
        fs = w.getframerate()
        channels = w.getnchannels()
        sampwidth = w.getsampwidth()
        comptype = w.getcomptype()
    samples = np.frombuffer(raw, dtype="<i2").astype(np.float64) / 32768.0
    return samples, fs, channels, sampwidth, comptype


def _spectrogram(samples, fs):
    freqs, times, Sxx = signal.spectrogram(
        samples, fs=fs, window="hann", nperseg=FFT_SIZE,
        noverlap=FFT_SIZE // 2, scaling="density", mode="magnitude",
    )
    row_bins = [int(np.argmin(np.abs(freqs - f))) for f in FREQUENCIES]
    return freqs, times, Sxx, row_bins


def _column_bits(Sxx, row_bins, times, t_center):
    ti = int(np.argmin(np.abs(times - t_center)))
    band = Sxx[:, ti]
    peak = float(band.max()) if band.size else 0.0
    threshold = max(0.25 * peak, 1e-4)
    return [1 if band[b] >= threshold else 0 for b in row_bins]


def _cols_to_int(bits):
    value = 0
    for r, bit in enumerate(bits):
        if bit:
            value |= 1 << (FONT_HEIGHT - 1 - r)
    return value


def _recover_flag(samples, fs):
    freqs, times, Sxx, row_bins = _spectrogram(samples, fs)
    total_energy = Sxx.sum(axis=0)
    noise_floor = float(np.percentile(total_energy, 10))
    active = total_energy > noise_floor * 2.0
    if not active.any():
        return ""
    onset = float(times[active].min())
    offset = float(times[active].max())
    n_cols_per_char = FONT_WIDTH + CHAR_GAP_COLUMNS
    total_cols = int(round((offset - onset) / PIXEL_DURATION)) + CHAR_GAP_COLUMNS
    n_chars = total_cols // n_cols_per_char
    out = []
    for ch in range(n_chars):
        cols = []
        for col_in_char in range(FONT_WIDTH):
            col_index = ch * n_cols_per_char + col_in_char
            t_center = onset + (col_index + 0.5) * PIXEL_DURATION
            cols.append(_cols_to_int(_column_bits(Sxx, row_bins, times, t_center)))
        out.append(tuple(cols))
    rev = {tuple(v): k for k, v in FONT.items()}
    return "".join(rev.get(c, "?") for c in out)


class TestAudio(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples, cls.fs, cls.channels, cls.sampwidth, cls.comptype = _load_wav(WAV_PATH)

    def test_wav_exists_and_readable(self):
        self.assertTrue(WAV_PATH.exists())
        self.assertIsNotNone(self.samples)

    def test_pcm_signed_16_bit(self):
        self.assertEqual(self.sampwidth, 2)

    def test_mono(self):
        self.assertEqual(self.channels, 1)

    def test_sample_rate(self):
        self.assertEqual(self.fs, SAMPLE_RATE)

    def test_duration_reasonable(self):
        duration = self.samples.shape[0] / self.fs
        self.assertGreater(duration, 25)
        self.assertLess(duration, 45)

    def test_not_silent(self):
        self.assertGreater(float(np.max(np.abs(self.samples))), 0.01)

    def test_no_clipping(self):
        self.assertLessEqual(float(np.max(np.abs(self.samples))), 1.0)

    def test_encoded_signal_present(self):
        freqs, times, Sxx, row_bins = _spectrogram(self.samples, self.fs)
        band = Sxx[:, int(np.argmin(np.abs(times - (PAD_START + 0.06))))]
        self.assertGreater(float(band.max()), 1e-3)

    def test_complete_message_recoverable(self):
        recovered = _recover_flag(self.samples, self.fs)
        self.assertEqual(recovered, FLAG)


if __name__ == "__main__":
    unittest.main()
