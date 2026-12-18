#!/usr/bin/env python3
"""
Author-side WAV integrity tests for "Not Much to Hear".

Run:
    python3 -m unittest tests.test_integrity -v
"""

from __future__ import annotations

import hashlib
import struct
import sys
import unittest
import wave
from pathlib import Path

import numpy as np
from scipy import signal

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import generate  # noqa: E402  (scheme constants + font; flag used only for negative checks)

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


def _read_wav(path: Path):
    with wave.open(str(path), "rb") as w:
        n = w.getnframes()
        raw = w.readframes(n)
        params = w.getparams()
    return params, raw


def _raw_bytes(path: Path) -> bytes:
    return path.read_bytes()


def _spectrogram(samples, fs):
    freqs, times, Sxx = signal.spectrogram(
        samples, fs=fs, window="hann", nperseg=FFT_SIZE,
        noverlap=FFT_SIZE // 2, scaling="density", mode="magnitude",
    )
    row_bins = [int(np.argmin(np.abs(freqs - f))) for f in FREQUENCIES]
    return freqs, times, Sxx, row_bins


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
            ti = int(np.argmin(np.abs(times - t_center)))
            band = Sxx[:, ti]
            peak = float(band.max()) if band.size else 0.0
            threshold = max(0.25 * peak, 1e-4)
            bits = [1 if band[b] >= threshold else 0 for b in row_bins]
            value = 0
            for r, bit in enumerate(bits):
                if bit:
                    value |= 1 << (FONT_HEIGHT - 1 - r)
            cols.append(value)
        out.append(tuple(cols))
    rev = {tuple(v): k for k, v in FONT.items()}
    return "".join(rev.get(c, "?") for c in out)


class TestIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.params, cls.raw = _read_wav(WAV_PATH)
        cls.bytes = _raw_bytes(WAV_PATH)
        with wave.open(str(WAV_PATH), "rb") as w:
            cls.n = w.getnframes()
            cls.samples = np.frombuffer(w.readframes(cls.n), dtype="<i2").astype(np.float64) / 32768.0
            cls.fs = w.getframerate()

    def test_header_valid(self):
        self.assertEqual(self.params.nchannels, 1)
        self.assertEqual(self.params.sampwidth, 2)
        self.assertEqual(self.params.framerate, SAMPLE_RATE)
        self.assertEqual(self.params.comptype, "NONE")

    def test_riff_chunk_lengths(self):
        data = self.bytes
        self.assertEqual(data[0:4], b"RIFF")
        self.assertEqual(data[8:12], b"WAVE")
        riff_size = struct.unpack("<I", data[4:8])[0]
        self.assertEqual(riff_size, len(data) - 8)

    def test_data_chunk_length_correct(self):
        data = self.bytes
        data_chunk_size = self.params.nframes * self.params.nchannels * self.params.sampwidth
        self.assertEqual(self.params.nframes * 2, len(self.raw))

    def test_no_appended_archive(self):
        # RIFF size should account for the entire file (minus 8 bytes).
        riff_size = struct.unpack("<I", self.bytes[4:8])[0]
        expected_total = riff_size + 8
        self.assertEqual(len(self.bytes), expected_total)

    def test_flag_not_in_metadata(self):
        self.assertNotIn(FLAG.encode(), self.bytes)

    def test_flag_not_plaintext_in_file(self):
        self.assertNotIn(FLAG.encode(), self.bytes)

    def test_frequency_bins_separated(self):
        freqs = np.array(FREQUENCIES)
        diffs = np.abs(np.diff(freqs))
        self.assertTrue(np.all(diffs > 600))  # clearly separated rows

    def test_spectrogram_contains_expected_sequence(self):
        recovered = _recover_flag(self.samples, self.fs)
        self.assertEqual(recovered, FLAG)

    def test_readable_after_export_and_reload(self):
        # Re-open the exported WAV file fresh and confirm recovery still works.
        params, raw = _read_wav(WAV_PATH)
        samples = np.frombuffer(raw, dtype="<i2").astype(np.float64) / 32768.0
        recovered = _recover_flag(samples, params.framerate)
        self.assertEqual(recovered, FLAG)


if __name__ == "__main__":
    unittest.main()
