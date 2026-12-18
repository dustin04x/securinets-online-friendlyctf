#!/usr/bin/env python3
"""Integrity tests confirming no plaintext or external payload is embedded.

Verifies that the secret exists ONLY in the audio sample relationship:
    L(t) = B(t) + S(t)
    R(t) = B(t) - S(t)
"""

from __future__ import annotations

import wave
from pathlib import Path

import numpy as np
import pytest

WAV_PATH = Path("dist/recording.wav")
DIST_DIR = Path("dist")
FLAG = "SecurinetsISITCOM{st3r30_m4dness}"
PAYLOAD = "st3r30_m4dness"
MORSE = "...-...--.-....-------..--.---....--..-........"


def test_dist_contains_only_recording():
    entries = [p.name for p in DIST_DIR.iterdir()] if DIST_DIR.exists() else []
    assert entries == ["recording.wav"], f"dist/ contains unexpected files: {entries}"


def test_no_plaintext_flag_in_wav():
    with wave.open(str(WAV_PATH), "rb") as w:
        raw = w.readframes(w.getnframes())
    assert FLAG.encode() not in raw, "full plaintext flag stored in WAV"
    assert PAYLOAD.encode() not in raw, "plaintext payload stored in WAV"
    assert MORSE.encode() not in raw, "plaintext Morse string stored in WAV"


def test_no_text_payload_appended():
    raw = WAV_PATH.read_bytes()
    assert raw[:4] == b"RIFF" and raw[8:12] == b"WAVE"
    # Locate end of the 'data' chunk.
    pos = 12
    data_end = None
    while pos + 8 <= len(raw):
        chunk_id = raw[pos:pos + 4]
        chunk_size = int.from_bytes(raw[pos + 4:pos + 8], "little")
        if chunk_id == b"data":
            data_end = pos + 8 + chunk_size
            break
        pos += 8 + (chunk_size % 2)
    assert data_end is not None, "no data chunk"
    trailing = raw[data_end:]
    assert trailing.strip(b"\x00") == b"", "data appended after WAV data chunk"


def test_only_audio_data():
    """The file contains a single fmt chunk and a single data chunk."""
    raw = WAV_PATH.read_bytes()
    pos = 12
    chunks = []
    while pos + 8 <= len(raw):
        chunk_id = raw[pos:pos + 4]
        chunk_size = int.from_bytes(raw[pos + 4:pos + 8], "little")
        chunks.append(chunk_id)
        pos += 8 + (chunk_size % 2)
    assert chunks.count(b"fmt ") == 1, f"unexpected fmt chunks: {chunks}"
    assert chunks.count(b"data") == 1, f"unexpected data chunks: {chunks}"


def test_flag_recoverable_from_channel_relationship():
    """End-to-end: reload WAV, L - R recovers the Morse payload."""
    with wave.open(str(WAV_PATH), "rb") as w:
        nframes = w.getnframes()
        raw = w.readframes(nframes)
    data = np.frombuffer(raw, dtype=np.int16).astype(np.float64) / 32767.0
    left = data[0::2]
    right = data[1::2]
    diff = left - right
    sum_sig = left + right

    rms = float(np.sqrt(np.mean(diff**2)))
    assert rms > 1e-3, "hidden signal not recoverable from channel difference"

    # The difference must be strongly keyed (Morse present).
    # The sum (pure background) must NOT be keyed: Morse energy contributes
    # nothing to L + R, only the steady background carrier remains.
    from scipy import signal as scipy_signal

    sos = scipy_signal.butter(4, [650 / (44100 / 2), 950 / (44100 / 2)],
                              btype="band", output="sos")

    def keying_ratio(sig):
        filtered = scipy_signal.sosfiltfilt(sos, sig)
        hop = max(1, int(round(0.010 * 44100)))
        frame = max(1, int(round(0.020 * 44100)))
        n_frames = max(1, (filtered.size - frame) // hop + 1)
        rms = np.empty(n_frames)
        for i in range(n_frames):
            seg = filtered[i * hop : i * hop + frame]
            rms[i] = np.sqrt(np.mean(seg**2))
        on = rms > np.percentile(rms, 50)
        on_e = float(np.mean(rms[on])) if on.any() else 0.0
        off_e = float(np.mean(rms[~on])) if (~on).any() else 0.0
        return on_e / (off_e + 1e-9)

    diff_ratio = keying_ratio(diff)
    sum_ratio = keying_ratio(sum_sig)
    assert diff_ratio > 2.0, "difference signal is not keyed (Morse absent)"
    assert sum_ratio < 1.6, f"Morse keying present in channel sum (ratio={sum_ratio:.2f})"
