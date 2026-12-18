#!/usr/bin/env python3
"""Integrity and format tests for dist/recording.wav.

These tests verify the exported WAV is a well-formed stereo 16-bit PCM file
and contains no plaintext flag, metadata payload, or appended archive.
"""

from __future__ import annotations

import struct
import wave
from pathlib import Path

import numpy as np
import pytest

WAV_PATH = Path("dist/recording.wav")
SAMPLE_RATE = 44_100
CHANNELS = 2
SAMPLE_WIDTH = 2
EXPECTED_FLAG = "SecurinetsISITCOM{st3r30_m4dness}"
MIN_DURATION = 19.0
MAX_DURATION = 32.0


def load_wav(path: Path = WAV_PATH):
    with wave.open(str(path), "rb") as w:
        nchannels = w.getnchannels()
        sampwidth = w.getsampwidth()
        framerate = w.getframerate()
        nframes = w.getnframes()
        raw = w.readframes(nframes)
    return {
        "nchannels": nchannels,
        "sampwidth": sampwidth,
        "framerate": framerate,
        "nframes": nframes,
        "raw": raw,
    }


def test_file_exists():
    assert WAV_PATH.exists(), f"{WAV_PATH} is missing"


def test_valid_wav_format():
    info = load_wav()
    assert info["nchannels"] == CHANNELS
    assert info["sampwidth"] == SAMPLE_WIDTH
    assert info["framerate"] == SAMPLE_RATE


def test_duration_in_range():
    info = load_wav()
    duration = info["nframes"] / SAMPLE_RATE
    assert MIN_DURATION <= duration <= MAX_DURATION, f"duration {duration:.3f}s out of range"


def test_reasonable_file_size():
    size = WAV_PATH.stat().st_size
    # 2 bytes * 2 channels * 44100 samples/s * ~20s ~= 3.5 MB minimum
    assert size > 2_000_000, f"file too small: {size} bytes"
    assert size < 20_000_000, f"file unexpectedly large: {size} bytes"


def test_no_clipping():
    info = load_wav()
    data = np.frombuffer(info["raw"], dtype=np.int16)
    assert not np.any(data == 32767), "positive-clipped samples detected"
    assert not np.any(data == -32768), "negative-clipped samples detected"


def test_no_nan_or_inf():
    info = load_wav()
    data = np.frombuffer(info["raw"], dtype=np.int16).astype(np.float64)
    assert np.all(np.isfinite(data)), "non-finite samples detected"


def test_not_silent():
    info = load_wav()
    data = np.frombuffer(info["raw"], dtype=np.int16).astype(np.float64) / 32767.0
    rms = float(np.sqrt(np.mean(data**2)))
    assert rms > 1e-4, "audio appears silent"


def test_no_plaintext_flag_in_raw():
    info = load_wav()
    raw = info["raw"]
    assert EXPECTED_FLAG.encode() not in raw, "plaintext flag found in WAV data"
    assert b"st3r30_m4dness" not in raw, "plaintext payload found in WAV data"


def test_no_appended_payload_after_data_chunk():
    """Walk RIFF chunks and confirm nothing is appended after the data chunk."""
    raw = WAV_PATH.read_bytes()
    assert raw[:4] == b"RIFF", "not a RIFF file"
    assert raw[8:12] == b"WAVE", "not a WAVE file"
    pos = 12
    found_data = False
    while pos + 8 <= len(raw):
        chunk_id = raw[pos : pos + 4]
        chunk_size = struct.unpack("<I", raw[pos + 4 : pos + 8])[0]
        if chunk_id == b"data":
            found_data = True
            data_end = pos + 8 + chunk_size
            # Nothing meaningful should follow the data chunk (allow padding).
            trailing = raw[data_end:]
            assert trailing.strip(b"\x00") == b"", f"data appended after data chunk: {trailing[:64]!r}"
            break
        pos += 8 + (chunk_size % 2)
    assert found_data, "no data chunk found"


def test_audio_playable_header_fields_consistent():
    info = load_wav()
    expected_bytes = info["nframes"] * info["nchannels"] * info["sampwidth"]
    assert len(info["raw"]) == expected_bytes, "header frame count does not match data length"
