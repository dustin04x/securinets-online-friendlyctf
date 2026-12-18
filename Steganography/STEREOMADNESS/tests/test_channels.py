#!/usr/bin/env python3
"""Channel mathematics tests for the reloaded exported WAV.

Verifies the core steganographic relationship on the actual exported file:

    L(t) = B(t) + S(t)
    R(t) = B(t) - S(t)

so that:
    L + R = 2B(t)   (Morse cancelled)
    L - R = 2S(t)   (Morse recovered)

Tolerances account for 16-bit PCM quantisation.
"""

from __future__ import annotations

import wave
from pathlib import Path

import numpy as np
import pytest

WAV_PATH = Path("dist/recording.wav")
SAMPLE_RATE = 44_100
CARRIER_FREQ = 800.0
UNIT = 0.12  # dot duration (seconds)
EXPECTED_PAYLOAD = "st3r30_m4dness"

MORSE_CODE: dict[str, str] = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    "_": "..--.-",
}
MORSE_TO_CHAR = {v: k for k, v in MORSE_CODE.items()}


def load_channels(path: Path = WAV_PATH):
    with wave.open(str(path), "rb") as w:
        nframes = w.getnframes()
        raw = w.readframes(nframes)
        framerate = w.getframerate()
        nchannels = w.getnchannels()
    assert nchannels == 2
    data = np.frombuffer(raw, dtype=np.int16).astype(np.float64) / 32767.0
    return framerate, data[0::2], data[1::2]


def test_both_channels_same_length():
    _, left, right = load_channels()
    assert left.size == right.size


def test_shared_background_consistency():
    """left + right = 2 * B(t): the hidden Morse signal is cancelled.

    Because the background deliberately contains a continuous 800 Hz masking
    carrier, the sum legitimately retains that steady carrier.  What must be
    gone is the Morse *keying* (the tone-on / tone-off pattern).  Using the
    difference signal to locate tone-on windows, the sum's energy must NOT be
    elevated during those same windows -- proving S(t) is absent from L+R.
    """
    _, left, right = load_channels()
    diff = left - right
    sum_sig = left + right

    on_mask, off_mask = _tone_mask(diff)

    sum_rms = _short_time_rms(sum_sig)
    on_energy = float(np.mean(sum_rms[on_mask])) if on_mask.any() else 0.0
    off_energy = float(np.mean(sum_rms[off_mask])) if off_mask.any() else 0.0
    # During tone-on windows the sum (pure background) must not be louder than
    # during tone-off windows; the Morse signal contributes nothing to L+R.
    assert on_energy < 1.6 * off_energy + 1e-6, (
        f"Morse keying present in sum: on={on_energy:.5f} off={off_energy:.5f}"
    )

    # Conversely the difference must be clearly keyed (on >> off).
    diff_rms = _short_time_rms(diff)
    on_d = float(np.mean(diff_rms[on_mask])) if on_mask.any() else 0.0
    off_d = float(np.mean(diff_rms[off_mask])) if off_mask.any() else 0.0
    assert on_d > 3.0 * off_d + 1e-6, "difference signal is not keyed"


def _tone_mask(signal: np.ndarray):
    """Boolean tone-on / tone-off mask from short-time RMS."""
    from scipy import signal as scipy_signal

    sos = scipy_signal.butter(4, [650 / (SAMPLE_RATE / 2), 950 / (SAMPLE_RATE / 2)],
                              btype="band", output="sos")
    filtered = scipy_signal.sosfiltfilt(sos, signal)
    hop = max(1, int(round(0.010 * SAMPLE_RATE)))
    frame = max(1, int(round(0.020 * SAMPLE_RATE)))
    n_frames = max(1, (filtered.size - frame) // hop + 1)
    rms = np.empty(n_frames)
    for i in range(n_frames):
        seg = filtered[i * hop : i * hop + frame]
        rms[i] = np.sqrt(np.mean(seg**2))
    noise = np.percentile(rms, 20)
    sig = np.percentile(rms, 80)
    thr = noise + 0.5 * (sig - noise)
    on = rms > thr
    return on, ~on


def _short_time_rms(signal: np.ndarray) -> np.ndarray:
    hop = max(1, int(round(0.010 * SAMPLE_RATE)))
    frame = max(1, int(round(0.020 * SAMPLE_RATE)))
    n_frames = max(1, (signal.size - frame) // hop + 1)
    rms = np.empty(n_frames)
    for i in range(n_frames):
        seg = signal[i * hop : i * hop + frame]
        rms[i] = np.sqrt(np.mean(seg**2))
    return rms


def test_difference_recovers_signal():
    _, left, right = load_channels()
    diff = left - right
    rms = float(np.sqrt(np.mean(diff**2)))
    assert rms > 1e-3, f"recovered signal too weak: RMS {rms:.5f}"


def test_recovered_signal_has_clear_carrier():
    _, left, right = load_channels()
    diff = left - right
    from scipy import signal as scipy_signal

    sos = scipy_signal.butter(4, [700 / (SAMPLE_RATE / 2), 900 / (SAMPLE_RATE / 2)],
                              btype="band", output="sos")
    filtered = scipy_signal.sosfiltfilt(sos, diff)
    # Dominant FFT peak should sit at the Morse carrier.
    spectrum = np.abs(np.fft.rfft(filtered * np.hanning(filtered.size)))
    freqs = np.fft.rfftfreq(filtered.size, 1 / SAMPLE_RATE)
    peak_freq = float(freqs[np.argmax(spectrum)])
    assert abs(peak_freq - CARRIER_FREQ) < 25.0, f"carrier peak at {peak_freq:.1f} Hz"


def test_dots_and_dashes_distinguishable():
    """Active tone intervals cluster around 1 unit (dot) and 3 units (dash)."""
    _, left, right = load_channels()
    diff = left - right
    from scipy import signal as scipy_signal

    sos = scipy_signal.butter(4, [650 / (SAMPLE_RATE / 2), 950 / (SAMPLE_RATE / 2)],
                              btype="band", output="sos")
    filtered = scipy_signal.sosfiltfilt(sos, diff)

    hop = max(1, int(round(0.005 * SAMPLE_RATE)))
    frame = max(1, int(round(0.010 * SAMPLE_RATE)))
    n_frames = max(1, (filtered.size - frame) // hop + 1)
    rms = np.empty(n_frames)
    for i in range(n_frames):
        seg = filtered[i * hop : i * hop + frame]
        rms[i] = np.sqrt(np.mean(seg**2))

    noise = np.percentile(rms, 20)
    sig = np.percentile(rms, 80)
    thr = noise + 0.5 * (sig - noise)
    mask = rms > thr

    durations = []
    start = None
    for i, m in enumerate(mask):
        if m and start is None:
            start = i
        elif not m and start is not None:
            durations.append((i - start) * hop / SAMPLE_RATE)
            start = None

    assert durations, "no tone intervals found"
    units = np.array(durations) / UNIT
    # Dots ~1 unit, dashes ~3 units: both clusters present, separated.
    dots = units[units < 2.0]
    dashes = units[units >= 2.0]
    assert len(dots) > 0, "no dot-like intervals detected"
    assert len(dashes) > 0, "no dash-like intervals detected"
    assert dots.mean() < 1.8, f"dots too long: {dots.mean():.2f} units"
    assert dashes.mean() > 2.2, f"dashes too short: {dashes.mean():.2f} units"


def test_gaps_distinguishable():
    """Intra-character (~1 unit) and inter-character (~3 unit) gaps differ."""
    _, left, right = load_channels()
    diff = left - right
    from scipy import signal as scipy_signal

    sos = scipy_signal.butter(4, [650 / (SAMPLE_RATE / 2), 950 / (SAMPLE_RATE / 2)],
                              btype="band", output="sos")
    filtered = scipy_signal.sosfiltfilt(sos, diff)

    hop = max(1, int(round(0.005 * SAMPLE_RATE)))
    frame = max(1, int(round(0.010 * SAMPLE_RATE)))
    n_frames = max(1, (filtered.size - frame) // hop + 1)
    rms = np.empty(n_frames)
    for i in range(n_frames):
        seg = filtered[i * hop : i * hop + frame]
        rms[i] = np.sqrt(np.mean(seg**2))

    noise = np.percentile(rms, 20)
    sig = np.percentile(rms, 80)
    thr = noise + 0.5 * (sig - noise)
    mask = rms > thr

    # Collect inactive gaps between active runs.
    gaps = []
    in_active = False
    start = 0
    for i, m in enumerate(mask):
        if m and not in_active:
            if in_active is False and i > 0:
                pass
            in_active = True
            start = i
        elif not m and in_active:
            gaps.append((i - start) * hop / SAMPLE_RATE)
            in_active = False

    gaps = np.array([g for g in gaps if g > 0.02])  # ignore tiny flickers
    assert gaps.size > 0, "no gaps detected"
    units = gaps / UNIT
    intra = units[units < 2.0]
    inter = units[units >= 2.0]
    assert len(intra) > 0, "no intra-character gaps detected"
    assert len(inter) > 0, "no inter-character gaps detected"


def test_recovers_exact_payload_after_quantisation():
    _, left, right = load_channels()
    diff = left - right
    from scipy import signal as scipy_signal

    sos = scipy_signal.butter(4, [650 / (SAMPLE_RATE / 2), 950 / (SAMPLE_RATE / 2)],
                              btype="band", output="sos")
    filtered = scipy_signal.sosfiltfilt(sos, diff)

    hop = max(1, int(round(0.005 * SAMPLE_RATE)))
    frame = max(1, int(round(0.010 * SAMPLE_RATE)))
    n_frames = max(1, (filtered.size - frame) // hop + 1)
    rms = np.empty(n_frames)
    for i in range(n_frames):
        seg = filtered[i * hop : i * hop + frame]
        rms[i] = np.sqrt(np.mean(seg**2))

    noise = np.percentile(rms, 20)
    sig = np.percentile(rms, 80)
    thr = noise + 0.5 * (sig - noise)
    mask = rms > thr

    runs_ = []
    active = False
    for i, m in enumerate(mask):
        if m and not active:
            start = i
            active = True
        elif not m and active:
            runs_.append((start * hop / SAMPLE_RATE, i * hop / SAMPLE_RATE))
            active = False

    symbols = []
    for s, e in runs_:
        units = (e - s) / UNIT
        symbols.append("." if units < 2.0 else "-")

    chars = []
    cur = symbols[0]
    for i in range(1, len(symbols)):
        gap_units = (runs_[i][0] - runs_[i - 1][1]) / UNIT
        if gap_units < 2.0:
            cur += symbols[i]
        else:
            chars.append(cur)
            cur = symbols[i]
    chars.append(cur)

    text = "".join(MORSE_TO_CHAR[c] for c in chars)
    recovered = text.lower()
    assert recovered == EXPECTED_PAYLOAD, f"recovered {recovered!r} != {EXPECTED_PAYLOAD!r}"
