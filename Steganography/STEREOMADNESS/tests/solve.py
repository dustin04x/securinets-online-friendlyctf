#!/usr/bin/env python3
"""Independent author-side solver for the Stereo Madness challenge.

Reads ONLY ``dist/recording.wav`` and recovers the hidden Morse flag from the
actual exported 16-bit PCM audio samples.  It does not import the generator,
does not read the original flag string, and does not hardcode the Morse
sequence.

Intended participant workflow reproduced in code:
    1. Load the WAV.
    2. Split left / right channels.
    3. Compute left - right (invert right, mix with left).
    4. Band-pass around the Morse carrier and measure short-time energy.
    5. Segment tone-on / tone-off intervals.
    6. Classify dots vs dashes by duration; group into characters by gaps.
    7. Reverse-lookup International Morse; normalise to lowercase.
    8. Assemble and print the flag.
"""

from __future__ import annotations

import sys
import wave
from pathlib import Path

import numpy as np
import scipy.signal

WAV_PATH = Path("dist/recording.wav")
SAMPLE_RATE = 44_100
UNIT = 0.12  # dot duration (seconds), must match the generator
CARRIER_FREQ = 800.0

# International Morse code (letter/digit/underscore -> pattern).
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

FLAG_PREFIX = "SecurinetsISITCOM"


def load_stereo_wav(path: Path) -> tuple[np.ndarray, np.ndarray]:
    with wave.open(str(path), "rb") as w:
        nchannels = w.getnchannels()
        sampwidth = w.getsampwidth()
        framerate = w.getframerate()
        nframes = w.getnframes()
        raw = w.readframes(nframes)

    if nchannels != 2:
        raise ValueError(f"expected stereo, got {nchannels} channels")
    if sampwidth != 2:
        raise ValueError(f"expected 16-bit samples, got {sampwidth} bytes")

    data = np.frombuffer(raw, dtype=np.int16).astype(np.float64) / 32767.0
    left = data[0::2]
    right = data[1::2]
    return left, right


def bandpass(signal: np.ndarray, low: float, high: float) -> np.ndarray:
    nyq = SAMPLE_RATE / 2.0
    sos = scipy.signal.butter(
        4, [low / nyq, high / nyq], btype="band", output="sos"
    )
    return scipy.signal.sosfiltfilt(sos, signal)


def envelope(signal: np.ndarray, frame_ms: float = 10.0, hop_ms: float = 5.0) -> np.ndarray:
    frame = max(1, int(round(frame_ms / 1000.0 * SAMPLE_RATE)))
    hop = max(1, int(round(hop_ms / 1000.0 * SAMPLE_RATE)))
    n_frames = max(1, (signal.size - frame) // hop + 1)
    rms = np.empty(n_frames, dtype=np.float64)
    for i in range(n_frames):
        seg = signal[i * hop : i * hop + frame]
        rms[i] = np.sqrt(np.mean(seg**2)) if seg.size else 0.0
    return rms


def active_mask(rms: np.ndarray) -> np.ndarray:
    """Adaptive threshold separating tone-on from tone-off."""
    if rms.size == 0:
        return rms
    noise_floor = np.percentile(rms, 20)
    signal_level = np.percentile(rms, 80)
    threshold = noise_floor + 0.5 * (signal_level - noise_floor)
    if threshold <= noise_floor:
        threshold = noise_floor * 1.5 + 1e-9
    return rms > threshold


def runs(mask: np.ndarray):
    """Yield (start_index, end_index, value) contiguous runs of a boolean mask."""
    if mask.size == 0:
        return
    padded = np.concatenate(([False], mask, [False]))
    diff = np.diff(padded.astype(np.int8))
    starts = np.where(diff == 1)[0]
    ends = np.where(diff == -1)[0]
    for s, e in zip(starts, ends):
        yield s, e


def seconds(idx: int, hop: int) -> float:
    return idx * hop / SAMPLE_RATE


def decode() -> str:
    left, right = load_stereo_wav(WAV_PATH)

    # Invert right channel and mix with left -> background cancels, Morse remains.
    diff = left - right

    # Band-pass around the Morse carrier, then short-time energy.
    filtered = bandpass(diff, 650.0, 950.0)
    hop = max(1, int(round(0.005 * SAMPLE_RATE)))
    frame = max(1, int(round(0.010 * SAMPLE_RATE)))
    rms = envelope(filtered, frame_ms=10.0, hop_ms=5.0)
    mask = active_mask(rms)

    # Extract tone-on intervals (dots / dashes).
    hop_ms = 5.0
    active_runs = []
    for s, e in runs(mask):
        start_s = seconds(s, hop)
        end_s = seconds(e, hop)
        active_runs.append((start_s, end_s))

    if not active_runs:
        raise RuntimeError("no active tone intervals detected in recovered signal")

    # Classify each tone as dot (~1 unit) or dash (~3 units).
    symbols: list[str] = []
    gap_durations: list[float] = []  # gap preceding each symbol (after the first)
    for i, (start, end) in enumerate(active_runs):
        duration = end - start
        units = duration / UNIT
        sym = "." if units < 2.0 else "-"
        symbols.append(sym)
        if i > 0:
            gap_durations.append(start - active_runs[i - 1][1])

    # Group symbols into characters using inter-character gaps (~3 units).
    # Intra-character gaps are ~1 unit; anything longer is a character break.
    chars: list[str] = []
    current = symbols[0]
    for i in range(1, len(symbols)):
        gap_units = gap_durations[i - 1] / UNIT
        if gap_units < 2.0:
            current += symbols[i]
        else:
            chars.append(current)
            current = symbols[i]
    chars.append(current)

    # Reverse-lookup each character pattern.
    text_chars: list[str] = []
    for pattern in chars:
        if pattern not in MORSE_TO_CHAR:
            raise RuntimeError(f"unrecognised Morse pattern: {pattern!r}")
        text_chars.append(MORSE_TO_CHAR[pattern])

    payload = "".join(text_chars).lower()
    return f"{FLAG_PREFIX}{{{payload}}}"


def main() -> None:
    if not WAV_PATH.exists():
        print(f"ERROR: {WAV_PATH} not found; run `make generate` first", file=sys.stderr)
        sys.exit(1)
    flag = decode()
    print(f"Recovered payload: {flag.split('{')[1].rstrip('}')}")
    print(f"Flag             : {flag}")


if __name__ == "__main__":
    main()
