#!/usr/bin/env python3
"""Generate the Stereo Madness steganography challenge.

This script builds a genuine stereo PCM WAV file (``dist/recording.wav``) in
which a hidden Morse message is carried by two phase-inverted audio channels:

    L(t) = B(t) + S(t)     (left channel)
    R(t) = B(t) - S(t)     (right channel)

B(t) is a shared, ordinary-sounding background recording identical in both
channels.  S(t) is the hidden Morse tone signal added to the left channel and
subtracted from the right.  Inverting the right channel and mixing it with the
left cancels B(t) and amplifies S(t):

    L(t) - R(t) = 2 * S(t)

Only ``dist/recording.wav`` is participant-facing.  Everything else generated
here (channel dumps, recovered audio, previews, report) is private author-side
diagnostic material.

Run:
    python src/generate.py
"""

from __future__ import annotations

import hashlib
import math
import struct
import sys
import wave
from pathlib import Path

import numpy as np
import scipy.signal

# Matplotlib is only used for private diagnostic previews (non-interactive).
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# ---------------------------------------------------------------------------
# Challenge constants
# ---------------------------------------------------------------------------

FLAG = "SecurinetsISITCOM{st3r30_m4dness}"
# Inner payload transmitted as Morse (prefix + braces are not transmitted).
MORSE_PAYLOAD = FLAG[FLAG.index("{") + 1 : FLAG.index("}")]  # st3r30_m4dness

SAMPLE_RATE = 44_100
SAMPLE_WIDTH = 2  # bytes (16-bit PCM)
CHANNELS = 2
PEAK_TARGET = 0.85  # normalised peak headroom (<= 1.0)

# Morse timing (1 time unit = dot duration).
DOT_DURATION = 0.12  # seconds
UNIT = DOT_DURATION
CARRIER_FREQ = 800.0  # Hz, Morse tone carrier
MORSE_AMPLITUDE = 0.10  # peak amplitude of the hidden Morse tone (pre-gain)

# Background design.  A continuous tone near the Morse carrier masks the
# amplitude changes during normal playback.
BACKGROUND_CARRIER_FREQ = 800.0  # Hz
HUM_FREQ = 60.0  # Hz, electrical hum
SECONDARY_TONE_FREQ = 1600.0  # Hz, subtle ambience tone
LEAD_IN = 1.0  # seconds of background-only audio at the start
TAIL = 2.0  # seconds of background-only audio at the end
FADE_MS = 3.0  # transition fade length (short, preserves timing)
SEED = 20240617  # deterministic background noise

OUT_DIR = Path("dist")
BUILD_DIR = Path("build")
WAV_PATH = OUT_DIR / "recording.wav"

# International Morse code table (letters, digits, extended underscore).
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

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def fail(message: str) -> None:
    """Print a clear error and stop generation."""
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def text_to_morse(text: str) -> str:
    """Encode uppercase text into International Morse code.

    Unsupported characters raise an error rather than silently producing an
    incomplete message.
    """
    symbols: list[str] = []
    for ch in text.upper():
        if ch == " ":
            # Word separator (not used by this payload, but supported).
            symbols.append(" ")
            continue
        if ch not in MORSE_CODE:
            fail(f"unsupported character for Morse encoding: {ch!r}")
        symbols.append(MORSE_CODE[ch])
    return "".join(symbols)


def fade_envelope(n: int, fade_samples: int) -> np.ndarray:
    """Short raised-cosine fade-in / fade-out envelope to avoid clicks."""
    env = np.ones(n, dtype=np.float64)
    if fade_samples > 0 and n > 2 * fade_samples:
        ramp = 0.5 - 0.5 * np.cos(np.pi * np.arange(fade_samples) / fade_samples)
        env[:fade_samples] = ramp
        env[-fade_samples:] = ramp[::-1]
    return env


def tone_segment(duration: float, fade_samples: int) -> np.ndarray:
    """A sinusoidal carrier tone with short transition fades."""
    n = max(1, int(round(duration * SAMPLE_RATE)))
    t = np.arange(n) / SAMPLE_RATE
    seg = np.sin(2.0 * np.pi * CARRIER_FREQ * t) * MORSE_AMPLITUDE
    return seg * fade_envelope(n, fade_samples)


def silence_segment(duration: float) -> np.ndarray:
    return np.zeros(max(1, int(round(duration * SAMPLE_RATE))), dtype=np.float64)


# ---------------------------------------------------------------------------
# Signal construction
# ---------------------------------------------------------------------------


def build_morse_signal(payload_text: str) -> np.ndarray:
    """Build the hidden Morse tone signal S(t).

    Elements within a character are separated by 1 unit of silence.
    Characters are separated by 3 units of silence.
    """
    fade_samples = int(round(FADE_MS / 1000.0 * SAMPLE_RATE))
    intra_gap = silence_segment(UNIT)
    inter_gap = silence_segment(3 * UNIT)

    segments: list[np.ndarray] = []
    chars = [c for c in payload_text.upper() if c != " "]
    for idx, ch in enumerate(chars):
        if ch not in MORSE_CODE:
            fail(f"unsupported character for Morse encoding: {ch!r}")
        elements = MORSE_CODE[ch]
        for pos, sym in enumerate(elements):
            duration = UNIT if sym == "." else 3 * UNIT
            segments.append(tone_segment(duration, fade_samples))
            if pos < len(elements) - 1:
                segments.append(intra_gap.copy())
        if idx < len(chars) - 1:
            segments.append(inter_gap.copy())

    if not segments:
        fail("Morse signal is empty; nothing to encode")

    return np.concatenate(segments)


def build_background(n_samples: int) -> np.ndarray:
    """Build the shared ordinary-sounding background B(t).

    Combines broadband noise, electrical hum, a carrier near the Morse
    frequency (for masking), and a subtle secondary tone, all with a slow
    amplitude modulation to mimic room ambience.  Deterministic via SEED.
    """
    t = np.arange(n_samples) / SAMPLE_RATE
    rng = np.random.default_rng(SEED)

    noise = rng.standard_normal(n_samples) * 0.05
    hum = np.sin(2.0 * np.pi * HUM_FREQ * t) * 0.02
    carrier = np.sin(2.0 * np.pi * BACKGROUND_CARRIER_FREQ * t) * 0.08
    secondary = np.sin(2.0 * np.pi * SECONDARY_TONE_FREQ * t) * 0.015

    modulation = 1.0 + 0.25 * np.sin(2.0 * np.pi * 0.35 * t)
    background = (noise + hum + carrier + secondary) * modulation
    return background


def normalise_stereo(left: np.ndarray, right: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Apply ONE common gain factor to both channels (never independent)."""
    peak = max(float(np.max(np.abs(left))), float(np.max(np.abs(right))))
    if peak <= 0:
        fail("constructed signal has zero amplitude")
    gain = PEAK_TARGET / peak
    return left * gain, right * gain


def to_int16(signal: np.ndarray) -> np.ndarray:
    """Clip-safe float -> int16 conversion."""
    clipped = np.clip(signal, -1.0, 1.0)
    return np.round(clipped * 32767).astype(np.int16)


# ---------------------------------------------------------------------------
# WAV export / reload
# ---------------------------------------------------------------------------


def export_wav(path: Path, left: np.ndarray, right: np.ndarray) -> None:
    """Export interleaved 16-bit stereo PCM WAV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    left_i = to_int16(left)
    right_i = to_int16(right)
    interleaved = np.empty(left_i.size * 2, dtype=np.int16)
    interleaved[0::2] = left_i
    interleaved[1::2] = right_i

    with wave.open(str(path), "wb") as w:
        w.setnchannels(CHANNELS)
        w.setsampwidth(SAMPLE_WIDTH)
        w.setframerate(SAMPLE_RATE)
        w.setnframes(left_i.size)
        w.writeframes(interleaved.tobytes())


def reload_wav(path: Path) -> tuple[int, np.ndarray, np.ndarray]:
    """Reload a WAV and return (sample_rate, left_float, right_float)."""
    with wave.open(str(path), "rb") as w:
        nchannels = w.getnchannels()
        sampwidth = w.getsampwidth()
        framerate = w.getframerate()
        nframes = w.getnframes()
        raw = w.readframes(nframes)

    if nchannels != CHANNELS:
        fail(f"expected {CHANNELS} channels, got {nchannels}")
    if sampwidth != SAMPLE_WIDTH:
        fail(f"expected {SAMPLE_WIDTH}-byte samples, got {sampwidth}")
    if framerate != SAMPLE_RATE:
        fail(f"expected {SAMPLE_RATE} Hz, got {framerate}")

    data = np.frombuffer(raw, dtype=np.int16).astype(np.float64)
    if data.size != nframes * nchannels:
        fail(f"frame/data mismatch: {data.size} samples vs {nframes} frames x {nchannels}")

    left = data[0::2] / 32767.0
    right = data[1::2] / 32767.0
    return framerate, left, right


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------


def export_mono_wav(path: Path, signal: np.ndarray, sample_rate: int = SAMPLE_RATE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    sig_i = to_int16(signal)
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(SAMPLE_WIDTH)
        w.setframerate(sample_rate)
        w.setnframes(sig_i.size)
        w.writeframes(sig_i.tobytes())


def channel_comparison_plot(left: np.ndarray, right: np.ndarray, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    total = left + right
    diff = left - right
    n = min(left.size, 44100 * 6)  # first 6 seconds for clarity
    t = np.arange(n) / SAMPLE_RATE

    fig, axes = plt.subplots(4, 1, figsize=(10, 8), sharex=True)
    axes[0].plot(t, left[:n], lw=0.4)
    axes[0].set_title("Left channel L(t) = B(t) + S(t)")
    axes[1].plot(t, right[:n], lw=0.4)
    axes[1].set_title("Right channel R(t) = B(t) - S(t)")
    axes[2].plot(t, total[:n], lw=0.4)
    axes[2].set_title("Sum L(t) + R(t) = 2B(t)  (Morse cancelled)")
    axes[3].plot(t, diff[:n], lw=0.4)
    axes[3].set_title("Difference L(t) - R(t) = 2S(t)  (Morse recovered)")
    axes[3].set_xlabel("Time (s)")
    fig.tight_layout()
    fig.savefig(out, dpi=120)
    plt.close(fig)


def recovered_spectrogram(diff: np.ndarray, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(10, 3.5))
    ax.specgram(diff, NFFT=1024, Fs=SAMPLE_RATE, noverlap=512, cmap="magma")
    ax.set_title("Recovered Morse signal spectrogram  L(t) - R(t)")
    ax.set_xlabel("Time (s)")
    ax.set_ylabel("Frequency (Hz)")
    fig.tight_layout()
    fig.savefig(out, dpi=120)
    plt.close(fig)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    # 1. Validate payload encodability (fail fast on unsupported chars).
    morse_text = text_to_morse(MORSE_PAYLOAD)
    print(f"Flag            : {FLAG}")
    print(f"Morse payload   : {MORSE_PAYLOAD}")
    print(f"Morse code      : {morse_text}")

    # 2. Build signals.
    morse = build_morse_signal(MORSE_PAYLOAD)
    lead_n = int(round(LEAD_IN * SAMPLE_RATE))
    tail_n = int(round(TAIL * SAMPLE_RATE))
    total_n = lead_n + morse.size + tail_n

    background = build_background(total_n)

    signal = np.zeros(total_n, dtype=np.float64)
    signal[lead_n : lead_n + morse.size] = morse

    left = background + signal
    right = background - signal

    # 3. Common-gain normalisation (headroom, no clipping).
    left, right = normalise_stereo(left, right)

    print(f"Background RMS  : {np.sqrt(np.mean(background**2)):.5f}")
    print(f"Morse RMS       : {np.sqrt(np.mean(signal**2)):.5f}")
    print(f"Left peak       : {np.max(np.abs(left)):.5f}")
    print(f"Right peak      : {np.max(np.abs(right)):.5f}")

    # 4. Export stereo WAV.
    export_wav(WAV_PATH, left, right)

    # 5. Reload the exported WAV and verify integrity.
    sr, left_r, right_r = reload_wav(WAV_PATH)

    duration = left_r.size / sr
    left_i = (left_r * 32767).round()
    right_i = (right_r * 32767).round()

    clipped = int(np.sum((left_i == 32767) | (left_i == -32767) |
                         (right_i == 32767) | (right_i == -32767)))
    nan_inf = int(np.sum(~np.isfinite(left_r)) + np.sum(~np.isfinite(right_r)))
    dc_left = float(np.mean(left_r))
    dc_right = float(np.mean(right_r))

    print(f"Sample rate     : {sr} Hz")
    print(f"Channels        : {CHANNELS}")
    print(f"Sample width    : {SAMPLE_WIDTH} bytes (16-bit PCM)")
    print(f"Frames          : {left_r.size}")
    print(f"Duration        : {duration:.3f} s")
    print(f"File size       : {WAV_PATH.stat().st_size} bytes")
    print(f"Clipped samples : {clipped}")
    print(f"NaN/Inf values  : {nan_inf}")
    print(f"DC offset L/R   : {dc_left:.6f} / {dc_right:.6f}")

    if clipped > 0:
        fail("clipped samples detected in exported WAV")
    if nan_inf > 0:
        fail("NaN or Inf values detected in exported WAV")
    if not (19.0 <= duration <= 32.0):
        fail(f"duration {duration:.3f}s outside expected 20-30s range")

    # 6. Verify channel mathematics on the reloaded WAV.
    sum_sig = left_r + right_r          # 2 * B (quantised)
    diff_sig = left_r - right_r         # 2 * S (quantised)
    recovered_rms = float(np.sqrt(np.mean(diff_sig**2)))
    print(f"Recovered (L-R) RMS : {recovered_rms:.5f}")
    if recovered_rms < 1e-4:
        fail("recovered Morse signal is too weak after channel subtraction")

    # 7. Private diagnostic assets (author-side only, never distributed).
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    export_mono_wav(BUILD_DIR / "left-channel.wav", left_r)
    export_mono_wav(BUILD_DIR / "right-channel.wav", right_r)
    export_mono_wav(BUILD_DIR / "recovered-morse.wav", diff_sig)
    channel_comparison_plot(left_r, right_r, BUILD_DIR / "channel-comparison.png")
    recovered_spectrogram(diff_sig, BUILD_DIR / "recovered-spectrogram.png")

    report_path = BUILD_DIR / "generation-report.txt"
    report_lines = [
        "Stereo Madness - generation report (author-side only)",
        "=" * 55,
        f"WAV path        : {WAV_PATH}",
        f"File size       : {WAV_PATH.stat().st_size} bytes",
        f"SHA-256         : {sha256_file(WAV_PATH)}",
        f"Sample rate     : {sr} Hz",
        f"Channels        : {CHANNELS}",
        f"Sample width    : {SAMPLE_WIDTH} bytes (signed 16-bit PCM)",
        f"Frames          : {left_r.size}",
        f"Duration        : {duration:.3f} s",
        f"Format          : RIFF/WAVE, uncompressed PCM, interleaved stereo",
        f"Peak amplitude  : {float(np.max(np.abs(np.maximum(np.abs(left_r), np.abs(right_r))))):.5f}",
        f"RMS amplitude   : {float(np.sqrt(np.mean(left_r**2 + right_r**2) / 2)):.5f}",
        f"Morse carrier   : {CARRIER_FREQ} Hz",
        f"Dot duration    : {DOT_DURATION} s",
        f"Dash duration   : {3 * DOT_DURATION} s",
        f"Intra-char gap  : {UNIT} s",
        f"Inter-char gap  : {3 * UNIT} s",
        f"Encoded chars   : {len([c for c in MORSE_PAYLOAD.upper() if c != ' '])}",
        f"Lead-in         : {LEAD_IN} s",
        f"Tail            : {TAIL} s",
        f"Clipped samples : {clipped}",
        f"NaN/Inf values  : {nan_inf}",
    ]
    report_path.write_text("\n".join(report_lines) + "\n")

    print(f"\nWAV written     : {WAV_PATH}")
    print(f"Diagnostics     : {BUILD_DIR}")
    print("Generation complete.")


if __name__ == "__main__":
    main()
