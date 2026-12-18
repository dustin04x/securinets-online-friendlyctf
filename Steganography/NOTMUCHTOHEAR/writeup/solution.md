# Not Much to Hear — Private Solution

**AUTHOR ONLY — DO NOT DISTRIBUTE**

## Challenge overview

- **Name:** Not Much to Hear
- **Category:** Steganography
- **Difficulty:** Easy
- **Suggested points:** 100
- **Author:** dustin04x
- **Participant-facing file:** `dist/recording.wav`

## Flag (AUTHOR ONLY)

`SecurinetsISITCOM{Th3_S0und_1s_Th3_m3ss4ge}`

## Intended solve path

1. Download `recording.wav`.
2. Confirm it is a valid WAV file (e.g. `file recording.wav`).
3. Play it — nothing is spoken and the flag is not trivially audible.
4. Open the file in Audacity (or Sonic Visualiser).
5. Switch the track display from Waveform to Spectrogram.
6. Adjust the spectrogram settings (see below) so the full frequency range is visible.
7. Read the flag drawn across the frequency spectrum.

No decryption, password, brute force, external website, or additional file is
required. The challenge works entirely offline.

## Why the waveform does not reveal the message

The flag is not hidden in the amplitude domain, the metadata, or any appended
data. It is synthesized directly into the audio spectrum: each character is a
5x7 bitmap glyph whose illuminated pixels become sine tones at fixed
frequencies for fixed time intervals. In the time-domain waveform this looks
like a low-level digital hum/ambient texture; nothing resembling text appears.

## How to open the recording in Audacity

1. Launch Audacity.
2. Choose File → Open and select `recording.wav`.
3. The track appears as a waveform (a flat, low-level signal).

## How to switch to spectrogram mode

1. Click the track name dropdown (the small arrow next to the track title) or
   the track's context menu.
2. Select **Spectrogram**.
3. The track redraws as a frequency-over-time heatmap.

## Recommended spectrogram settings

These settings make the flag easiest to read:

| Setting | Recommended value |
|---|---|
| Window size / FFT size | 2048 or 4096 |
| Window function | Hann |
| Minimum frequency | 1000 Hz |
| Maximum frequency | 8000 Hz |
| Frequency scale | Linear |
| Display gain / range | Adjust so faint tones are visible (raise the lower bound / increase gain) |

The encoded tones occupy seven fixed frequencies between approximately 1200 Hz
and 6600 Hz, so a view spanning roughly 1000–8000 Hz captures every glyph row.
The spectrogram preview at `build/spectrogram-preview.png` was generated from
the exported WAV using FFT size 4096, Hann window, linear frequency scale.

## Expected spectrogram

See `build/spectrogram-preview.png` — a spectrogram rendered directly from the
exported WAV file (not from the original text bitmap). The complete flag is
drawn as one continuous line across the frequency spectrum.

## Technical explanation

A custom 5x7 bitmap font encodes each character. For each character:

- Each of the 7 bitmap rows maps to one fixed frequency:
  - row 0 → 6600 Hz (top of glyph)
  - row 1 → 5700 Hz
  - row 2 → 4800 Hz
  - row 3 → 3900 Hz
  - row 4 → 3000 Hz
  - row 5 → 2100 Hz
  - row 6 → 1200 Hz (bottom of glyph)
- Each of the 5 bitmap columns maps to one consecutive ~120 ms time interval.
- Every illuminated pixel synthesizes a Hann-enveloped sine tone at that row's
  frequency for that column's time interval. Unilluminated pixels produce no
  tone at that frequency.
- Multiple illuminated pixels in one column produce simultaneous frequency
  components, so a column can show several horizontal marks at once.
- Characters are separated by one silent column; a pad of silence surrounds the
  message.

The seven frequencies are spaced roughly 900 Hz apart so adjacent rows remain
visually distinguishable on a linear frequency scale. Subtle background noise
and a very low 60 Hz hum make the file sound like a plausible ambient
recording without obscuring the encoded letters.

The signal is peak-normalized to about 0.85 (well below clipping) and exported
as mono, signed 16-bit PCM WAV at 44,100 Hz.

## Verification

The author-side solver (`tests/solve.py`) independently analyses the exported
WAV spectrogram and recovers the complete flag without reading it from source.
Automated tests (`tests/test_audio.py`, `tests/test_integrity.py`) confirm the
WAV format, encoding, integrity, and message recoverability.
