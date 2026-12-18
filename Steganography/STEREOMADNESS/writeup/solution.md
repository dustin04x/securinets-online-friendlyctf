# Stereo Madness — Author Solution Writeup

**AUTHOR ONLY — DO NOT DISTRIBUTE**

This file contains the complete solution and must never be given to
challenge participants. The only participant-facing artifact is
`dist/recording.wav`.

---

## Challenge overview

- **Name:** Stereo Madness
- **Category:** Steganography
- **Difficulty:** Easy–Medium
- **Points:** 150
- **Author:** dustin04x
- **Exact flag:** `SecurinetsISITCOM{st3r30_m4dness}`

Participants receive one file, `dist/recording.wav`, a genuine stereo PCM WAV
recording that sounds like an ordinary background ambience. The secret is a
Morse code transmission hidden by placing it with opposite polarity in the two
stereo channels against a shared background.

---

## Audio signal design

The two channels are constructed from one shared background signal `B(t)` and
one hidden Morse tone signal `S(t)`:

```
L(t) = B(t) + S(t)    left channel
R(t) = B(t) - S(t)    right channel
```

The **exact same** background samples `B(t)` are used in both channels. The
Morse signal `S(t)` is added to the left and subtracted from the right, so it
has opposite polarity between channels.

### Background `B(t)`

Deterministically generated (seed `20240617`) from:

- Soft broadband noise
- 60 Hz electrical hum
- Continuous 800 Hz carrier (near the Morse carrier, for masking)
- Subtle 1600 Hz ambience tone
- Slow amplitude modulation (~0.35 Hz) to mimic room ambience

The background is identical in both channels and masks the quiet Morse tone
during normal playback of either channel alone.

### Morse signal `S(t)`

- Payload transmitted as Morse: `ST3R30_M4DNESS`
- Flag prefix + braces are NOT transmitted (given in the public description)
- Carrier frequency: 800 Hz (fixed sinusoid)
- Dot duration: 120 ms (1 time unit)
- Dash duration: 360 ms (3 time units)
- Intra-character gap: 120 ms (1 unit)
- Inter-character gap: 360 ms (3 units)
- Short 3 ms raised-cosine fades at tone transitions (anti-click)
- 1.0 s background-only lead-in, 2.0 s background-only tail
- Total duration: ~21.8 s

Sample rate 44 100 Hz, signed 16-bit PCM, interleaved stereo.

### Underscore

The underscore in `st3r30_m4dness` uses the extended Morse representation
`..--.-`.

---

## How the secret is recovered

Because `B(t)` is identical in both channels and `S(t)` has opposite polarity:

```
L(t) - R(t) = (B + S) - (B - S) = 2 * S(t)
```

Inverting the right channel's polarity and mixing it with the left cancels the
shared background and doubles the Morse signal:

```
L(t) + invert(R(t)) = L(t) - R(t) = 2 * S(t)
```

The result is a clean mono track containing only the isolated Morse
transmission, clearly audible. `L(t) + R(t) = 2 * B(t)` removes the Morse
entirely (leaving only the steady background).

Conceptual diagram:

```
                   Shared background
                    B(t)       B(t)
                      │          │
                      ▼          ▼
Morse signal ──────► (+)        (-) ◄────── Morse signal
                      │          │
                      ▼          ▼
                 LEFT CHANNEL  RIGHT CHANNEL
                      │          │
                      └────┬─────┘
                           │
                    Invert right polarity
                           │
                           ▼
                     Combine channels
                           │
                           ▼
                  Background cancellation
                           │
                           ▼
                    Clear Morse signal
                           │
                           ▼
                       Decode flag
```

---

## International Morse mapping used

Letters A–Z and digits 0–9 per the International Morse standard, plus:

- `_` → `..--.-` (extended underscore)

The payload `ST3R30_M4DNESS` encodes to:

```
...-...--.-....-------..--.---....--..-........
```

Recovered text is normalised to lowercase per the public flag format:

```
st3r30_m4dness
```

Assembled flag:

```
SecurinetsISITCOM{st3r30_m4dness}
```

---

## Exact Audacity workflow (participant perspective)

1. Open `recording.wav` in Audacity. Confirm it is stereo (two channels).
2. `Tracks → Mix → Split Stereo to Mono` → left and right mono tracks.
3. Select the right channel track.
4. `Effect → Special → Invert` (polarity inversion; menu naming varies by
   Audacity version — look for "Invert" under Effect → Special or equivalent).
5. Select both mono tracks.
6. `Tracks → Mix → Mix and Render`.
7. Listen to the resulting mono track: clear Morse tones.
8. Decode with an International Morse reference chart → `ST3R30_M4DNESS`.
9. Lowercase → `st3r30_m4dness`.
10. Submit `SecurinetsISITCOM{st3r30_m4dness}`.

No Python, custom decoder, internet, or password required.

---

## Verification performed

- Automated test suite: 22/22 pass (format, clipping, NaN, duration,
  channel relationship `L±R`, dot/dash/gap timing, exact payload recovery
  after 16-bit quantisation, no plaintext flag/metadata/appended payload,
  `dist/` contains only `recording.wav`).
- Independent signal-analysis solver (`tests/solve.py`) reads only the exported
  WAV and recovers `SecurinetsISITCOM{st3r30_m4dness}`.
- Generation is deterministic (same inputs → same WAV).
- No clipping, no NaN/Inf, negligible DC offset, peak amplitude < 0.85 FS.
- Background RMS (0.079) > Morse RMS (0.048); recovered signal RMS 0.174.

---

## Private diagnostic assets (author-side, in build/)

- `left-channel.wav` — original left channel from the exported WAV.
- `right-channel.wav` — original right channel from the exported WAV.
- `recovered-morse.wav` — `left - right` from the exported WAV.
- `channel-comparison.png` — L, R, L+R, L-R from the exported WAV.
- `recovered-spectrogram.png` — spectrogram of the recovered signal.
- `generation-report.txt` — WAV metrics and SHA-256 (no plaintext flag).

---

## Troubleshooting common participant mistakes

- **Nothing changes after mixing:** they forgot to invert the right channel's
  polarity before mixing. Without inversion, `L + R = 2B` and the Morse
  cancels instead of the background.
- **Morse still faint / background audible:** they mixed without inverting, or
  only used one channel. Must invert right, then mix both.
- **Decoded uppercase / wrong case:** Morse is case-insensitive; normalise to
  lowercase and wrap in `SecurinetsISITCOM{...}`.
- **Underscore missed:** `_` is `..--.-`, not a gap; it sits between `30` and
  `M4` in `ST3R30_M4DNESS`.
- **File sounds silent in one channel:** expected — each channel is `B ± S`;
  neither channel alone reveals the message clearly.
