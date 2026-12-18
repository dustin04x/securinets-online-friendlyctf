# Solution: Not Much to Hear (Steganography)

**Challenge:** NOTMUCHTOHEAR  
**Category:** Steganography  
**Difficulty:** Easy  
**Points:** 100  
**Flag:** `SecurinetsISITCOM{Th3_S0und_1s_Th3_m3ss4ge}`

---

## What this challenge is about

You received one audio file: `dist/recording.wav`. It sounds like an ordinary,
uninteresting recording — nothing is spoken and the flag is not audible by
listening. But the flag is hidden in the **spectrogram** (the frequency-over-time
view) of the audio.

Your job: open the file in a spectrogram viewer and read the flag.

---

## What you received (in `dist/`)

- `recording.wav` — a mono, 16-bit PCM WAV file at 44.1 kHz.

---

## Step-by-step solve

### Step 1 — Confirm it is a valid WAV file

```bash
file dist/recording.wav
```

It should report "WAVE audio" or similar.

### Step 2 — Play it (optional)

Play `recording.wav` in any media player. You will hear a low-level ambient
hum, but no speech and no obvious hidden message.

### Step 3 — Open in a spectrogram viewer

Use **Audacity** (free) or **Sonic Visualiser**.

**In Audacity:**
1. Launch Audacity.
2. Choose **File → Open** and select `recording.wav`.
3. The track appears as a flat, low-level waveform.

### Step 4 — Switch to spectrogram view

1. Click the track name dropdown (the small arrow next to the track title) or
   right-click the track.
2. Select **Spectrogram**.

The track redraws as a frequency-over-time heatmap. Brighter spots = stronger
tones at that frequency and time.

### Step 5 — Adjust spectrogram settings

Recommended settings (in Audacity's spectrogram preferences / view settings):

| Setting | Recommended value |
|---------|-------------------|
| Window size / FFT size | 2048 or 4096 |
| Window function | Hann |
| Minimum frequency | 1000 Hz |
| Maximum frequency | 8000 Hz |
| Frequency scale | Linear |
| Gain / range | Raise so faint tones are visible |

The encoded tones occupy seven fixed frequencies between roughly 1200 Hz and
6600 Hz, so a view spanning 1000–8000 Hz captures everything.

### Step 6 — Read the flag

You will see the flag drawn across the frequency spectrum as a pattern of
tones:

```
SecurinetsISITCOM{Th3_S0und_1s_Th3_m3ss4ge}
```

No decryption, password, or additional file is needed. The flag is drawn
directly into the audio spectrum.

---

## How it works (author-side, for understanding)

Each character is a 5x7 bitmap glyph. Each of the 7 bitmap rows maps to one
fixed frequency (row 0 = 6600 Hz down to row 6 = 1200 Hz), and each of the 5
columns maps to one time interval. Illuminated pixels synthesize sine tones at
that frequency for that interval. In the waveform this looks like a quiet hum;
in the spectrogram it reads as text.

---

## Final flag

`SecurinetsISITCOM{Th3_S0und_1s_Th3_m3ss4ge}`
