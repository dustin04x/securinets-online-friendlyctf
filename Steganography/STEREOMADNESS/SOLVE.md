# Solution: Stereo Madness (Steganography)

**Challenge:** STEREOMADNESS  
**Category:** Steganography  
**Difficulty:** Easy–Medium  
**Points:** 150  
**Flag:** `SecurinetsISITCOM{st3r30_m4dness}`

---

## What this challenge is about

You received one stereo audio file: `dist/recording.wav`. It sounds like an
ordinary background ambience. Hidden inside is a Morse code transmission.

The trick: the same background signal `B(t)` is in both channels, and a hidden
Morse signal `S(t)` is added to the left and subtracted from the right:

```
L(t) = B(t) + S(t)   (left channel)
R(t) = B(t) - S(t)   (right channel)
```

If you invert the right channel's polarity and mix it with the left, the shared
background cancels and the Morse signal remains:

```
L(t) + invert(R(t)) = (B + S) - (B - S) = 2 * S(t)
```

Your job: isolate the Morse signal and decode it.

---

## What you received (in `dist/`)

- `recording.wav` — a stereo PCM WAV recording.

---

## Step-by-step solve (Audacity, no code required)

### Step 1 — Open the file

Open `recording.wav` in **Audacity**. Confirm it is stereo (two channels:
left and right).

### Step 2 — Split into mono tracks

1. Click the track name dropdown or use the menu:
   **Tracks → Mix → Split Stereo to Mono**
2. You now have two mono tracks: left and right.

### Step 3 — Invert the right channel

1. Select the **right channel** track.
2. Choose **Effect → Special → Invert** (menu naming varies by Audacity
   version — look for "Invert" under Effect → Special or equivalent).

This flips the polarity of the right channel: `R(t)` becomes `-R(t)`.

### Step 4 — Mix and render both channels

1. Select **both** mono tracks.
2. Choose **Tracks → Mix → Mix and Render**.

The result is a new mono track:

```
L(t) + (-R(t)) = L(t) - R(t) = (B + S) - (B - S) = 2 * S(t)
```

The shared background cancels, leaving a clean Morse tone.

### Step 5 — Listen and decode

Listen to the rendered track. You will hear clear Morse code (dots and dashes
at 800 Hz).

Decode it with an International Morse reference chart. The transmitted
payload is:

```
ST3R30_M4DNESS
```

- `_` uses extended Morse: `..--.-`
- Normalize to lowercase: `st3r30_m4dness`

### Step 6 — Assemble the flag

Wrap the payload in the flag format:

```
SecurinetsISITCOM{st3r30_m4dness}
```

---

## Common mistakes

- **Nothing changes after mixing:** you forgot to invert the right channel
  before mixing. Without inversion, `L + R = 2B` and the Morse cancels instead
  of the background. You must invert right, then mix both.
- **Morse still faint / background audible:** you only used one channel, or
  mixed without inverting. Both channels must be mixed after inverting right.
- **Underscore missed:** `_` is `..--.-`, not a gap. It sits between `30` and
  `M4` in `ST3R30_M4DNESS`.

---

## Alternative: programmatic solve

`tests/solve.py` reads only `dist/recording.wav` and recovers the flag:

```bash
python3 tests/solve.py
```

Output:

```
SecurinetsISITCOM{st3r30_m4dness}
```

---

## Final flag

`SecurinetsISITCOM{st3r30_m4dness}`
