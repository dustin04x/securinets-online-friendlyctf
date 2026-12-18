# Securinets ISITCOM Friendly CTF

A beginner-friendly Capture The Flag (CTF) challenge set covering Cryptography,
Digital Forensics, Reverse Engineering, and Steganography.

**Event:** Securinets Online Friendly CTF  
**Author:** dustin04x  
**Flag format:** `SecurinetsISITCOM{...}`

---

## What is this?

This repository contains a collection of CTF challenges designed for players who
are new to CTFs. Each challenge is self-contained in its own folder under a
category directory:

```
securinets-online-friendlyctf/
├── Crypto/
│   └── flipthescript/
├── forensics/
│   ├── DOCKERDIRTYLAUNDRY/
│   ├── TheWifiWasntMine/
│   └── themissingsig/
├── rev/
│   ├── bro-thinks-hes-him/
│   └── THEINTERPRETERSREVENGE/
└── Steganography/
    ├── NOTMUCHTOHEAR/
    └── STEREOMADNESS/
```

Every challenge folder contains:

- `challenge/description.md` — the public challenge description given to players.
- `dist/` — the file(s) players download and solve (the actual challenge artifact).
- `README.md` — setup and distribution notes for challenge authors.
- `SOLVE.md` — a **beginner-friendly step-by-step solution** with the flag revealed.
- `tests/solve.py` — an independent solver script (author-side verification).
- `writeup/solution.md` — the private author writeup (not distributed during the CTF).
- `Makefile` — build/test/solve commands (author-side).

---

## How to play (for players)

1. **Pick a challenge.** Browse the folders above and open the one that interests
   you. Start with the ones marked **Easy** if you are new to CTFs.
2. **Read the description.** Open `challenge/description.md` inside the challenge
   folder. It tells you the story and what file you received.
3. **Get the challenge file.** The file you need is inside `dist/`. Download only
   that file — everything else in the folder is for the challenge author.
4. **Solve it.** Use the description and your own tools to find the flag.
   Flags always look like `SecurinetsISITCOM{...}`.
5. **Stuck?** Open `SOLVE.md` in the same challenge folder for a
   beginner-friendly, step-by-step walkthrough and the final flag.

---

## Challenge list

| Category | Challenge | Difficulty | Points | Player file |
|----------|-----------|------------|--------|-------------|
| Crypto | flipthescript | Easy–Medium | 150 | `dist/public_keys.txt` + `dist/ciphertext.txt` |
| Forensics | DOCKERDIRTYLAUNDRY | Medium | 150 | `dist/deployment.tar` |
| Forensics | TheWifiWasntMine | Easy–Medium | 150 | `dist/incident.pcapng` |
| Forensics | themissingsig | Easy–Medium | 150 | `dist/evidence.dat` |
| Reverse Engineering | bro-thinks-hes-him | Easy | 100 | `dist/bro-thinks-hes-him` |
| Reverse Engineering | THEINTERPRETERSREVENGE | Very Hard | 500 | `dist/interpreter` |
| Steganography | NOTMUCHTOHEAR | Easy | 100 | `dist/recording.wav` |
| Steganography | STEREOMADNESS | Easy–Medium | 150 | `dist/recording.wav` |

---

## Submit your flag

When you find a flag, submit it on the CTF platform in this format:

```
SecurinetsISITCOM{...}
```

---

## For challenge authors

Each challenge folder has its own `README.md` with author-side setup, build, and
distribution instructions. The private author writeups live under `writeup/`.
Do not distribute `writeup/`, `src/`, `tests/`, or `build/` to players — only
the files inside `dist/`.

---

## License

Internal CTF challenges for Securinets ISITCOM.
