# Bro Thinks He's Him — Securinets ISITCOM CTF (Reverse Engineering, Easy)

## Description

A beginner-friendly Linux x86-64 reverse engineering challenge. The binary
implements a humorous "secure authentication system" whose password the author
has forgotten. Recover the credentials, authenticate, and retrieve the flag.

## Project structure

```
.
├── src/
│   └── main.c            # Challenge source (author-side)
├── dist/
│   ├── bro-thinks-hes-him   # Compiled player-facing ELF
│   └── README.txt           # Challenge description for participants
├── writeup/
│   └── solution.md          # Author-side solution & reversing notes
├── tests/
│   ├── solve.py             # Independent Python password recovery
│   └── test_challenge.py    # Automated pass/fail tests
├── Makefile
├── README.md
└── .gitignore
```

## Build

Requires `gcc` and `make`.

```
make build
```

This compiles `src/main.c` into `dist/bro-thinks-hes-him` with `-O0 -g`
(unstripped, debug info retained) so that reversing with `strings`,
`readelf`, `objdump`, and `gdb` is straightforward.

## Run

```
./dist/bro-thinks-hes-him
```

## Test

```
make test          # automated valid/invalid credential tests
make solve         # independent Python password recovery
```

## Clean

```
make clean
```

## Author-only materials

The private solver and writeup live under `tests/` and `writeup/`. They are
**not** part of `dist/` and must not be handed to CTF participants.
