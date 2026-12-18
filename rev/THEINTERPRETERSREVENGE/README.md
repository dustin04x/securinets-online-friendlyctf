# The Interpreter's Revenge

A 500-point Reverse Engineering CTF challenge for Securinets ISITCOM.

## Overview

Participants receive a single stripped Linux x86-64 ELF executable (`dist/interpreter`)
that contains an embedded custom virtual machine. The VM executes encoded bytecode
to validate a 40-byte flag. Players must reverse the native VM, recover its
architecture, decode its bytecode, understand its execution, and reconstruct the
accepted flag.

## Project Structure

```
.
├── dist/                 # Participant artifact (only file to distribute)
│   └── interpreter       # Stripped x86-64 ELF executable
├── src/                  # Native C source (private - author only)
│   ├── main.c
│   ├── vm.c
│   ├── vm.h
│   ├── blob_loader.c
│   └── generated_blob.h  # Auto-generated encoded bytecode blob
├── tools/                # Build tooling (private - author only)
│   ├── assembler.py      # Custom VM assembler
│   ├── isa.py            # VM instruction set architecture
│   ├── bytecode_encoder.py  # Bytecode encoding (Layer A + Layer B)
│   └── generate.py       # VM program and table generation
├── tests/                # Test suite (private - author only)
│   ├── solve.py          # Independent static solver
│   ├── test_assembler.py
│   ├── test_vm.py
│   ├── test_bytecode.py
│   ├── test_binary.py
│   └── test_integrity.py
├── writeup/              # Private solution (author only)
│   └── solution.md
├── challenge/            # Participant-facing description
│   └── description.md
├── build/                # Private build artifacts (author only)
├── Makefile
├── requirements.txt
└── .gitignore
```

## Build

```bash
make setup        # Create required directories
make assemble     # Generate VM bytecode and tables
make build        # Build the participant ELF
make clean        # Remove build artifacts
```

## Test

```bash
make test         # Run full test suite
```

## Solve (Author Only)

```bash
make solve        # Run independent static solver against dist/interpreter
```

## Inspect

```bash
make inspect      # Show ELF metadata and SHA-256
```

## Distribution

The only participant-facing artifact is:

```
dist/interpreter
```

This is a stripped, position-independent x86-64 Linux ELF. No source code,
build scripts, or private tooling should be distributed with it.

## Challenge Details

- **Name:** The Interpreter's Revenge
- **Category:** Reverse Engineering
- **Difficulty:** Very Hard
- **Suggested Points:** 500
- **Author:** dustin04x
- **Architecture:** Linux x86-64 ELF (PIE, stripped)

## Flag Format

`SecurinetsISITCOM{...}`

The exact flag is 40 bytes and is recoverable only by reversing the VM's
validation logic. It is not stored as plaintext in the binary.