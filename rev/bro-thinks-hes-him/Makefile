# Makefile — Bro Thinks He's Him (Securinets ISITCOM CTF RE challenge)
#
# Author-side build/test/inspect targets. The player-facing artifact is
# dist/bro-thinks-hes-him; nothing under writeup/ or tests/ is distributed.

CC      := gcc
CFLAGS  := -O0 -g -Wall -Wextra -std=c11
SRC     := src/main.c
BIN     := dist/bro-thinks-hes-him

.PHONY: all build clean test solve inspect run

all: build

build: $(BIN)

$(BIN): $(SRC) | dist
	$(CC) $(CFLAGS) -o $(BIN) $(SRC)

dist:
	mkdir -p dist

run: $(BIN)
	@./$(BIN)

# Independent Python password recovery (author-side). Re-derives the password
# from the binary's validation constants and the inverse transform.
solve: $(BIN) tests/solve.py
	python3 tests/solve.py

# Automated valid/invalid credential tests.
test: $(BIN) tests/test_challenge.py
	python3 tests/test_challenge.py

# Quick static inspection for maintainers.
inspect: $(BIN)
	@echo "--- file ---"; file $(BIN)
	@echo "--- readelf -h ---"; readelf -h $(BIN)
	@echo "--- symbols (relevant) ---"; readelf -sW $(BIN) | grep -E 'verify_|username_seed|reveal_flag|rotl|g_target|g_flag|g_expected|main' || true
	@echo "--- strings leak check ---"; strings $(BIN) | grep -iE 'securinets|m4th_1s|br0_th1nk|}'

clean:
	rm -f $(BIN)
	rm -rf __pycache__ *.pyc .pytest_cache
