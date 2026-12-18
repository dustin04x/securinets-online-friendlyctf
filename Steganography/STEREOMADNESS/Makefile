# Stereo Madness — build automation
#
# Use a Python virtual environment; do not modify the system Python.
#
#   make setup      # create venv + install dependencies
#   make generate   # regenerate dist/recording.wav and build/ diagnostics
#   make test       # run the automated test suite
#   make solve      # run the independent signal-analysis solver
#   make inspect    # show WAV metadata and generation report
#   make clean      # remove generated artifacts

SHELL := /bin/bash
PYTHON ?= python3
VENV := venv
VENV_BIN := $(VENV)/bin
ACTIVATE := . $(VENV_BIN)/activate
PY := $(VENV_BIN)/python

.PHONY: setup generate test solve inspect clean

setup:
	$(PYTHON) -m venv $(VENV)
	$(ACTIVATE) && $(PY) -m pip install --upgrade pip
	$(ACTIVATE) && $(PY) -m pip install -r requirements.txt

generate:
	$(ACTIVATE) && $(PY) src/generate.py

test:
	$(ACTIVATE) && $(PY) -m pytest tests/ -v

solve:
	$(ACTIVATE) && $(PY) tests/solve.py

inspect:
	$(ACTIVATE) && $(PY) -c "import wave,sys; w=wave.open('dist/recording.wav'); print('channels:',w.getnchannels()); print('width:',w.getsampwidth()); print('rate:',w.getframerate()); print('frames:',w.getnframes()); print('duration: %.3f s' % (w.getnframes()/w.getframerate()))" && cat build/generation-report.txt

clean:
	rm -rf dist build $(VENV) .pytest_cache __pycache__ tests/__pycache__
