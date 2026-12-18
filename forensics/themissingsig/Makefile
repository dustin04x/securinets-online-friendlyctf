.PHONY: generate test solve inspect clean

PY := .venv/bin/python

generate:
	$(PY) src/generate.py

test:
	$(PY) -m pytest tests/ -v

solve:
	$(PY) tests/solve.py

inspect:
	file dist/evidence.dat
	xxd -g 1 -l 64 dist/evidence.dat
	exiftool build/original.png | grep -E 'Author|Comment|Description'

clean:
	rm -rf dist build repaired.png repaired_test*.png .pytest_cache __pycache__ tests/__pycache__
