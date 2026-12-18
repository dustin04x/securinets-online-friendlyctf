PYTHON ?= python3

.PHONY: generate test solve inspect clean

generate:
	$(PYTHON) src/generate.py

test:
	$(PYTHON) -m unittest tests.test_audio tests.test_integrity -v

solve:
	$(PYTHON) tests/solve.py

inspect:
	@file dist/recording.wav
	@cat build/generation-report.txt

clean:
	rm -f dist/recording.wav build/spectrogram-preview.png build/generation-report.txt
