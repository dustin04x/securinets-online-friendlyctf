.PHONY: setup generate test solve inspect clean

PYTHON ?= python3
PIP ?= pip3
VENV := .venv

setup: ## Create virtual environment and install dependencies
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/$(PIP) install --upgrade pip
	$(VENV)/bin/$(PIP) install -r requirements.txt

generate: ## Generate RSA keys, ciphertext, and participant files
	$(VENV)/bin/$(PYTHON) src/generate.py

test: ## Run automated tests
	$(VENV)/bin/$(PYTHON) -m pytest tests/ -v

solve: ## Run independent participant solver
	$(VENV)/bin/$(PYTHON) tests/solve.py

inspect: ## View participant-facing files
	@echo "=== dist/public_keys.txt ==="
	@cat dist/public_keys.txt
	@echo ""
	@echo "=== dist/ciphertext.txt ==="
	@cat dist/ciphertext.txt

clean: ## Remove generated artifacts (keeps source)
	rm -rf $(VENV) dist/*.txt build/*.txt build/*.json .pytest_cache
	@echo "[+] Cleaned generated artifacts"