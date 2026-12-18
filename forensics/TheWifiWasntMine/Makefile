.PHONY: generate test solve inspect clean

VENV := .venv
PYTHON := $(VENV)/bin/python
PCAP := dist/incident.pcapng

generate:
	@echo "Generating PCAPNG artifact..."
	$(PYTHON) src/generate.py

test:
	@echo "Running functional tests..."
	$(PYTHON) tests/test_challenge.py
	@echo ""
	@echo "Running integrity tests..."
	$(PYTHON) tests/test_integrity.py

solve:
	@echo "Running independent solver..."
	$(PYTHON) tests/solve.py

inspect:
	@echo "PCAP file info:"
	capinfos $(PCAP)
	@echo ""
	@echo "DHCP traffic:"
	tshark -r $(PCAP) -Y "udp.port == 67 || udp.port == 68" 2>/dev/null | head -20
	@echo ""
	@echo "DNS queries:"
	tshark -r $(PCAP) -Y "dns" 2>/dev/null | head -20
	@echo ""
	@echo "HTTP requests:"
	tshark -r $(PCAP) -Y "http.request" 2>/dev/null

clean:
	@echo "Cleaning generated artifacts..."
	rm -f $(PCAP)
	rm -f build/generation-report.txt

setup:
	@echo "Setting up virtual environment..."
	python3 -m venv $(VENV)
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -r requirements.txt