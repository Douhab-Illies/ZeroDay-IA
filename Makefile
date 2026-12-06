# Full ZeroDay-AI pipeline. `make help` for the list of commands.
PY := .venv/bin/python
ZD := .venv/bin/zeroday-ai

.PHONY: help setup test lint data data2018 baselines lofo robust train cross ctu13 figures all clean demo demo-data

help:
	@echo "make setup      creates the virtual environment and installs the project (+ dev tools)"
	@echo "make test       runs the tests (pytest)"
	@echo "make lint       checks the code style (ruff)"
	@echo "make data       cleans the CSVs (per-flow version + version with context)"
	@echo "make baselines  Isolation Forest and autoencoder (baselines)"
	@echo "make lofo       zero-day evaluation of the 4 ZeroDay-AI variants (~20 min)"
	@echo "make train      trains the final model -> models/ZeroDay-AI/"
	@echo "make data2018   cleans CSE-CIC-IDS2018 (by attack, and the day of 20/02 with IPs)"
	@echo "make cross      cross-network test: trained on 2017, tested on 2018 (~1 h 30)"
	@echo "make figures    copies the key figures to docs/figures/"
	@echo "make robust     variability over 5 seeds and split by day (~1 h)"
	@echo "make ctu13      test on the CTU-13 botnets (.bz2 captures to put in CSV/; ~40 min)"
	@echo "make demo-data  downloads the demo's example captures (excerpts of CSE-CIC-IDS2018)"
	@echo "make demo       starts the web demo (analysis of a pcap file) on http://localhost:8501"
	@echo "make all        the whole pipeline (2017, then test on 2018)"
	@echo "make clean      deletes results/"

setup:
	python3 -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -r requirements.txt
	$(PY) -m pip install -e ".[dev,demo]"

test:
	$(PY) -m pytest

lint:
	.venv/bin/ruff check src tests

data:
	$(ZD) preprocess
	$(ZD) preprocess --context

baselines:
	$(ZD) baseline-iforest
	$(ZD) baseline-ae

lofo:
	$(ZD) lofo
	$(ZD) lofo --no-ports
	$(ZD) lofo --no-context
	$(ZD) lofo --no-context --no-ports

train:
	$(ZD) train --no-ports

data2018:
	$(ZD) preprocess --cic2018
	$(ZD) preprocess --cic2018 --context

cross:
	$(ZD) cross-dataset
	$(ZD) cross-dataset --no-ports
	$(ZD) cross-dataset --context --no-ports
	$(ZD) cross-dataset --context --no-ports --exclude DDoS
	$(ZD) cross-dataset --with-ips --no-ports
	$(ZD) cross-dataset --with-ips --no-ports --exclude DDoS

figures:
	mkdir -p docs/figures
	cp results/zeroday_ai_lofo_noports.png docs/figures/zeroday_ai_lofo.png
	cp results/zeroday_ai_noports_confusion.png docs/figures/zeroday_ai_confusion.png
	cp results/zeroday_ai_noports_roc.png docs/figures/zeroday_ai_roc.png
	cp results/zeroday_ai_lofo_noctx_noports.png docs/figures/variant_no_context_no_ports.png
	cp results/zeroday_ai_lofo_noctx.png docs/figures/variant_no_context.png
	cp results/zeroday_ai_lofo.png docs/figures/variant_context_and_ports.png
	cp results/autoencoder_confusion.png docs/figures/baseline_autoencoder_confusion.png
	cp results/isolation_forest_confusion.png docs/figures/baseline_isolation_forest_confusion.png
	cp results/cross_dataset_noctx_noports.png docs/figures/cross_dataset_no_ports.png
	cp results/cross_dataset_noctx.png docs/figures/cross_dataset_with_ports.png
	cp results/cross_dataset_feb20_noports_no-DDoS.png docs/figures/cross_dataset_feb20_context_zeroday.png

all: data baselines lofo train data2018 cross figures

demo-data:
	$(ZD) demo --download-examples

demo:
	$(ZD) demo

clean:
	rm -rf results

robust:
	$(ZD) lofo --no-ports --seeds 42 1 2 3 4
	$(ZD) days

ctu13:
	test -d models/ZeroDay-AI-no-Bot || $(ZD) train --no-ports --exclude Bot --out models/ZeroDay-AI-no-Bot
	$(ZD) ctu13 --scenario all --models ZeroDay-AI-no-Bot
	$(ZD) ctu13 --scenario 13 --models ZeroDay-AI ZeroDay-AI-no-Bot
	$(ZD) ctu13 --scenario 13 --models ZeroDay-AI-no-Bot --contaminated
