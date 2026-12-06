# Pipeline complet de ZeroDay-AI. `make help` pour la liste des commandes.
PY := .venv/bin/python
ZD := .venv/bin/zeroday-ai

.PHONY: help setup test lint data data2018 baselines lofo robust train cross ctu13 figures all clean demo demo-data

help:
	@echo "make setup      crée l'environnement virtuel et installe le projet (+ outils de dev)"
	@echo "make test       lance les tests (pytest)"
	@echo "make lint       vérifie le style du code (ruff)"
	@echo "make data       nettoie les CSV (version par flux + version avec contexte)"
	@echo "make baselines  Isolation Forest et autoencodeur (références)"
	@echo "make lofo       évaluation zero-day des 4 variantes de ZeroDay-AI (~20 min)"
	@echo "make train      entraîne le modèle final -> models/ZeroDay-AI/"
	@echo "make data2018   nettoie CSE-CIC-IDS2018 (par attaque, et journée du 20/02 avec IP)"
	@echo "make cross      test inter-réseaux : entraîné sur 2017, testé sur 2018 (~1 h 30)"
	@echo "make figures    copie les figures clés dans docs/figures/"
	@echo "make robust     variabilité sur 5 graines et découpage par jour (~1 h)"
	@echo "make ctu13      test sur les botnets de CTU-13 (captures .bz2 à placer dans CSV/ ; ~40 min)"
	@echo "make demo-data  télécharge les captures d'exemple de la démo (extraits de CSE-CIC-IDS2018)"
	@echo "make demo       lance la démo web (analyse d'un fichier pcap) sur http://localhost:8501"
	@echo "make all        tout le pipeline (2017, puis test sur 2018)"
	@echo "make clean      supprime results/"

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
	cp results/zeroday_ai_lofo_noctx_noports.png docs/figures/variante_sans_contexte_sans_ports.png
	cp results/zeroday_ai_lofo_noctx.png docs/figures/variante_sans_contexte.png
	cp results/zeroday_ai_lofo.png docs/figures/variante_contexte_et_ports.png
	cp results/autoencoder_confusion.png docs/figures/baseline_autoencoder_confusion.png
	cp results/isolation_forest_confusion.png docs/figures/baseline_isolation_forest_confusion.png
	cp results/cross_dataset_noctx_noports.png docs/figures/cross_dataset_sans_ports.png
	cp results/cross_dataset_noctx.png docs/figures/cross_dataset_avec_ports.png
	cp results/cross_dataset_20fev_noports_sans-DDoS.png docs/figures/cross_dataset_20fev_contexte_zeroday.png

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
	test -d models/ZeroDay-AI-sans-Bot || $(ZD) train --no-ports --exclude Bot --out models/ZeroDay-AI-sans-Bot
	$(ZD) ctu13 --scenario all --models ZeroDay-AI-sans-Bot
	$(ZD) ctu13 --scenario 13 --models ZeroDay-AI ZeroDay-AI-sans-Bot
	$(ZD) ctu13 --scenario 13 --models ZeroDay-AI-sans-Bot --contaminated
