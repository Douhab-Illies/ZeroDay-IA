# Pipeline complet de ZeroDay-AI. `make help` pour la liste des commandes.
PY := .venv/bin/python

.PHONY: help setup data baselines lofo train figures all clean

help:
	@echo "make setup      crée l'environnement virtuel et installe les dépendances"
	@echo "make data       nettoie les CSV (version par flux + version avec contexte)"
	@echo "make baselines  Isolation Forest et autoencodeur (références)"
	@echo "make lofo       évaluation zero-day des 4 variantes de ZeroDay-AI (~20 min)"
	@echo "make train      entraîne le modèle final -> models/ZeroDay-AI/"
	@echo "make figures    copie les figures clés dans docs/figures/"
	@echo "make all        tout, dans l'ordre"
	@echo "make clean      supprime results/"

setup:
	python3 -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -r requirements.txt

data:
	$(PY) -m src.preprocess
	$(PY) -m src.preprocess --context

baselines:
	$(PY) -m src.baselines.isolation_forest
	$(PY) -m src.baselines.autoencoder

lofo:
	$(PY) -m src.zeroday_ai.lofo
	$(PY) -m src.zeroday_ai.lofo --no-ports
	$(PY) -m src.zeroday_ai.lofo --no-context
	$(PY) -m src.zeroday_ai.lofo --no-context --no-ports

train:
	$(PY) -m src.zeroday_ai.train --no-ports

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

all: data baselines lofo train figures

clean:
	rm -rf results
