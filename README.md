# ZeroDay-AI

Détection d'attaques réseau **jamais vues** (zero-day) par deep learning et apprentissage automatique,
sur le dataset [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).

ZeroDay-AI combine :
- un **autoencodeur** qui apprend le trafic normal et signale tout ce qui s'en écarte ;
- un **gradient boosting** qui généralise à partir des attaques déjà connues ;
- des **features de contexte**, qui décrivent le comportement de chaque machine sur 1 et 5 minutes
  (ports et hôtes contactés, sources visant une même cible…).

## Résultats

Évaluation **leave-one-family-out** : pour chaque famille d'attaques, le modèle est entraîné sans
aucun exemple de cette famille, puis testé dessus. Le seuil est fixé pour 1 % de faux positifs.

| Famille jamais vue | Autoencodeur seul (baseline) | **ZeroDay-AI** |
|---|---|---|
| DoS | 79 % | **100 %** |
| DDoS | 64 % | **100 %** |
| PortScan | 3 % | **100 %** |
| BruteForce | 21 % | **100 %** |
| WebAttack | 0 % | **99,8 %** |
| Heartbleed | 100 % | **100 %** |
| Infiltration | 83 % | **88,9 %** |
| Bot | 0,6 % | **6,3 %** |
| **Total des flux d'attaque** | 56 % | **99,6 %** |

![Détection zero-day](docs/figures/zeroday_ai_lofo.png)

Le point faible restant est **Bot**, dont le trafic discret ne se distingue pas du normal.
Détails, comparaison des variantes et limites : [docs/resultats.md](docs/resultats.md).

## Installation

Il faut Python 3.11 ou plus récent. Un GPU Apple (MPS) ou CUDA est utilisé s'il est présent, sinon le CPU.

```bash
make setup
```

Téléchargez ensuite [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) (`MachineLearningCSV.zip`
et `GeneratedLabelledFlows.zip`) et placez les CSV ainsi :

```
CSV/
├── MachineLearningCVE/      8 CSV (features par flux)
└── TrafficLabelling /       8 CSV (avec IP et timestamps). Le nom se termine par un espace.
```

## Utilisation

```bash
make all          # tout le pipeline (~30 min sur Apple M5)
```

Ou étape par étape :

| Commande | Rôle | Sortie |
|---|---|---|
| `make data` | nettoyage des CSV et features de contexte | `data/processed/` |
| `make baselines` | Isolation Forest et autoencodeur | `results/` |
| `make lofo` | évaluation zero-day des 4 variantes | `results/zeroday_ai_lofo*` |
| `make train` | modèle final | `models/ZeroDay-AI/` |
| `make figures` | copie des figures clés | `docs/figures/` |

Analyser un fichier de flux (format TrafficLabelling, avec IP et timestamp) :

```bash
.venv/bin/python -m src.zeroday_ai.predict "CSV/TrafficLabelling /Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
# -> results/predictions.csv : alerte, score global et score de chaque composant pour chaque flux
```

## Structure

```
├── docs/
│   ├── methodologie.md     données, nettoyage, features, modèle, protocole d'évaluation
│   ├── resultats.md        résultats détaillés et limites
│   └── figures/
├── src/
│   ├── preprocess.py       nettoyage des CSV (python -m src.preprocess [--context])
│   ├── context.py          features de contexte (fenêtres de 1 et 5 min)
│   ├── evaluate.py         seuil, métriques, matrices de confusion, courbes ROC
│   ├── common.py           chemins, chargement, transformation des features
│   ├── models/
│   │   └── autoencoder.py  réseau autoencodeur (PyTorch)
│   ├── baselines/
│   │   ├── isolation_forest.py
│   │   └── autoencoder.py
│   └── zeroday_ai/
│       ├── data.py         features du modèle, découpage, échantillonnage équilibré
│       ├── model.py        classe ZeroDayAI : composants, calibration, fusion, sauvegarde
│       ├── lofo.py         évaluation zero-day (leave-one-family-out)
│       ├── train.py        entraînement du modèle final
│       └── predict.py      analyse d'un CSV
├── Makefile
└── requirements.txt
```

Ne sont pas versionnés (voir `.gitignore`) : `CSV/` (dataset brut), `data/` (données nettoyées),
`results/` et `models/` (régénérés par `make all`).

## Références

- I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani. *Toward Generating a New Intrusion Detection Dataset
  and Intrusion Traffic Characterization*. ICISSP 2018. (CIC-IDS2017)
- L. Ruff et al. *Deep Semi-Supervised Anomaly Detection*. ICLR 2020. (Deep SAD)
