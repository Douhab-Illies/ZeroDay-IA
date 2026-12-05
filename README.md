# ZeroDay-AI

[![CI](https://github.com/Douhab-Illies/ZeroDay-IA/actions/workflows/ci.yml/badge.svg)](https://github.com/Douhab-Illies/ZeroDay-IA/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![PyTorch](https://img.shields.io/badge/PyTorch-2.x-ee4c2c)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

Détection d'attaques réseau **jamais vues** (zero-day) par deep learning et apprentissage automatique,
sur le dataset [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).

ZeroDay-AI combine :
- un **autoencodeur** qui apprend le trafic normal et signale tout ce qui s'en écarte ;
- un **gradient boosting** qui généralise à partir des attaques déjà connues ;
- des **features de contexte**, qui décrivent le comportement de chaque machine sur 1 et 5 minutes
  (ports et hôtes contactés, sources visant une même cible…).

## En résumé

1. **Sur le réseau où il a appris**, ZeroDay-AI détecte 99,6 % des flux d'attaques qu'il n'a jamais
   vues, pour 1 % de fausses alertes. Le point faible est Bot, une attaque discrète.
2. **Sur un nouveau réseau**, il ne fonctionne pas tel quel : chaque réseau a son propre trafic
   « normal ». Il faut régler son seuil, et idéalement lui faire réapprendre ce trafic normal. Il suffit
   pour ça d'enregistrer du trafic local, sans rien étiqueter.
3. **Les features de contexte** (comportement d'une machine sur 1 et 5 minutes) sont ce qui se
   transpose le mieux d'un réseau à l'autre. Sur un DDoS jamais vu et un réseau jamais vu, elles font
   passer la détection de 88 % à 100 %.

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

### Sur un autre réseau (CSE-CIC-IDS2018)

Entraîné sur 2017, le modèle a été testé sur CSE-CIC-IDS2018 (autre réseau, un an plus tard), sans
utiliser aucune attaque étiquetée de 2018. Sur les 14 types d'attaques (version sans IP), seul le
modèle à features par flux est testable :

| Scénario | Faux positifs | Attaques détectées |
|---|---|---|
| Modèle de 2017 tel quel | 36 à 61 % | inutilisable |
| Autoencodeur réentraîné sur le trafic **normal** de 2018 (sans étiquettes) | 1 % | **66 %** (88 % hors HOIC et Infiltration) |

Avec contexte, sur la seule journée de 2018 qui garde les IP (20/02, DDoS LOIC-HTTP), et avec un
modèle entraîné **sans aucun DDoS** (zero-day et nouveau réseau à la fois) :

| Seuil recalibré sur du trafic normal de 2018, 1 % de faux positifs | Sans contexte | Avec contexte |
|---|---|---|
| Seuil seul | 50 % | **99,9 %** |
| + autoencodeur réentraîné sur le trafic normal de 2018 | 88 % | **100 %** |

Les 99,6 % ne se transposent donc pas tels quels : sur un nouveau réseau, le modèle doit d'abord
réapprendre le trafic normal local, ou au moins recalibrer son seuil. Les features de contexte sont
celles qui se transposent le mieux.

Détails, comparaison des variantes et limites : [docs/resultats.md](docs/resultats.md).

## Installation

Il faut Python 3.10 ou plus récent. Un GPU Apple (MPS) ou CUDA est utilisé s'il est présent, sinon le CPU.

```bash
git clone git@github.com:Douhab-Illies/ZeroDay-IA.git
cd ZeroDay-IA
make setup        # environnement virtuel, dépendances, commande zeroday-ai
```

`make setup` installe les versions exactes testées (`requirements.txt`), puis le projet lui-même
(`pip install -e ".[dev]"`, défini dans `pyproject.toml`).

Téléchargez ensuite [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) (`MachineLearningCSV.zip`
et `GeneratedLabelledFlows.zip`) et placez les CSV ainsi :

```
CSV/
├── MachineLearningCVE/      8 CSV (features par flux)
├── TrafficLabelling /       8 CSV (avec IP et timestamps). Le nom se termine par un espace.
├── CSE-CIC-IDS2018/         14 CSV, un par attaque (facultatif, pour le test inter-réseaux)
└── CSE-CIC-IDS2018-officiel/ 10 CSV, un par jour (facultatif, test avec contexte)
```

La version officielle de CSE-CIC-IDS2018 est en accès libre sur AWS (aucun compte nécessaire) :

```bash
aws s3 sync --no-sign-request --region ca-central-1 \
  "s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/" CSV/CSE-CIC-IDS2018-officiel/
```

## Utilisation

```bash
make all          # tout le pipeline, 2017 puis tests sur 2018 (~2 h sur Apple M5)
```

Ou étape par étape, avec la commande `zeroday-ai` (dans `.venv/bin/`, ou directement après `source .venv/bin/activate`) :

| Commande | Rôle | Sortie |
|---|---|---|
| `zeroday-ai preprocess [--context]` | nettoyage des CSV (et features de contexte) | `data/processed/` |
| `zeroday-ai baseline-iforest` | baseline Isolation Forest | `results/` |
| `zeroday-ai baseline-ae` | baseline autoencodeur | `results/` |
| `zeroday-ai lofo [--no-context] [--no-ports]` | évaluation zero-day | `results/zeroday_ai_lofo*` |
| `zeroday-ai train --no-ports` | modèle final | `models/ZeroDay-AI/` |
| `zeroday-ai predict fichier.csv` | analyse d'un CSV de flux | `results/predictions.csv` |
| `zeroday-ai preprocess --cic2018` | nettoyage de CSE-CIC-IDS2018 | `data/processed/` |
| `zeroday-ai preprocess --cic2018 --context` | journée du 20/02/2018 avec IP, features de contexte | `data/processed/` |
| `zeroday-ai cross-dataset [--no-ports] [--context] [--exclude DDoS]` | test inter-réseaux : entraîné sur 2017, testé sur 2018 | `results/cross_dataset*` |

`zeroday-ai <commande> --help` détaille les options. Exemple d'analyse (format TrafficLabelling, avec IP et timestamp) :

```bash
zeroday-ai predict "CSV/TrafficLabelling /Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
# 286,467 flux analysés | 160,882 alertes (56.16%)
# BENIGN    127537 flux   1952 alertes   1.5%
# PortScan  158930 flux 158930 alertes 100.0%
```

Le fichier `results/predictions.csv` donne, pour chaque flux, l'alerte, le score global et le score de chaque composant.

## Tests

```bash
make test         # 69 tests, environ 5 secondes
make lint         # style du code (ruff)
```

Les tests utilisent de petites données synthétiques et n'ont pas besoin du dataset. Ils couvrent le
nettoyage (chaque défaut connu de CIC-IDS2017), les features de contexte, la calibration, la fusion,
l'entraînement complet de ZeroDay-AI, la sauvegarde et le rechargement, l'évaluation et la commande
`zeroday-ai`. GitHub Actions les lance à chaque push, sous Python 3.10 et 3.12.

## Structure

```
├── src/zeroday_ai/
│   ├── cli.py              commande zeroday-ai
│   ├── preprocess.py       nettoyage des CSV
│   ├── context.py          features de contexte (fenêtres de 1 et 5 min)
│   ├── cic2018.py          CSE-CIC-IDS2018 au format de 2017
│   ├── evaluate.py         seuil, métriques, matrices de confusion, courbes ROC
│   ├── common.py           chemins, chargement, transformation des features
│   ├── models/
│   │   └── autoencoder.py  réseau autoencodeur (PyTorch)
│   ├── baselines/
│   │   ├── isolation_forest.py
│   │   └── autoencoder.py
│   └── detector/           le modèle ZeroDay-AI
│       ├── data.py         features, découpage, échantillonnage équilibré
│       ├── model.py        classe ZeroDayAI : composants, calibration, fusion, sauvegarde
│       ├── lofo.py         évaluation zero-day (leave-one-family-out)
│       ├── train.py        entraînement du modèle final
│       ├── cross_dataset.py test inter-réseaux (2017 -> 2018)
│       └── predict.py      analyse d'un CSV
├── tests/                  tests pytest (données synthétiques)
├── docs/
│   ├── methodologie.md     données, nettoyage, features, modèle, protocole d'évaluation
│   ├── resultats.md        résultats détaillés et limites
│   └── figures/
├── .github/workflows/ci.yml
├── pyproject.toml          métadonnées, dépendances, commande zeroday-ai, config pytest/ruff
├── requirements.txt        versions exactes testées
├── Makefile
├── CHANGELOG.md          historique des versions
└── LICENSE                 MIT
```

Ne sont pas versionnés (voir `.gitignore`) : `CSV/` (dataset brut), `data/` (données nettoyées),
`results/` et `models/` (régénérés par `make all`). Pour utiliser un autre dossier de travail,
définissez la variable d'environnement `ZERODAY_HOME`.

## Références

- I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani. *Toward Generating a New Intrusion Detection Dataset
  and Intrusion Traffic Characterization*. ICISSP 2018. (CIC-IDS2017)
- L. Ruff et al. *Deep Semi-Supervised Anomaly Detection*. ICLR 2020. (Deep SAD)

## Licence

[MIT](LICENSE), © 2026 Illies Douhab.
