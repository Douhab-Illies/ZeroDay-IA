# ZeroDay-AI

[![CI](https://github.com/Douhab-Illies/ZeroDay-IA/actions/workflows/ci.yml/badge.svg)](https://github.com/Douhab-Illies/ZeroDay-IA/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![PyTorch](https://img.shields.io/badge/PyTorch-2.x-ee4c2c)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

Détection d'attaques réseau **jamais vues** (zero-day) par deep learning et apprentissage automatique,
entraînée sur [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), testée sur deux autres
réseaux (CSE-CIC-IDS2018 et un vrai botnet de CTU-13), avec une **démo web qui analyse un fichier pcap**.

![Démo : analyse d'une capture contenant un DDoS HOIC](docs/figures/demo.png)

ZeroDay-AI combine :
- un **autoencodeur** qui apprend le trafic normal et signale tout ce qui s'en écarte ;
- un **autoencodeur de comportement**, dédié aux features de contexte, pour les attaques discrètes ;
- un **gradient boosting** qui généralise à partir des attaques déjà connues ;
- des **features de contexte**, qui décrivent le comportement de chaque machine sur 1 minute,
  5 minutes et 1 heure (ports et hôtes contactés, sources visant une même cible, contacts réguliers
  et persistants, destinations nouvelles…).

**Pour découvrir le projet en quelques minutes** :
[présentation](docs/presentation/ZeroDay-AI-presentation.pdf) (14 diapositives, aussi en
[PowerPoint](docs/presentation/ZeroDay-AI-presentation.pptx)) et
[rapport complet](docs/rapport/ZeroDay-AI-rapport.pdf) (16 pages, PDF).

## En résumé

1. **Sur le réseau où il a appris**, ZeroDay-AI détecte 99,7 % des flux d'attaques qu'il n'a jamais
   vues, pour 1 % de fausses alertes (89,0 % ± 1,2 en moyenne par famille, sur 5 entraînements). Le
   point faible est Bot, une attaque discrète, passé de 6 % à environ 25 % grâce aux features de
   persistance et à l'autoencodeur de comportement. Sur une journée entière jamais vue, les attaques
   restent détectées mais un seuil fixe dérive (2 à 5 % de fausses alertes). Un **seuil adaptatif**,
   recalculé chaque minute sur les 3 dernières heures sans étiquette, les ramène à 1,4 % en moyenne
   sans perdre d'attaque.
2. **Sur un nouveau réseau**, il ne fonctionne pas tel quel : chaque réseau a son propre trafic
   « normal ». Il faut régler son seuil, et idéalement lui faire réapprendre ce trafic normal. Il suffit
   pour ça d'enregistrer du trafic local, sans rien étiqueter.
3. **Les features de contexte** (comportement d'une machine sur 1 minute à 1 heure) sont ce qui se
   transpose le mieux d'un réseau à l'autre. Sur un DDoS jamais vu et un réseau jamais vu, elles font
   passer la détection de 88 % à 100 %. HOIC, jamais détecté sans contexte (0 %), l'est à 100 % avec.
4. **Sur 13 vrais botnets jamais vus** (CTU-13), une fois adapté au réseau, il détecte une partie de
   leur trafic : de 0 à 92 % selon le botnet (médiane 10 %), pour moins de 0,6 % de fausses alertes,
   mieux que la v1.2 dans 11 cas sur 13. Le trafic de référence doit être enregistré avant
   l'infection.
5. **La démo** reconstitue les connexions d'un pcap avec les mêmes features que CICFlowMeter (bugs
   compris, validé sur les captures brutes de 2018), puis affiche les attaques et explique chaque alerte.

## Résultats

Évaluation **leave-one-family-out** : pour chaque famille d'attaques, le modèle est entraîné sans
aucun exemple de cette famille, puis testé dessus. Le seuil est fixé pour 1 % de faux positifs.

| Famille jamais vue | Autoencodeur seul (baseline) | **ZeroDay-AI** |
|---|---|---|
| DoS | 79 % | **100 %** |
| DDoS | 64 % | **100 %** |
| PortScan | 3 % | **100 %** |
| BruteForce | 21 % | **100 %** |
| WebAttack | 0 % | **100 %** |
| Heartbleed | 100 % | **100 %** |
| Infiltration | 83 % | **88,9 %** |
| Bot | 0,6 % | **26,5 %** |
| **Moyenne par famille** | 44 % | **89,4 %** |
| **Total des flux d'attaque** | 56 % | **99,7 %** |

Répété avec 5 découpages et entraînements différents : **89,0 % ± 1,2** en moyenne par famille,
Bot **24 % ± 9** (de 10 à 33 % selon l'entraînement), les six autres familles faciles à 100 % à chaque fois.

![Détection zero-day](docs/figures/zeroday_ai_lofo.png)

Le point faible restant est **Bot** : ses connexions sont banales une par une. Ce qui le trahit,
c'est la persistance (des contacts réguliers avec son serveur pendant des heures). Les features de
persistance et un autoencodeur dédié au comportement l'ont fait passer de 6,3 % à 26,5 %.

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

Depuis les captures brutes du 21/02 (flux recalculés par ZeroDay-AI), **HOIC** est détecté à **100 %**
par ce même modèle sans DDoS, même à 0,1 % de fausses alertes sur le trafic normal de 2018. Sans
contexte : 0 %.

Les 99,7 % ne se transposent donc pas tels quels : sur un nouveau réseau, le modèle doit d'abord
réapprendre le trafic normal local, ou au moins recalibrer son seuil. Les features de contexte sont
celles qui se transposent le mieux.

### Sur de vrais botnets (CTU-13)

13 captures réelles d'un réseau universitaire (CTU-13), avec 7 botnets différents. Modèle entraîné sur
2017 **sans aucun bot**, autoencodeurs réentraînés sur le trafic local sans étiquette :

| | v1.2 | **v1.3 (sans bot)** |
|---|---|---|
| Connexions des botnets détectées (médiane des 13 scénarios) | 3,0 % | **9,6 %** |
| Idem, pondéré par le nombre de connexions | 15,5 % | **27,3 %** |
| ROC-AUC moyenne | 0,82 | **0,91** |
| Fausses alertes sur les machines normales | ≤ 0,3 % | ≤ 0,6 % |

Rbot, quand il lance des attaques par inondation, est détecté à 65–92 %. Les autres botnets, qui
parlent surtout à leurs serveurs, à 5–17 % (51 % pour le scénario 2). Dans le scénario 13 (Virut),
84 % du canal de commande est détecté et la machine infectée sort 2ᵉ sur 90. Le seuil adaptatif
porte la détection médiane à 13 % (0,4 % de fausses alertes), mais seul, sans réapprendre le trafic
normal, il ne suffit pas sur un nouveau réseau. Limite : si la machine est déjà infectée quand on
enregistre le trafic de référence, le bot est appris comme normal (détection 0,3 %).

Détails, comparaison des variantes et limites : [docs/resultats.md](docs/resultats.md).

## Installation

Il faut Python 3.10 ou plus récent. Un GPU Apple (MPS) ou CUDA est utilisé s'il est présent, sinon le CPU.

```bash
git clone git@github.com:Douhab-Illies/ZeroDay-IA.git
cd ZeroDay-IA
make setup        # environnement virtuel, dépendances, commande zeroday-ai
```

`make setup` installe les versions exactes testées (`requirements.txt`), puis le projet lui-même avec
les outils de développement et la démo web (`pip install -e ".[dev,demo]"`, défini dans `pyproject.toml`).

Le dataset n'est nécessaire que pour entraîner et évaluer le modèle. Pour la démo seule, il suffit
d'un modèle entraîné dans `models/ZeroDay-AI/` (voir [Démo web](#démo-web)).

Téléchargez ensuite [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) (`MachineLearningCSV.zip`
et `GeneratedLabelledFlows.zip`) et placez les CSV ainsi :

```
CSV/
├── MachineLearningCVE/      8 CSV (features par flux)
├── TrafficLabelling /       8 CSV (avec IP et timestamps). Le nom se termine par un espace.
├── CSE-CIC-IDS2018/         14 CSV, un par attaque (facultatif, pour le test inter-réseaux)
├── CSE-CIC-IDS2018-officiel/ 10 CSV, un par jour (facultatif, test avec contexte)
└── capture2011081*.truncated.pcap.bz2   CTU-13, 13 captures (facultatif, test sur de vrais botnets)
```

Les captures de CTU-13 se téléchargent sur le serveur de l'Université technique de Prague, une par
scénario : `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-N/` avec N de 42
(scénario 1) à 54 (scénario 13), fichier `capture*.truncated.pcap.bz2` (10 Go en tout). Elles sont
lues sans décompression ; `make ctu13` lance le test sur toutes celles présentes dans `CSV/`.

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
| `zeroday-ai lofo [--no-context] [--no-ports] [--seeds 42 1 2 3 4]` | évaluation zero-day (plusieurs graines : moyenne ± écart-type) | `results/zeroday_ai_lofo*` |
| `zeroday-ai days [--save-scores]` | évaluation zero-day avec un jour entier mis de côté, seuil fixe et adaptatif | `results/zeroday_ai_days*` |
| `zeroday-ai train --no-ports` | modèle final | `models/ZeroDay-AI/` |
| `zeroday-ai predict fichier.csv` | analyse d'un CSV de flux | `results/predictions.csv` |
| `zeroday-ai preprocess --cic2018` | nettoyage de CSE-CIC-IDS2018 | `data/processed/` |
| `zeroday-ai preprocess --cic2018 --context` | journée du 20/02/2018 avec IP, features de contexte | `data/processed/` |
| `zeroday-ai cross-dataset [--no-ports] [--context] [--exclude DDoS]` | test inter-réseaux : entraîné sur 2017, testé sur 2018 | `results/cross_dataset*` |
| `zeroday-ai ctu13 --scenario all` (ou `13`, ou `capture.pcap --infected IP`) `[--contaminated]` | test sur les botnets de CTU-13 | `results/ctu13_*` |
| `zeroday-ai flows capture.pcap` | extrait les flux d'un pcap (format CICFlowMeter) | `capture_flows.csv` |
| `zeroday-ai demo [--download-examples]` | démo web (ou téléchargement des exemples) | navigateur |

`zeroday-ai <commande> --help` détaille les options. Exemple d'analyse (format TrafficLabelling, avec IP et timestamp) :

```bash
zeroday-ai predict "CSV/TrafficLabelling /Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
# 286,467 flux analysés | 160,882 alertes (56.16%)
# BENIGN    127537 flux   1952 alertes   1.5%
# PortScan  158930 flux 158930 alertes 100.0%
```

Le fichier `results/predictions.csv` donne, pour chaque flux, l'alerte, le score global et le score de chaque composant.

## Démo web

```bash
make demo-data    # une seule fois : deux captures d'exemple (DDoS HOIC, force brute SSH ; ~75 Mo, ~8 min)
make demo         # ouvre l'application sur http://localhost:8501 (Ctrl+C pour l'arrêter)
```

La démo utilise le modèle entraîné `models/ZeroDay-AI/` (`make train`). Les exemples sont des extraits
des captures brutes de CSE-CIC-IDS2018, lus à distance sur AWS : seule la partie utile est téléchargée.

| Exemple | Contenu | Résultat |
|---|---|---|
| `ddos_hoic_2018-02-21.pcap` | 3 min de trafic normal, puis DDoS HOIC par 10 machines | 100 % détecté, profil « DDoS » |
| `ssh_bruteforce_2018-02-14.pcap` | 4 min de trafic normal, puis force brute SSH | 99,7 % détecté, profil « Force brute SSH » |

On charge un fichier `.pcap` (Wireshark, tcpdump) ou un exemple. L'application reconstitue les
connexions, les note avec ZeroDay-AI et affiche les incidents (source → cible, profil probable :
scan, force brute, DoS, DDoS…), une chronologie, et pour chaque incident les caractéristiques qui
s'écartent le plus du trafic normal. Une capture de trafic normal du réseau peut servir à régler le
seuil. Détails, validation de l'extraction des flux et limites : [docs/demo.md](docs/demo.md).

## Tests

```bash
make test         # 114 tests, environ 10 secondes
make lint         # style du code (ruff)
```

Les tests utilisent de petites données synthétiques et n'ont pas besoin du dataset. Ils couvrent le
nettoyage (chaque défaut connu de CIC-IDS2017), les features de contexte, la calibration, la fusion,
l'entraînement complet de ZeroDay-AI, la sauvegarde et le rechargement, l'évaluation, l'extraction des
flux d'un pcap (chaque règle de CICFlowMeter, sur des paquets construits un par un), les profils
d'attaque de la démo et la commande `zeroday-ai`. Si le modèle entraîné est présent, l'application web
complète est aussi lancée sur une capture de scan de ports. GitHub Actions lance les tests à chaque
push, sous Python 3.10 et 3.12.

## Structure

```
├── src/zeroday_ai/
│   ├── cli.py              commande zeroday-ai
│   ├── preprocess.py       nettoyage des CSV
│   ├── context.py          features de contexte (1 min, 5 min, 1 h ; persistance, nouveauté)
│   ├── cic2018.py          CSE-CIC-IDS2018 au format de 2017
│   ├── pcap/
│   │   └── flows.py        pcap -> flux, avec les features (et les bugs) de CICFlowMeter-V3
│   ├── demo/
│   │   ├── app.py          application web (Streamlit)
│   │   ├── analysis.py     alertes -> incidents, profils d'attaque, explications
│   │   ├── ui.py           style et éléments d'interface
│   │   └── examples.py     extraits de captures CSE-CIC-IDS2018 (lecture du zip à distance)
│   ├── evaluate.py         seuil, métriques, matrices de confusion, courbes ROC
│   ├── common.py           chemins, chargement, transformation des features
│   ├── models/
│   │   └── autoencoder.py  réseau autoencodeur (PyTorch)
│   ├── baselines/
│   │   ├── isolation_forest.py
│   │   └── autoencoder.py
│   └── detector/           le modèle ZeroDay-AI
│       ├── data.py         features, découpage, échantillonnage équilibré
│       ├── model.py        classe ZeroDayAI : autoencodeurs, GBM, calibration, fusion, sauvegarde
│       ├── lofo.py         évaluation zero-day (leave-one-family-out), plusieurs graines
│       ├── days.py         évaluation zero-day, un jour entier mis de côté
│       ├── adaptive.py     seuil adaptatif (recalculé chaque minute sur le trafic récent)
│       ├── train.py        entraînement du modèle final
│       ├── cross_dataset.py test inter-réseaux (2017 -> 2018)
│       ├── ctu13.py        test sur de vrais botnets (CTU-13, 13 scénarios)
│       └── predict.py      analyse d'un CSV
├── tests/                  tests pytest (données synthétiques)
├── docs/
│   ├── methodologie.md     données, nettoyage, features, modèle, protocole d'évaluation
│   ├── resultats.md        résultats détaillés et limites
│   ├── demo.md             démo web, extraction des flux d'un pcap
│   ├── presentation/       présentation du projet (pptx et pdf)
│   ├── rapport/            rapport du projet (pdf)
│   └── figures/
├── .github/workflows/ci.yml
├── pyproject.toml          métadonnées, dépendances, commande zeroday-ai, config pytest/ruff
├── requirements.txt        versions exactes testées
├── Makefile
├── CHANGELOG.md            historique des versions
└── LICENSE                 MIT
```

Ne sont pas versionnés (voir `.gitignore`) : `CSV/` (dataset brut), `data/` (données nettoyées et
captures d'exemple de la démo), `results/` et `models/` (régénérés par `make all` et `make demo-data`). Pour utiliser un autre dossier de travail,
définissez la variable d'environnement `ZERODAY_HOME`.

## Références

- I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani. *Toward Generating a New Intrusion Detection Dataset
  and Intrusion Traffic Characterization*. ICISSP 2018. (CIC-IDS2017)
- L. Ruff et al. *Deep Semi-Supervised Anomaly Detection*. ICLR 2020. (Deep SAD)
- S. García et al. *An empirical comparison of botnet detection methods*. Computers & Security, 2014.
  (CTU-13)
- CSE-CIC-IDS2018 : [unb.ca/cic/datasets/ids-2018.html](https://www.unb.ca/cic/datasets/ids-2018.html)
  (flux et captures brutes, en accès libre sur AWS).

## Licence

[MIT](LICENSE), © 2026 Illies Douhab.
