# ZeroDay-AI

[![CI](https://github.com/Douhab-Illies/ZeroDay-IA/actions/workflows/ci.yml/badge.svg)](https://github.com/Douhab-Illies/ZeroDay-IA/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![PyTorch](https://img.shields.io/badge/PyTorch-2.x-ee4c2c)
[![License MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Software DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24901459.svg)](https://doi.org/10.5281/zenodo.24901459)
[![Paper DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24901641.svg)](https://doi.org/10.5281/zenodo.24901641)

Detection of **never-seen** (zero-day) network attacks with deep learning and machine learning,
trained on [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), tested on two other
networks (CSE-CIC-IDS2018 and real botnets from CTU-13), with a **web demo that analyzes a pcap file**.

![Demo: analysis of a capture containing a HOIC DDoS](docs/figures/demo.png)

ZeroDay-AI combines:
- an **autoencoder** that learns normal traffic and flags anything that deviates from it;
- a **behavior autoencoder**, dedicated to the context features, for stealthy attacks;
- a **gradient boosting** classifier that generalizes from already known attacks;
- **context features**, which describe the behavior of each host over 1 minute, 5 minutes and
  1 hour (ports and hosts contacted, sources targeting the same host, regular and persistent
  contacts, new destinations...).

**To discover the project in a few minutes**:
[presentation](docs/presentation/ZeroDay-AI-presentation.pdf) (14 slides, also in
[PowerPoint](docs/presentation/ZeroDay-AI-presentation.pptx)) and
[full report](docs/report/ZeroDay-AI-report.pdf) (16 pages, PDF). The method and the results are also
published as a [preprint](https://doi.org/10.5281/zenodo.24901641).

**Contents**: [Summary](#summary) · [Results](#results) · [Installation](#installation) ·
[Usage](#usage) · [Web demo](#web-demo) · [Tests](#tests) · [Structure](#structure) ·
[Citation](#citation) · [Contributing](#contributing)

## Quick start

```bash
git clone https://github.com/Douhab-Illies/ZeroDay-IA.git && cd ZeroDay-IA
make setup       # virtual environment and zeroday-ai command
make test        # 114 tests on synthetic data, no dataset needed
```

Training and evaluation need the public datasets: see [Installation](#installation).

## Summary

1. **On the network it learned on**, ZeroDay-AI detects 99.7% of the flows of attacks it has never
   seen, for 1% false alerts (89.0% ± 1.2 on average per family, over 5 trainings). The weak spot
   is Bot, a stealthy attack, which went from 6% to about 25% thanks to the persistence features
   and the behavior autoencoder. On a whole never-seen day, attacks are still detected but a fixed
   threshold drifts (2 to 5% false alerts). An **adaptive threshold**, recomputed every minute on
   the last 3 hours without labels, brings them back to 1.4% on average without losing any attack.
2. **On a new network**, it does not work as is: each network has its own "normal" traffic. Its
   threshold must be set, and ideally it should relearn this normal traffic. Recording local
   traffic, without labeling anything, is enough for that.
3. **The context features** (behavior of a host over 1 minute to 1 hour) are what transfers best
   from one network to another. On a never-seen DDoS on a never-seen network, they raise detection
   from 88% to 100%. HOIC, never detected without context (0%), is detected at 100% with it.
4. **On 13 real never-seen botnets** (CTU-13), once adapted to the network, it detects part of
   their traffic: from 0 to 92% depending on the botnet (median 9.6%, 13% with the adaptive
   threshold), for at most 0.6% false alerts. The reference traffic must be recorded before
   the infection.
5. **The demo** rebuilds the connections of a pcap with the same features as CICFlowMeter (bugs
   included, validated on the raw 2018 captures), then shows the attacks and explains each alert.

## Results

**Leave-one-family-out** evaluation: for each attack family, the model is trained without any
example of that family, then tested on it. The threshold is set for 1% false positives.

| Never-seen family | Autoencoder alone (baseline) | **ZeroDay-AI** |
|---|---|---|
| DoS | 79% | **100%** |
| DDoS | 64% | **100%** |
| PortScan | 3% | **100%** |
| BruteForce | 21% | **100%** |
| WebAttack | 0% | **100%** |
| Heartbleed | 100% | **100%** |
| Infiltration | 83% | **88.9%** |
| Bot | 0.6% | **26.5%** |
| **Mean per family** | 44% | **89.4%** |
| **Total of attack flows** | 56% | **99.7%** |

Repeated with 5 different splits and trainings: **89.0% ± 1.2** on average per family, Bot
**24% ± 9** (from 10 to 33% depending on the training), the six other easy families at 100% every time.

![Zero-day detection](docs/figures/zeroday_ai_lofo.png)

The remaining weak spot is **Bot**: its connections look ordinary one by one. What gives it away
is persistence (regular contacts with its server for hours). The persistence features and an
autoencoder dedicated to behavior raised it from 6.3% to 26.5%.

### On another network (CSE-CIC-IDS2018)

Trained on 2017, the model was tested on CSE-CIC-IDS2018 (another network, one year later), without
using any labeled 2018 attack. On the 14 attack types (version without IPs), only the per-flow
feature model can be tested:

| Scenario | False positives | Attacks detected |
|---|---|---|
| 2017 model as is | 36 to 61% | unusable |
| Autoencoder retrained on **normal** 2018 traffic (no labels) | 1% | **66%** (88% excluding HOIC and Infiltration) |

With context, on the only 2018 day that keeps the IPs (20/02, DDoS LOIC-HTTP), and with a model
trained **without any DDoS** (zero-day and new network at the same time):

| Threshold recalibrated on normal 2018 traffic, 1% false positives | Without context | With context |
|---|---|---|
| Threshold only | 50% | **99.9%** |
| + autoencoder retrained on normal 2018 traffic | 88% | **100%** |

From the raw captures of 21/02 (flows recomputed by ZeroDay-AI), **HOIC** is detected at **100%**
by this same model without DDoS, even at 0.1% false alerts on normal 2018 traffic. Without
context: 0%.

So the 99.7% does not transfer as is: on a new network, the model must first relearn the local
normal traffic, or at least recalibrate its threshold. The context features are the ones that
transfer best.

### On real botnets (CTU-13)

13 real captures of a university network (CTU-13), with 7 different botnets. Model trained on
2017 **without any bot**, autoencoders retrained on the local traffic without labels:

| | v1.2 | **Current model (no bot)** |
|---|---|---|
| Botnet connections detected (median of the 13 scenarios) | 3.0% | **9.6%** |
| Same, weighted by number of connections | 15.5% | **27.3%** |
| Mean ROC-AUC | 0.82 | **0.91** |
| False alerts on the normal hosts | ≤ 0.3% | ≤ 0.6% |

Rbot, when it launches flooding attacks, is detected at 65–92%. The other botnets, which mostly
talk to their servers, at 5–17% (51% for scenario 2). In scenario 13 (Virut), 84% of the command
channel is detected and the infected host comes out 2nd out of 90. The adaptive threshold raises
the median detection to 13% (0.4% false alerts), but on its own, without relearning normal
traffic, it is not enough on a new network. Limit: if the host is already infected when the
reference traffic is recorded, the bot is learned as normal (detection 0.3%).

Details, comparison of the variants and limits: [docs/results.md](docs/results.md).

## Installation

Python 3.10 or newer is required. An Apple GPU (MPS) or CUDA is used if present, otherwise the CPU.

```bash
git clone https://github.com/Douhab-Illies/ZeroDay-IA.git
cd ZeroDay-IA
make setup        # virtual environment, dependencies, zeroday-ai command
```

`make setup` installs the exact tested versions (`requirements.txt`), then the project itself with
the development tools and the web demo (`pip install -e ".[dev,demo]"`, defined in `pyproject.toml`).

The dataset is only needed to train and evaluate the model. For the demo alone, a trained model
in `models/ZeroDay-AI/` is enough (see [Web demo](#web-demo)).

Then download [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) (`MachineLearningCSV.zip`
and `GeneratedLabelledFlows.zip`) and place the CSVs like this:

```
CSV/
├── MachineLearningCVE/      8 CSVs (per-flow features)
├── TrafficLabelling /       8 CSVs (with IPs and timestamps). The name ends with a space.
├── CSE-CIC-IDS2018/         14 CSVs, one per attack (optional, for the cross-network test)
├── CSE-CIC-IDS2018-official/ 10 CSVs, one per day (optional, test with context)
└── capture2011081*.truncated.pcap.bz2   CTU-13, 13 captures (optional, test on real botnets)
```

The CTU-13 captures are downloaded from the server of the Czech Technical University in Prague, one
per scenario: `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-N/` with N from 42
(scenario 1) to 54 (scenario 13), file `capture*.truncated.pcap.bz2` (10 GB in total). They are
read without decompression; `make ctu13` runs the test on all those present in `CSV/`.

The official version of CSE-CIC-IDS2018 is freely available on AWS (no account needed):

```bash
aws s3 sync --no-sign-request --region ca-central-1 \
  "s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/" CSV/CSE-CIC-IDS2018-official/
```

## Usage

```bash
make all          # the whole pipeline, 2017 then tests on 2018 (~2 h on Apple M5)
```

Or step by step, with the `zeroday-ai` command (in `.venv/bin/`, or directly after `source .venv/bin/activate`):

| Command | Role | Output |
|---|---|---|
| `zeroday-ai preprocess [--context]` | cleaning of the CSVs (and context features) | `data/processed/` |
| `zeroday-ai baseline-iforest` | Isolation Forest baseline | `results/` |
| `zeroday-ai baseline-ae` | autoencoder baseline | `results/` |
| `zeroday-ai lofo [--no-context] [--no-ports] [--seeds 42 1 2 3 4]` | zero-day evaluation (several seeds: mean ± standard deviation) | `results/zeroday_ai_lofo*` |
| `zeroday-ai days [--save-scores]` | zero-day evaluation with a whole day held out, fixed and adaptive threshold | `results/zeroday_ai_days*` |
| `zeroday-ai train --no-ports` | final model | `models/ZeroDay-AI/` |
| `zeroday-ai predict file.csv` | scoring of a CSV of flows | `results/predictions.csv` |
| `zeroday-ai preprocess --cic2018` | cleaning of CSE-CIC-IDS2018 | `data/processed/` |
| `zeroday-ai preprocess --cic2018 --context` | day of 20/02/2018 with IPs, context features | `data/processed/` |
| `zeroday-ai cross-dataset [--no-ports] [--context] [--exclude DDoS]` | cross-network test: trained on 2017, tested on 2018 | `results/cross_dataset*` |
| `zeroday-ai ctu13 --scenario all` (or `13`, or `capture.pcap --infected IP`) `[--contaminated]` | test on the CTU-13 botnets | `results/ctu13_*` |
| `zeroday-ai flows capture.pcap` | extracts the flows of a pcap (CICFlowMeter format) | `capture_flows.csv` |
| `zeroday-ai demo [--download-examples]` | web demo (or download of the examples) | browser |

`zeroday-ai <command> --help` details the options. Example (TrafficLabelling format, with IPs and timestamps):

```bash
zeroday-ai predict "CSV/TrafficLabelling /Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
# 286,467 flows scored | 160,882 alerts (56.16%) -> results/predictions.csv
#            flows  alerts    rate
# Label
# BENIGN    127537    1952    1.5%
# PortScan  158930  158930  100.0%
```

The file `results/predictions.csv` gives, for each flow, the alert, the overall score and the score of each component.

## Web demo

```bash
make demo-data    # once: two example captures (HOIC DDoS, SSH brute force; ~75 MB, ~8 min)
make demo         # opens the application on http://localhost:8501 (Ctrl+C to stop it)
```

The demo uses the trained model `models/ZeroDay-AI/` (`make train`). The examples are excerpts of
the raw CSE-CIC-IDS2018 captures, read remotely on AWS: only the useful part is downloaded.

| Example | Content | Result |
|---|---|---|
| `ddos_hoic_2018-02-21.pcap` | 3 min of normal traffic, then a HOIC DDoS by 10 hosts | 100% detected, "DDoS" profile |
| `ssh_bruteforce_2018-02-14.pcap` | 4 min of normal traffic, then an SSH brute force | 99.7% detected, "SSH brute force" profile |

You load a `.pcap` file (Wireshark, tcpdump) or an example. The application rebuilds the
connections, scores them with ZeroDay-AI and shows the incidents (source → target, likely profile:
scan, brute force, DoS, DDoS...), a timeline, and for each incident the characteristics that
deviate most from normal traffic. A capture of the network's normal traffic can be used to set the
threshold. Details, validation of the flow extraction and limits: [docs/demo.md](docs/demo.md).

## Tests

```bash
make test         # 114 tests, about 10 seconds
make lint         # code style (ruff)
```

The tests use small synthetic data and do not need the dataset. They cover cleaning (each known
flaw of CIC-IDS2017), the context features, calibration, fusion, the full training of ZeroDay-AI,
saving and reloading, evaluation, the flow extraction from a pcap (each CICFlowMeter rule, on
packets built one by one), the demo's attack profiles and the `zeroday-ai` command. If the trained
model is present, the full web application is also run on a port-scan capture. GitHub Actions runs
the tests on every push, under Python 3.10 and 3.12.

## Structure

```
├── src/zeroday_ai/
│   ├── cli.py              zeroday-ai command
│   ├── preprocess.py       cleaning of the CSVs
│   ├── context.py          context features (1 min, 5 min, 1 h; persistence, novelty)
│   ├── cic2018.py          CSE-CIC-IDS2018 in the 2017 format
│   ├── pcap/
│   │   └── flows.py        pcap -> flows, with the features (and bugs) of CICFlowMeter-V3
│   ├── demo/
│   │   ├── app.py          web application (Streamlit)
│   │   ├── analysis.py     alerts -> incidents, attack profiles, explanations
│   │   ├── ui.py           style and interface elements
│   │   └── examples.py     excerpts of CSE-CIC-IDS2018 captures (remote zip reading)
│   ├── evaluate.py         threshold, metrics, confusion matrices, ROC curves
│   ├── common.py           paths, loading, feature transformation
│   ├── models/
│   │   └── autoencoder.py  autoencoder network (PyTorch)
│   ├── baselines/
│   │   ├── isolation_forest.py
│   │   └── autoencoder.py
│   └── detector/           the ZeroDay-AI model
│       ├── data.py         features, splits, balanced sampling
│       ├── model.py        ZeroDayAI class: autoencoders, GBM, calibration, fusion, saving
│       ├── lofo.py         zero-day evaluation (leave-one-family-out), several seeds
│       ├── days.py         zero-day evaluation, a whole day held out
│       ├── adaptive.py     adaptive threshold (recomputed every minute on recent traffic)
│       ├── train.py        training of the final model
│       ├── cross_dataset.py cross-network test (2017 -> 2018)
│       ├── ctu13.py        test on real botnets (CTU-13, 13 scenarios)
│       └── predict.py      scoring of a CSV
├── tests/                  pytest tests (synthetic data)
├── docs/
│   ├── methodology.md      data, cleaning, features, model, evaluation protocol
│   ├── results.md          detailed results and limits
│   ├── demo.md             web demo, flow extraction from a pcap
│   ├── presentation/       project presentation (pptx and pdf)
│   ├── report/             project report (pdf)
│   └── figures/
├── .github/              CI (lint, tests, package build), issue and PR templates, Dependabot
├── pyproject.toml          metadata, dependencies, zeroday-ai command, pytest/ruff config
├── requirements.txt        exact tested versions
├── Makefile
├── CHANGELOG.md            version history
├── CITATION.cff            how to cite (Zenodo DOIs)
├── CONTRIBUTING.md         development setup and pull request rules
├── SECURITY.md             how to report a vulnerability
└── LICENSE                 MIT
```

Not versioned (see `.gitignore`): `CSV/` (raw dataset), `data/` (cleaned data and the demo's
example captures), `results/` and `models/` (regenerated by `make all` and `make demo-data`). To use
another working folder, set the `ZERODAY_HOME` environment variable.

## Citation

If you use ZeroDay-AI in your work, please cite the preprint and, for the code, the software
release (GitHub's "Cite this repository" button gives both formats from `CITATION.cff`):

```bibtex
@misc{douhab2026zerodayai,
  author    = {Douhab, Illies},
  title     = {{ZeroDay-AI}: Hybrid network intrusion detection for unseen attack families under
               temporal and cross-network shift},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.24901641},
  note      = {Preprint}
}

@software{douhab2026zerodayai_software,
  author    = {Douhab, Illies},
  title     = {{ZeroDay-AI}: An Open-Source Hybrid Machine Learning System for Network Intrusion
               Detection},
  version   = {1.8.0},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.24901459}
}
```

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Please report
security problems privately, as described in [SECURITY.md](SECURITY.md).

## References

- I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani. *Toward Generating a New Intrusion Detection Dataset
  and Intrusion Traffic Characterization*. ICISSP 2018. (CIC-IDS2017)
- L. Ruff et al. *Deep Semi-Supervised Anomaly Detection*. ICLR 2020. (Deep SAD)
- S. García et al. *An empirical comparison of botnet detection methods*. Computers & Security, 2014.
  (CTU-13)
- CSE-CIC-IDS2018: [unb.ca/cic/datasets/ids-2018.html](https://www.unb.ca/cic/datasets/ids-2018.html)
  (flows and raw captures, freely available on AWS).

## License

[MIT](LICENSE), © 2026 Illies Douhab.
