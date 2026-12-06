# Methodology

## 1. The problem

A zero-day is an attack that has never been seen. So there is no labeled example to learn to
recognize it. ZeroDay-AI combines two ideas:

1. **Learning what is normal**: two autoencoders trained only on benign traffic flag anything that
   deviates from it, whatever the attack. One looks at each connection, the other at the behavior
   of the host around it.
2. **Generalizing from known attacks**: a classifier trained on already observed attacks recognizes
   the malicious behaviors they share with new ones (abnormal volume, port sweeps, etc.).

The model is evaluated on its ability to detect **whole attack families absent from training**
(see section 6).

## 2. Data: CIC-IDS2017

The [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) dataset (Canadian Institute for
Cybersecurity) covers 5 days of traffic of a simulated corporate network, with 14 attack types
grouped here into 8 families. The flows are extracted by CICFlowMeter.

The CSVs must be placed in `CSV/`, which is not versioned:

| Folder | Content | Used by |
|---|---|---|
| `CSV/MachineLearningCVE/` | 78 per-flow features and the label | the baselines |
| `CSV/TrafficLabelling /` | the same features, plus Flow ID, IPs, ports, protocol and timestamp | ZeroDay-AI (context features) |
| `CSV/CSE-CIC-IDS2018/` | CSE-CIC-IDS2018, one CSV per attack type, without IPs or timestamps | cross-network test, per-flow features |
| `CSV/CSE-CIC-IDS2018-official/` | CSE-CIC-IDS2018, one CSV per day; IPs only on 20/02/2018 | cross-network test with context |
| `CSV/capture2011081*.truncated.pcap.bz2` | CTU-13: full captures of a university network, 7 botnets | test on real botnets |

The name `TrafficLabelling ` ends with a space in the original archive. The code takes this into account.

**Test on another network**: [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html), placed
in `CSV/CSE-CIC-IDS2018/` (version organized by attack type, one CSV per attack). This version has
neither IPs nor timestamps, so only the per-flow features can be used. `src/zeroday_ai/cic2018.py`
renames its columns (abbreviated CICFlowMeter names, for example `Tot Fwd Pkts`) to the 2017 format
and applies the same cleaning. For the model with context, the official version (one CSV per day,
`CSV/CSE-CIC-IDS2018-official/`) is used: only its day of 20/02/2018 has the IPs. The hour is also
written on a 12 h clock without AM/PM there and gets the same fix.

Distribution after cleaning (dataset with context, 2,717,797 flows):

| Family | Attack types | Flows |
|---|---|---|
| BENIGN | — | 2,254,286 |
| DoS | Hulk, GoldenEye, slowloris, Slowhttptest | 199,409 |
| DDoS | LOIC | 128,023 |
| PortScan | — | 119,922 |
| BruteForce | FTP-Patator, SSH-Patator | 11,976 |
| WebAttack | Brute Force, XSS, SQL Injection | 2,180 |
| Bot | Ares | 1,954 |
| Infiltration | — | 36 |
| Heartbleed | — | 11 |

## 3. Cleaning (`src/zeroday_ai/preprocess.py`)

This dataset has known flaws, all fixed:

| Problem | Treatment |
|---|---|
| Column names preceded by spaces | `strip()` |
| `Fwd Header Length` present twice (pandas renames the copy `.1`) | copy dropped |
| Badly encoded dash in the labels `Web Attack � …` | labels normalized |
| 288,602 empty rows in the Thursday morning CSV (TrafficLabelling) | dropped |
| 2,867 rows with `Inf` or `NaN` (`Flow Bytes/s`, `Flow Packets/s`) | dropped |
| 2,925 rows with impossible negative values (CICFlowMeter overflows) | set to 0. Only the `-1` of `Init_Win_bytes_*`, which means "not available", is kept. |
| 110,079 exact duplicates (dataset with context) | dropped |
| 8 constant columns | dropped |
| Hour written on a 12 h clock without AM/PM ("1:30" = 1:30 pm) | +12 h for hours before 8 (office hours) |

## 4. Features

**Per-flow features (68)**: durations, packet sizes and counts, throughputs, inter-arrival times
(IAT), TCP flags, TCP windows, etc.

**Destination port**: the port number is not a quantity (443 is not "more" than 80). It can be
replaced by 10 categories (http, https, ssh, ftp...). **The final model does not use it**: these
categories mostly helped through shortcuts specific to this dataset (see
[results](results.md#effect-of-the-ports)).

**Context features (19, `src/zeroday_ai/context.py`)**: a scan or bot flow looks harmless on its own.
What gives it away is the behavior of the host around it. For 1 and 5 minute windows:

| Feature | What it measures | Targeted attack |
|---|---|---|
| `ctx_src_flows` | flows sent by the source | volume (DoS) |
| `ctx_src_dports` | distinct ports contacted by the source | port scan |
| `ctx_src_dsts` | distinct hosts contacted by the source | network sweep |
| `ctx_dst_flows` | flows received by the destination | DoS / DDoS |
| `ctx_dst_srcs` | distinct sources targeting the destination | distributed DDoS |
| `ctx_pair_flows` | flows between the source → destination pair | brute force |
| `ctx_pair_dports` | distinct ports of the pair | scan of one host |

Five more features target stealthy attacks, which make no volume:

| Feature | What it measures | Targeted attack |
|---|---|---|
| `ctx_pair_flows_60m` | flows of the pair over 1 h | persistence |
| `ctx_pair_minutes_60m` | minutes in which the pair is active, over 1 h | persistence |
| `ctx_pair_regularity_60m` | 1 / (1 + coefficient of variation of the gaps between active minutes) | bot beacon |
| `ctx_new_pair` | first connection from the source to this destination | compromised host |
| `ctx_src_new_dsts_60m` | destinations contacted for the first time by the source, over 1 h | compromised host |

The 2017 Ares bot contacts its server every 1 to 2 minutes for more than 2 hours, with about 4
connections per active minute, against a median of 17 for normal pairs. As the CIC-IDS2017
timestamps are to the minute, regularity is measured between active minutes. The novelty features
are only computed after 1 h of history (0 before): otherwise the whole start of a capture would
look new.

The IPs themselves are never given to the model: they are specific to the dataset's network.

**Transformation**: signed log (`sign(x)·log(1+|x|)`, because the distributions have very heavy
tails), then standardization learned on the benign training traffic, then clipping at ±10.

## 5. The ZeroDay-AI model (`src/zeroday_ai/detector/model.py`)

| Component | Trained on | Role | In the final model |
|---|---|---|---|
| Autoencoder (87 → 128 → 64 → 16 → 64 → 128 → 87) | benign only | reconstruction error = deviation from normal | yes |
| Behavior autoencoder (19 → 128 → 64 → 16 → 64 → 128 → 19) | benign only, context features only | deviation from normal behavior | yes |
| Gradient boosting (HistGradientBoosting, balanced classes) | benign + known attacks | probability of attack | yes |
| Deep SAD ([Ruff et al., ICLR 2020](https://arxiv.org/abs/1906.02694)) | benign + known attacks | distance to the center of a hypersphere | evaluated, not kept |

**Why a second autoencoder**: in the main autoencoder, a deviation on a few context features is
drowned in the reconstruction error of the 68 per-flow features. The Ares bot is the example: its
persistence features are clearly anomalous, but its connections, taken one by one, are ordinary.
With an autoencoder dedicated to behavior, Bot goes from 8% to 27% zero-day detection; with only
the 14 original context features, it is capped at 21%.

Known attacks are limited to 20,000 examples per type, so that DoS Hulk does not crush the rare
attacks.

**Calibration and fusion**: each raw score is converted into a *surprise* =
`-log10(share of benign flows at least as anomalous)`, computed on half A of the benign validation
traffic. The surprises of the components are **added** (Fisher's method), which adds up weak signals
that agree. A max fusion was also tested.

**Threshold**: 99% quantile of the fused score on half B of the benign validation traffic, i.e. a
target false positive rate of 1%. No information about the attacks is used to set it.

## 6. Evaluation protocol

**Split**: benign traffic is randomly split into 60% training, 20% validation and 20% test. Attacks
are split the same way, and only their "training" part can serve as known examples.

**Leave-one-family-out (`src/zeroday_ai/detector/lofo.py`)**: for each of the 8 families F,

1. the model is trained on benign traffic and the **7 other families**, without any example of F;
2. the threshold is set on benign traffic;
3. we measure the share of F's flows detected (detection rate), the false positive rate on the
   benign test traffic and the ROC-AUC.

This simulates a never-seen attack. We report the **mean per family**, where each family counts
equally, and the **total weighted by number of flows**, dominated by DoS, DDoS and PortScan.

**Variability (`zeroday-ai lofo --seeds 42 1 2 3 4`)**: the leave-one-family-out is repeated with
several seeds. Each seed redoes the 60/20/20 split of benign traffic and attacks, the sample of
known attacks, the initialization of the networks and the trees of the gradient boosting. We report
the mean and standard deviation over the seeds, and the gaps between variants are compared seed by
seed (same split for both variants). Seed 42 gives back exactly the default split.

**One day held out (`src/zeroday_ai/detector/days.py`)**: for each of the 5 days of CIC-IDS2017,
the model is trained on the benign traffic (80% training, 20% validation) and the attacks of the 4
other days, then tested on the whole held-out day. As the attack families are specific to one day,
the tested attacks are all unknown. False alerts are also given excluding benign traffic whose
source contacts at least 100 distinct ports within a minute (`ctx_src_dports_1m` ≥ 100), to set
aside the port scans wrongly labeled BENIGN.

**Adaptive threshold (`src/zeroday_ai/detector/adaptive.py`)**: evaluated in the split by day. The
tested day (benign traffic and attacks mixed, in time order, to the minute) is replayed minute by
minute; the threshold of minute t is computed on the connections of minutes [t − 180, t[. We look
for the threshold x such that the mean, over the minutes of the window, of the share of connections
above x, ignoring the quarter of minutes where it is highest, equals the same statistic computed on
the reference (half B of the benign validation traffic, cut in time order into groups the size of a
minute of the window) at the original threshold. Solved by bisection. The rise of the threshold is
limited to 2 score units per hour, except for the first computed threshold. Before 30 minutes of
history, the original threshold applies. The settings were chosen among about ten configurations on
the same days (selection bias, section 7).

**Final model (`src/zeroday_ai/detector/train.py`)**: trained with all the families. Its evaluation
on the test set measures the detection of **known attacks** (never-seen flows, but of known
families), not zero-day detection.

**Cross-network test (`src/zeroday_ai/detector/cross_dataset.py`)**: per-flow feature model trained
on CIC-IDS2017 with all the families, then tested on CSE-CIC-IDS2018. Three scenarios, from the
strictest to the most realistic: no adaptation; threshold recalibrated on 2018 benign traffic;
autoencoder retrained on 2018 benign traffic. None uses any labeled 2018 attack. The 2018 benign
traffic is split into three disjoint batches of one million flows (autoencoder training,
recalibration, test). With `--with-ips` and `--context`, the test covers the day of 20/02/2018 and
the model with context; `--exclude DDoS` also removes DDoS from training, for a test that is both
zero-day and cross-network.

**Raw captures (pcap)**: `src/zeroday_ai/pcap/flows.py` recomputes the flows of a pcap with the
CICFlowMeter-V3 definitions, bugs included (see [docs/demo.md](demo.md)). It was used to test HOIC
with context from the raw CSE-CIC-IDS2018 captures; the attack flows are identified there by the IPs
of the attacking hosts. `zeroday-ai train --exclude DDoS` produces the model without DDoS used for
this test.

**Test on real botnets** (`src/zeroday_ai/detector/ctu13.py`): for each of the 13 CTU-13 scenarios,
window of the first 3 hours of the full capture (the whole capture if it is shorter), flows
recomputed by the pcap extractor. The `.bz2` captures are read without decompression on disk; a
capture cut in the middle of a packet is read up to the last complete packet (scenario 8). Labels
from the README of each scenario: connections of the infected hosts (botnet, 1 to 10 hosts), of the
6 verified normal hosts (normal), the rest (background, unlabeled). Model trained without any bot
(`zeroday-ai train --no-ports --exclude Bot`). The non-botnet traffic is split into three disjoint
batches (autoencoder adaptation, recalibration, test), as for 2018; the network's DNS server is part
of it, as in traffic recorded in real conditions. In addition to the per-connection metrics, each
local host (at least 100 connections sent) is ranked by the share of its connections in alert: this
is the order in which an analyst would examine them. Two more adaptation scenarios use the adaptive
threshold, recomputed on all the traffic of the window in time order: the 2017 model as is
(reference: 2017 benign validation traffic), and adapted autoencoders (reference: half B of the local
recalibration batch). Detection and false alerts are also measured there after the 30 minutes of
warm-up.

**Baselines**: an Isolation Forest and an autoencoder alone, trained on benign traffic and on the
per-flow features (`CSV/MachineLearningCVE`). As they see no attack, all attacks are zero-days for
them.

## 7. Known biases and limits

- **Selection on the test**: the chosen fusion (AE + behavior + GBM, sum) and the persistence
  features were chosen by looking at the leave-one-family-out results, Bot in particular, which
  makes these figures slightly optimistic.
- **Random split**: the benign training and test traffic come from the same days. The split by day
  (section 6) shows that the fixed threshold drifts on a never-seen day: 2 to 5% false alerts
  instead of 1% (1.0 to 1.9% with the adaptive threshold, whose settings were chosen on these same
  days).
- **Labeling errors**: part of the CIC-IDS2017 benign traffic is actually a port scan (15% of
  Thursday's benign traffic, 8% of Friday's). In the random split, this traffic also ends up in the
  benign training traffic, which teaches the model that a scan can be normal; PortScan is still
  detected at 100%.
- **Full windows**: the context features count the whole minute, including the flows that follow.
  In real time, one would have to wait for the end of the window, i.e. up to one minute of delay.
- **Tiny families**: Infiltration (36 flows) and Heartbleed (11 flows) give unreliable percentages.
- **Variability from one training to another**: measured over 5 seeds for the final model (89.0%
  ± 1.2 mean per family; Bot 24% ± 9). The other variants have a single run: only gaps of more than
  2 to 5 points should be interpreted.
- **Change of network**: the test on CSE-CIC-IDS2018 shows that the model must at least relearn the
  normal traffic of the new network, or at least recalibrate its threshold. The model with context
  could only be tested on one day and one attack of 2018 (the only one with IPs), and on a 3 h
  window of each of the 13 CTU-13 scenarios, where it is always the same host (147.32.84.165) that
  is infected first. Adaptation assumes reference traffic without infection.
- **Conflicts in the data**: a few hundred attack flows have exactly the same features as a benign
  flow. No model can tell them apart.
