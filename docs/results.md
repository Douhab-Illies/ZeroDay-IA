# Results

All figures come from `make all`. The detailed files are in `results/` (JSON, logs, figures) and the
key figures in [`figures/`](figures/). The alert threshold targets **1% false positives**, set on
benign traffic only. The rate measured on the benign test traffic stays between 0.97% and 1.03% in
all configurations.

## Summary

| Question | Answer | Section |
|---|---|---|
| Does it detect a never-seen attack family, on the network it learned on? | Yes: 99.7% of the flows, 89.4% on average per family. Bot, the hardest, goes from 6% to 27% thanks to the behavior component. | 1 |
| Are these figures stable? | Over 5 different splits and trainings: 89.0% ± 1.2 on average per family. Bot varies a lot (24% ± 9), but the behavior component improves it every time. | 1b |
| And on a whole never-seen day? | The day's families are still detected, but a fixed threshold gives 2 to 5% false alerts instead of 1%. An adaptive threshold, recomputed every minute without labels, brings them back to 1.4% on average without losing any attack. | 1c |
| What do the context and the ports bring? | The context is decisive (PortScan, BruteForce). The ports mostly helped through shortcuts specific to the dataset: the final model does without them. | 2 |
| Does it work on another network (CSE-CIC-IDS2018)? | Not as is (36 to 61% false alerts). After relearning the local normal traffic: 66% detection, 88% excluding HOIC and Infiltration. | 6 |
| Does the context help on another network? | Yes: on a never-seen DDoS, 88% without context, 100% with. But only one attack, a noisy one, could be tested. | 6b |
| Does it detect real never-seen botnets (CTU-13, 13 scenarios)? | Partly, once adapted to the network: median detection 9.6% of the connections (27% weighted), from 0 to 92% depending on the botnet, for less than 0.6% false alerts. Better than v1.2 in 11 scenarios out of 13. Provided the normal traffic is learned before the infection. | 6d |
| And HOIC, the failure of the model without context? | Flows recomputed from the raw captures: detected at 100% with context, even at 0.1% false positives, by a model that has never seen a DDoS (against 0% without context). | 6c |

## 1. Zero-day detection of the final model

Chosen configuration: context yes, ports no, sum fusion of three components: the autoencoder, the
behavior autoencoder and the gradient boosting.
For each family, the model is trained **without any example of that family**.

![Zero-day detection](figures/zeroday_ai_lofo.png)

| Never-seen family | Type | Flows | Detected | ROC-AUC |
|---|---|---|---|---|
| DoS | Hulk | 178,179 | 100% | |
| | GoldenEye | 10,282 | 100% | |
| | slowloris | 5,685 | 100% | |
| | Slowhttptest | 5,263 | 100% | 1.0000 |
| DDoS | LOIC | 128,023 | 100% | 1.0000 |
| PortScan | — | 119,922 | 100% | 0.9999 |
| BruteForce | FTP-Patator | 6,878 | 100% | |
| | SSH-Patator | 5,098 | 100% | 1.0000 |
| WebAttack | Brute Force | 1,507 | 100% | |
| | XSS | 652 | 100% | |
| | SQL Injection | 21 | 100% | 1.0000 |
| Infiltration | — | 36 | 88.9% | 0.9925 |
| Heartbleed | — | 11 | 100% | 0.9985 |
| **Bot** | Ares | 1,954 | **26.5%** | 0.9731 |
| **Mean per family** | | | **89.4%** | |
| **Weighted total** | | 463,511 | **99.7%** | |

### Stealthy attacks: persistence features and behavior autoencoder

Bot (the Ares bot) was at 6.3%. Its connections are ordinary one by one; what gives it away is
persistence: each infected host contacts its server every 1 to 2 minutes for more than 2 hours, with
few connections each time. Two changes, measured separately on the Bot fold:

| Never-seen Bot (1% false positives) | Detected | ROC-AUC |
|---|---|---|
| Previous model (AE + GBM) | 6.3% | 0.897 |
| + persistence and novelty features, in the main autoencoder | 8.4% | 0.923 |
| + behavior autoencoder, with the 14 original context features | 20.7% | 0.960 |
| **+ behavior autoencoder, with the 19 features (final)** | **26.5%** | **0.973** |

The new features alone help little: in an autoencoder that reconstructs 87 features, the deviation
on 5 of them is drowned. Isolated in a dedicated autoencoder, they carry their full weight. The two
changes complement each other. No other family loses detection, and Heartbleed, Infiltration and
WebAttack gain ROC-AUC.

Bot remains the weak spot: 73% of its flows stay below the threshold. Part of its connections (first
minutes, isolated connections) do not have a persistence signature yet.

## 1b. Variability: 5 seeds

A neural network and a random split give results that vary from one run to another. The evaluation
of section 1 was repeated with 5 seeds (`zeroday-ai lofo --no-ports --seeds 42 1 2 3 4`): each time,
a **new 60/20/20 split** of benign traffic and attacks, **and a new training** of all the components.

| Never-seen family | ZeroDay-AI (mean ± standard deviation) | AE + GBM, without behavior |
|---|---|---|
| DoS, DDoS, PortScan, BruteForce, WebAttack, Heartbleed | 100% ± 0 | 100% ± 0 |
| Infiltration (36 flows) | 88.3% ± 2.3 | 90.6% ± 1.5 |
| **Bot** | **24.0% ± 8.6** | 9.7% ± 5.2 |
| **Mean per family** | **89.0% ± 1.2** | 87.5% ± 0.8 |
| Weighted total | 99.7% ± 0.0 | 99.6% ± 0.0 |
| False positives on the benign test traffic | 1.01% ± 0.01 | 1.00% ± 0.02 |

- **The six easy families are stable**: 100% for every seed.
- **Bot varies a lot**: from 10% to 33% depending on the seed (26.5% with the seed of section 1).
  The figure to remember is therefore "about 25%, between 10 and 35%".
- **The behavior component improves Bot for every seed**, by 8 to 18 points depending on the seed
  (paired comparison, same split). The mean gain per family (+1.5 points) is also positive for the
  5 seeds, from +0.7 to +2.3 points.
- **Infiltration** has only 36 flows: one more or one fewer detected flow makes 2.8 points.

## 1c. A whole day held out

In the random split, the benign test traffic comes from the same hours as the training traffic.
Stricter test (`zeroday-ai days`): for each day of CIC-IDS2017, the model is trained on the **4 other
days** only (benign traffic and attacks), then tested on the held-out day. As each attack family
appears on a single day, the tested attacks all belong to never-seen families.

**Detection of the attacks of the never-seen day** (final model):

| Held-out day | Tested families | Detected |
|---|---|---|
| Tuesday | BruteForce | 100% |
| Wednesday | DoS, Heartbleed | 100%, 100% |
| Thursday | WebAttack, Infiltration | 100%, 91.7% |
| Friday | DDoS, PortScan, **Bot** | 100%, 100%, **46.8%** (24% without behavior) |

**False alerts on the never-seen day**, for a threshold set at 1% on the other days:

| Held-out day | Raw | Excluding benign traffic that looks like a scan | Share of benign excluded |
|---|---|---|---|
| Monday (no attack) | 2.8% | 2.2% | 0.7% |
| Tuesday | 5.0% | 4.8% | 0.4% |
| Wednesday | 4.4% | 2.1% | 2.4% |
| Thursday | 17.3% | 2.8% | 15.0% |
| Friday | 9.6% | 2.0% | 7.8% |

**Labeling errors in CIC-IDS2017.** On Thursday, 86% of the "false alerts" come from hosts that
contact more than 100 different ports within a minute (1,000 in median, 51 µs connections): it is a
port scan, labeled BENIGN. This traffic makes up 15% of Thursday's benign traffic and 8% of Friday's,
against 0.09% of the unflagged benign traffic. The labeling errors of CIC-IDS2017 are known (Engelen
et al., 2021). The second column excludes this traffic (`ctx_src_dports_1m` ≥ 100).

**What it shows**

- **Never-seen families are still detected** when the whole day is new.
- **The threshold does not transfer from one day to another**: even excluding the labeling errors,
  it gives 2 to 5% false alerts instead of 1%. The autoencoder alone holds better (1 to 2%, except
  Tuesday at 5.2%); it is mostly the behavior autoencoder that drifts, because the activity of the
  hosts changes from one day to another. Tuesday shows no visible labeling error: it is a day unlike
  the others.
- **Bot at 46.8% is partly an effect of this drift**: on Friday, the threshold lets through 2 to 10%
  of alerts on benign traffic, which also helps catch the bot. This figure does not replace the
  24% ± 9 of section 1b.
- **Practical consequence**: in production, the threshold must follow recent traffic. This is what
  the adaptive threshold below does.

### Adaptive threshold

`src/zeroday_ai/detector/adaptive.py` recomputes the threshold **every minute**, from the connections
of the **previous 3 hours** only (usable in real time), **without any label**:

1. for each minute of the window, compute the share of connections above a candidate threshold;
2. ignore the quarter of minutes where this share is highest: an attack that occupies less than a
   quarter of the window carries no weight;
3. choose the threshold so that the mean of the remaining minutes is the same as on the reference
   traffic at the original threshold (same group sizes, to compare rates that are equally noisy);
4. the rise of the threshold is limited to 2 score units per hour; decreases are free.

During the first 30 minutes, for lack of history, the threshold stays the original one. The first
threshold computed afterwards is not limited: the initial gap (another day, another network) is not
a drift to slow down.

| Held-out day (target 1%) | Fixed threshold | **Adaptive threshold** |
|---|---|---|
| Monday | 2.18% | **1.24%** |
| Tuesday | 4.83% | **1.38%** |
| Wednesday | 2.14% | **1.41%** |
| Thursday | 2.80% | **1.89%** |
| Friday | 1.99% | **1.00%** |
| **Mean** | 2.79% | **1.38%** |

False alerts excluding benign traffic that looks like a scan. On the full benign traffic, the
adaptive threshold keeps flagging these mislabeled scans (16.5% on Thursday, 8.7% on Friday), which
is the intended behavior.

**Detection**: identical to the fixed threshold for all families (BruteForce, DoS, Heartbleed,
WebAttack, DDoS, PortScan 100%; Infiltration 91.7%), except Bot: 38.9% instead of 46.8%. This is the
price of a stricter threshold. At the same false alert rate, the best possible fixed threshold (set
with the day's labels) would only detect 20.4% of the bot: the adaptive threshold does better,
without labels.

**Why these safeguards** (same scores, other rules):

| Variant | False alerts (mean) | Effect on the attacks |
|---|---|---|
| Plain sliding quantile (99% of the last 3 hours) | 0.8% | the attack raises the threshold: DoS 6.6%, DDoS 10.1%, PortScan 33.7%, BruteForce 42.7% |
| Busy minutes ignored, no rise limit | 1.3% | BruteForce 75%: in the morning, the one-hour FTP attack dominates a still short window and raises the threshold |
| **Busy minutes ignored + limited rise (chosen)** | **1.4%** | no loss, except Bot (above) |

Limits: the settings (3 hours, a quarter of the minutes, 2 per hour) were chosen on these same 5
days, among about ten configurations, and a long and gradual attack could still raise the threshold
little by little.

## 2. Contribution of each idea

Best fusion for each feature variant, all evaluated on the same flows (AE + GBM without context;
AE + behavior + GBM with context):

| Never-seen family | No context, no ports | Ports only | Context + ports | **Context, no ports (final)** |
|---|---|---|---|---|
| DoS | 90.7% | 94.8% | 100% | **100%** |
| DDoS | 67.2% | 98.5% | 100% | **100%** |
| PortScan | 48.0% | 9.7% | 100% | **100%** |
| Bot | 1.3% | 15.5% | 13.1% | **26.5%** |
| BruteForce | 43.2% | 82.7% | 100% | **100%** |
| WebAttack | 91.6% | 96.4% | 100% | **100%** |
| Infiltration | 83.3% | 97.2% | 94.4% | **88.9%** |
| Heartbleed | 100% | 100% | 100% | **100%** |
| **Mean per family** | 65.7% | 74.3% | 88.4% | **89.4%** |
| **Weighted total** | 71.6% | 73.2% | 99.6% | **99.7%** |

**Variability**: the two variants without context use none of the features added in 1.3.0, and yet
their results moved by 2 to 5 points of mean per family between two runs (per family, up to 20
points on PortScan or DDoS). Without context, the model is unstable on the families it detects
poorly. A gap of a few points between two variants is therefore not significant; the gains of the
context (+24 points) and of the behavior component on Bot (+20 points) are.

### Effect of the context

It is the decisive factor: the mean per family goes from 66% to 89%. PortScan goes from 48% to 100%,
because a scanning source contacts in median 996 distinct ports per minute, against 4 for normal
traffic. BruteForce goes from 43% to 100%.

### Effect of the ports

Without context, the port categories gain about 9 points. With context, they bring nothing more
(88.4% with, 89.4% without): they help Infiltration (2 flows out of 36) but cost half of the Bot
detection. A dedicated test showed that they partly act as shortcuts specific to the dataset.
With gradient boosting alone, without context:

| Never-seen family | With ports | Without ports |
|---|---|---|
| WebAttack | 95.8% | 90.8% |
| DoS | 94.8% | 67.8% |
| Bot | 31.9% | 2.2% |
| False positives on benign web traffic | 4.5% | 2.2% |

So the detection of WebAttacks is really learned, but that of Bots depends on the targeted port. The
final model does without them, which should generalize better to another network.

## 3. Choice of the fusion

Final configuration (context, no ports), mean per family:

| AE alone | Behavior alone | GBM alone | AE+GBM sum | AE+DeepSAD sum | All max | All sum | **AE+Beh.+GBM sum** |
|---|---|---|---|---|---|---|---|
| 78.7% | 75.6% | 79.0% | 87.2% | 85.7% | 86.7% | 86.9% | **89.4%** |

("All" = AE, Deep SAD and GBM; Deep SAD alone: 65.8%; AE+GBM max: 86.8%.)

- **The components complement each other.** The autoencoder alone misses most WebAttacks (42%),
  which look like normal web traffic. The GBM alone misses half of Infiltration. The behavior
  autoencoder alone finds Bot best (29%), but misses Heartbleed (9%), which only shows in the content
  of the flows. Together, they cover everything.
- **The sum beats the max.** With the max, each component must hold about 0.3% false positives,
  which costs the autoencoders a lot.
- **Deep SAD adds nothing** once the GBM is there, and it was removed from the final fusion.

## 4. Known attacks (final model)

Model trained with all the families and tested on never-seen flows of these families:

| | Predicted normal | Predicted alert |
|---|---|---|
| **Actual benign** | 446,975 | 4,507 (1.0%) |
| **Actual attack** | 1 | 92,876 (100%) |

Alert precision: 95.4%. ROC-AUC: 1.0000.

![Confusion matrix](figures/zeroday_ai_confusion.png)

## 5. Baselines (per-flow features, benign only)

| Model | ROC-AUC | Detection at 1% FP | Alert precision |
|---|---|---|---|
| Isolation Forest | 0.903 | 1.2% | 53.9% |
| Autoencoder | 0.977 | 56.3% | 98.3% |
| **ZeroDay-AI** (zero-day, weighted total) | — | **99.7%** | — |

The baselines see no attack in training. Their detection is therefore directly comparable to the
zero-day total of ZeroDay-AI, even though they use the other version of the dataset
(MachineLearningCVE, without context).

## 6. Test on another network: CSE-CIC-IDS2018

The model is trained on CIC-IDS2017 and tested on [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html),
captured one year later on another network (AWS infrastructure, other hosts), i.e. 3.7 million
benign flows and 1.35 million attacks after cleaning.

**Limit**: this 2018 version (one CSV per attack type) has neither IPs nor timestamps. The context
features therefore cannot be computed, and this first test covers **the per-flow feature model**
(autoencoder and gradient boosting, without context). The final model, with context, is tested in
[section 6b](#6b-the-model-with-context-on-the-day-of-20022018) on the only 2018 day that keeps the
IPs.

Three scenarios, none using any labeled 2018 attack:

| Scenario | What comes from 2018 | False positives | Detection (with / without ports) |
|---|---|---|---|
| No adaptation | nothing | **36 to 61%** ⚠ | unusable |
| Recalibrated threshold | threshold set on 2018 benign traffic | 1% | 34% / 25% |
| **Adapted AE** | threshold + autoencoder retrained on 2018 benign traffic | 1% | **71% / 66%** |

![Cross-network test](figures/cross_dataset_no_ports.png)

### What this test shows

- **The 2017 model does not transfer as is.** The normal 2018 traffic does not look like the 2017
  traffic: the autoencoder finds 51 to 66% of it anomalous. The 99.6% measured on 2017 is specific
  to that network.
- **Recalibrating the threshold is not enough.** The false positive rate goes back to 1%, but the
  2017 autoencoder no longer tells the attacks apart (less than 1% detection).
- **Retraining the autoencoder on the normal traffic of the new network works.** This is realistic:
  recording a few days of traffic, without labeling anything, is enough. The 2017 gradient boosting,
  for its part, transfers correctly on several families.

### Details, "adapted AE" scenario (AE + GBM, sum, 1% false positives)

| Family | Type | Flows | Without ports | With ports | ROC-AUC (without ports) |
|---|---|---|---|---|---|
| DDoS | LOIC-HTTP | 575,012 | 91.7% | 93.9% | |
| | **HOIC** (tool absent from 2017) | 198,861 | **0%** | **0%** | |
| | LOIC-UDP (absent from 2017) | 1,730 | 100% | 100% | 0.943 |
| DoS | Hulk | 145,199 | 92.4% | 91.6% | |
| | GoldenEye | 41,392 | 95.7% | 85.8% | |
| | slowloris | 9,711 | 99.5% | 100% | 0.996 |
| Bot | — | 144,535 | 58.0% | 95.8% | 0.987 |
| BruteForce | SSH-Patator | 94,048 | 100% | 100% | 0.998 |
| WebAttack | Brute Force, XSS, SQL Injection | 865 | 34.7% | 37.0% | 0.832 |
| Infiltration | — | 140,610 | **2.0%** | **7.8%** | **0.527** |
| **Mean per family** | | | **59.4%** | **66.9%** | |
| **Total** | | 1,351,963 | **66.1%** | **71.3%** | |
| **Total without HOIC or Infiltration** | | | **88.0%** | **94.1%** | |

- **HOIC (0%) is a real zero-day failure.** This DDoS tool does not exist in 2017, and its flows,
  taken one by one, look like normal HTTP requests. The context features (volume toward the same
  target) would be exactly what is needed, but the HOIC day (21/02) has no IPs, even in the official
  version.
- **Infiltration (ROC-AUC 0.53, i.e. chance)**: in CSE-CIC-IDS2018, these flows are labeled from the
  IP of the infected host over the attack period. Most of them are normal traffic of that host, and
  no model can tell them apart. This is a known labeling flaw of the dataset.
- **Ports**: between these two datasets, the port categories help (Bot goes from 58% to 96%),
  because the bot uses the same port in both CIC labs. This does not prove that this shortcut would
  hold on a real network.

### Flaws of CSE-CIC-IDS2018 encountered

- **FTP-BruteForce and DoS-SlowHTTPTest are unusable**: 193,360 and 139,890 flows, but only 54 and 55
  unique flows after removing duplicates. These attacks failed during the capture (the server refused
  the connections), as shown by Engelen et al. (2021). They are excluded from the totals (fewer than
  100 flows).
- 2.4 million flows are present in several files, mostly benign traffic shared between the attack
  files. They are deduplicated.

## 6b. The model with context, on the day of 20/02/2018

In the official version of CSE-CIC-IDS2018 ("Processed Traffic Data for ML Algorithms", one CSV per
day), **only Tuesday 20/02/2018 keeps the IPs**; the others only have the timestamp. This day
therefore allows computing the same context features as in 2017
(`zeroday-ai preprocess --cic2018 --context`). It contains 7.29 million benign flows and one attack:
**DDoS LOIC-HTTP** (576,168 flows), launched by 10 hosts against a web server.

To make it a real zero-day, the model is trained on 2017 **without any DDoS example**
(`--exclude DDoS`). LOIC-HTTP is therefore both a never-seen family and a never-seen network.
Configuration of the final model: AE + GBM, sum, no ports.

| Scenario (1% false positives) | Without context | **With context** |
|---|---|---|
| No adaptation | 24% false positives ⚠ | 79% false positives ⚠ |
| Threshold recalibrated on 2018 benign traffic | 50.2% (AUC 0.942) | **99.9%** (AUC 1.000) |
| Autoencoders retrained on 2018 benign traffic | 88.4% (AUC 0.982) | **100.0%** (AUC 1.000) |

With context, the fusion is that of the final model (AE + behavior + GBM). The behavior autoencoder
alone, recalibrated, already detects 99.9% of LOIC-HTTP.

With DDoS in the 2017 training, the same 99.9% / 100% is obtained with context, against
68.0% / 93.1% without.

![Model with context, LOIC-HTTP as a zero-day on 2018](figures/cross_dataset_feb20_context_zeroday.png)

**What it shows**

- **The context is what transfers best from one network to another.** The gradient boosting with
  context, which has never seen a DDoS, detects 99.9% of LOIC-HTTP after a simple recalibration of
  the threshold. It learned from the 2017 DoS attacks that an abnormal volume toward the same target
  is suspicious, and this rule still holds on another network. The per-flow features depend more on
  the network.
- **Yet the attack does not have the same shape as in 2017.** In 2017, the DDoS came from a single
  address (6,435 flows per minute and per source, in median). In 2018, it is spread over 10 hosts
  (924 flows per minute and per source), but the victim receives 9,208 flows per minute, against 34
  in median for normal traffic. The per-destination features give it away.
- **Without adaptation, the model remains unusable** (79% false positives): the 2018 network is much
  larger (31,000 source addresses in the day), and the context counts of normal traffic are
  different there. Recalibrating the threshold on local normal traffic is enough to fix this.
- **The 2017 autoencoder alone, recalibrated, detects 0%** (AUC 0.53): all the 2018 traffic looks
  anomalous to it, attack or not. Retrained on 2018 benign traffic, it rises to 100%.

**Limits**: a single attack, and a noisy one. LOIC-HTTP floods a server: this is the most favorable
case for volume features. This result says nothing about stealthy attacks (Bot, Infiltration). HOIC,
whose day has no IPs, is tested from the raw captures (section 6c).

## 6c. HOIC with context, from the raw captures

The HOIC day (21/02/2018) has no IPs in the CSE-CIC-IDS2018 CSVs. But the dataset's raw captures
(pcap) are public: the one of the targeted server (172.31.69.28, 2 GB, 2.17 million flows) was run
through the ZeroDay-AI flow extractor, which reproduces CICFlowMeter (validated at 99.6% or more on
each feature, see [docs/demo.md](demo.md#from-pcap-to-flows-reproducing-cicflowmeter)). The HOIC
flows are identified by the IPs of the 10 attacking hosts.

Threshold set on normal 2018 traffic (1 million benign flows of 20/02, with context):

| Model (context, no ports) | Measured false positives | HOIC detected | ROC-AUC |
|---|---|---|---|
| Final (all the 2017 families) | 1.0% | 100% | 1.000 |
| **Trained without any DDoS** | 1.0% | **100%** | 1.000 |
| Trained without any DDoS, threshold at 0.1% | 0.11% | **100%** | |

For the record, without context (section 6), HOIC was detected at **0%**.

- **The context solves HOIC.** Taken one by one, its connections look like normal web requests. But
  the target receives from 37,000 to 48,000 connections per minute, against a typical value of 63 in
  the normal 2017 traffic.
- **It is a real zero-day detection on a new network**: the model without DDoS has only seen, as
  volumetric attacks, the 2017 DoS attacks (a single source). It knows neither HOIC nor the 2018
  network; only the threshold comes from the normal 2018 traffic.
- **It is the behavior autoencoder that carries the detection** in the model without DDoS: median
  surprise of 5.4 (the maximum possible), against 2.4 for the gradient boosting and 1.2 for the main
  autoencoder. It has never seen an attack: it only knows that no normal host receives 40,000
  connections per minute.
- **Caveat**: the HOIC context is computed on the capture of the targeted server, that of the
  reference benign traffic on the flows of the whole network (official CSV). The counts toward the
  target, which carry the detection, are the same in both cases; the per-source counts may be
  underestimated in the capture.

Same approach on the SSH brute force of 14/02 (capture of the targeted server, 1,761 attack
connections): 99.7% detected at the 2017 threshold.

## 6d. Real botnets: CTU-13

[CTU-13](https://www.stratosphereips.org/datasets-ctu13) (Czech Technical University in Prague, 2011)
is a set of 13 captures of a real university network. In each, one to ten hosts are infected by a
botnet: Neris, Rbot, Virut, DonBot, Sogou, Murlo or NSIS.ay. It is a third network, other botnets
than the 2017 one, and real traffic, not a testbed.

### The 13 scenarios

**Protocol** (`zeroday-ai ctu13 --scenario all`), identical for all scenarios:
- window of the first 3 hours of the full capture (the whole capture if it is shorter), with all the
  network traffic;
- labels from the README of each scenario: infected hosts, 6 verified normal hosts, the rest as
  unlabeled "background";
- model trained on 2017 **without any bot**; autoencoders retrained on the local non-botnet traffic,
  threshold recalibrated on another batch, measurements on a third batch (see scenario 13 below).

| Scenario | Botnet | Infected hosts | Botnet connections | Detected | False alerts (normal hosts) | ROC-AUC | Rank of the 1st infected host | v1.2: detected |
|---|---|---|---|---|---|---|---|---|
| 1 | Neris | 1 | 5,936 | 10.9% | 0.6% | 0.938 | 13th / 158 | 4.1% |
| 2 | Neris | 1 | 21,334 | **51.0%** | 0.5% | 0.922 | **1st** / 169 | 38.5% |
| 3 | Rbot | 1 | 100 | 0% | 0.3% | 0.903 | — | 1.0% |
| 4 | Rbot | 1 | 525 | **84.0%** | 0.2% | 0.980 | — | 17.9% |
| 5 | Virut | 1 | 1,250 | 7.6% | 0.2% | 0.859 | 10th / 43 | 1.0% |
| 6 | DonBot | 1 | 3,171 | 9.6% | 0.1% | 0.947 | 7th / 114 | 0.1% |
| 7 | Sogou | 1 | 59 | 3.4% | 0.3% | 0.923 | — | 8.5% |
| 8 | Murlo | 1 | 502 | 5.0% | 0.2% | 0.836 | 9th / 97 | 2.4% |
| 9 | Neris | 10 | 5,366 | 5.1% | 0.2% | 0.780 | 8th / 151 | 3.0% |
| 10 | Rbot | 10 | 1,259 | **65.5%** | 0.4% | 0.915 | — | 10.5% |
| 11 | Rbot | 3 | 228 | **92.1%** | 0.5% | 0.985 | — | 91.7% |
| 12 | NSIS.ay | 3 | 7,185 | 6.7% | 0.6% | 0.856 | **1st** / 82 | 1.4% |
| 13 | Virut | 1 | 12,928 | 16.8% | 0.5% | 0.932 | 2nd / 90 | 0.8% |
| **All** | | | 59,853 | **median 9.6%, weighted 27.3%** | ≤ 0.6% | mean 0.906 | | median 3.0%, weighted 15.5% |

"—": in the test batch, no infected host sends the 100 connections needed to be ranked (botnet not
very active in the window, or spread over several hosts).

**What the 13 scenarios show**

- **v1.3 detects better than v1.2 in 11 scenarios out of 13**, and the mean ROC-AUC goes from 0.82
  to 0.91, still with less than 0.6% false alerts on the normal hosts.
- **The result depends a lot on the botnet.** Scenarios 4, 10 and 11, where Rbot launches flooding
  attacks (DDoS), are well detected: 65 to 92%. In the others, the bot's traffic is mostly made of
  contacts with its servers, spam, click fraud or peer-to-peer, mixed with ordinary traffic: 5 to 17%
  detection, except scenario 2 (51%).
- **The host ranking is useful but not decisive**: the infected host comes out 1st in two
  scenarios, in the top 10 in four others, 13th out of 158 in scenario 1. The 2nd rank of scenario
  13, tested first, was one of the favorable cases.
- **Scenarios 3 and 7** contain too few botnet connections in the window (100 and 59) to conclude.

### The adaptive threshold on CTU-13

Same protocol, with the adaptive threshold of section 1c, recomputed every minute on all the network
traffic (without labels):
- **adaptive threshold alone**: the 2017 model as is, no local reference traffic; the threshold
  starts from the 2017 one;
- **adapted autoencoders + adaptive threshold**: the threshold starts from the one recalibrated on the
  local traffic.

During the first 30 minutes, for lack of history, the starting threshold applies; the "after 30 min"
measurements cover the rest of the window. Medians over the 13 scenarios (final variant, model
without bot):

| Adaptation | Botnet connections detected | False alerts (normal hosts) |
|---|---|---|
| Threshold recalibrated on the local traffic | 0% | 2.7% |
| **Adaptive threshold alone**, after 30 min | 0% | 2.0% (0 to 5.5%) |
| Adaptive threshold alone, whole window | 5.8% | 25% ⚠ (98% during warm-up) |
| Adapted autoencoders | 9.6% (weighted 27.3%) | 0.3% |
| **Adapted autoencoders + adaptive threshold** | **13.0%** (weighted 27.9%) | 0.4% |

**What it shows**

- **On a new network, the threshold alone is not enough.** After its warm-up, the adaptive threshold
  brings the false alerts from 98% down to 2%, as well as a manual recalibration and without a
  reference capture, but it no longer detects anything: the 2017 model finds all the traffic of this
  network anomalous, and no threshold can separate the botnet from the rest. Normal traffic must be
  relearned.
- **With adapted autoencoders, the adaptive threshold brings a small gain**: the median detection
  goes from 9.6% to 13.0%, better in 8 scenarios, the same in 4, worse in 1 (scenario 13: 15.5%
  instead of 16.8%), for 0.1 point more false alerts. In detection weighted by number of
  connections, the gain is small (27.3% → 27.9%): it mostly concerns the scenarios where the botnet
  is poorly detected.
- **Scenarios 5, 7 and 11 last less than 30 minutes** (30, 21 and 16 min): the adaptive threshold
  never has enough history and stays at its starting value.

### Scenario 13 in detail

In scenario 13, the host 147.32.84.165 is infected by **Virut**. It contacts its command servers
(ports 443 and 65500), sends spam (ports 25 and 587), connects to IRC and sweeps the network.

**Data**: the full capture of scenario 13 (packets truncated to the headers, which is enough for the
extractor), window of the first 3 hours with all the network traffic: 13.6 million packets, 687,507
connections. CTU-13 labels: 12,928 botnet connections, 182,096 from verified normal hosts (including
the DNS server), 492,483 of unlabeled "background".

**Protocol** (`zeroday-ai ctu13`), without any CTU-13 attack label:
- model trained on 2017 **without any bot** (`--exclude Bot`): zero-day in the strict sense;
- the non-botnet traffic is split into three batches: autoencoder retraining, threshold
  recalibration, test;
- false alerts measured on the test batch.

| Model without bot, 1% false positives targeted | No adaptation | Recalibrated threshold | **Adapted autoencoders** |
|---|---|---|---|
| Botnet connections detected | 35% | 0% | **16.8%** |
| False alerts, normal hosts | 98% ⚠ | 2.7% | **0.5%** |
| Alerts on the background traffic | 91% ⚠ | 0.4% | 1.1% |
| ROC-AUC (botnet against normal hosts) | 0.08 | 0.13 | **0.93** |
| Rank of the infected host, among 90 hosts of the network | 81st | 64th | **2nd** |

Detection per service, adapted autoencoders:

| Service | Connections | Detected |
|---|---|---|
| Command channel, port 443 | 2,078 | **84%** |
| Command channel, port 65500 | 634 | 36% |
| IRC | 784 | 6% |
| Spam (SMTP) | 4,684 | 0.4% |
| DNS | 4,086 | 2% |

Comparison of the versions (adapted autoencoders):

| | v1.2 (AE + GBM) | v1.3 final | **v1.3 without bot** |
|---|---|---|---|
| Botnet connections detected | 0.8% | 18.4% | **16.8%** |
| Command channel (port 443) | 0.2% | 85.5% | 83.9% |
| Rank of the infected host | 27th | 2nd | **2nd** |

**What it shows**

- **The behavior component makes the difference**: without it (v1.2), the botnet is invisible
  (0.8%, infected host at rank 27). The adapted behavior autoencoder alone detects 27.6% of the
  botnet connections (ROC-AUC 0.975), for 0.4% false alerts.
- **It is the command channel that is found**, which is the most useful: 84% of the connections to
  port 443. These regular and persistent connections to the same servers are exactly what the
  persistence features target. The bot's spam and DNS, for their part, look like normal traffic.
- **For an analyst, the infected host comes out 2nd out of 90.** The 1st (147.32.87.27) is a
  background host, unlabeled: one cannot say whether it is a false alert or another anomaly.
- **The gradient boosting does not help here** (ROC-AUC 0.26): what it learned from the 2017 attacks
  does not look like Virut. Having seen the 2017 bot hardly helps either (18.4% against 16.8%).
- **As on 2018, nothing works without adaptation**, and a simple recalibration of the threshold is
  not enough: the traffic of a real university network is very heterogeneous, and its "anomalous"
  tail drowns the botnet. The local normal traffic must be relearned.

**Important limit: the adaptation traffic must be clean.** If the infected host is already part of
the traffic on which the autoencoders are retrained (`--contaminated`), its behavior is learned as
normal: detection falls to 0.3% and the infected host to rank 71, although the botnet makes up only
1.9% of the connections. Its command connections, very repetitive, are easy to learn. Capping the
number of connections per host in the adaptation data changes nothing (0.9%) and skews the
calibration. The reference traffic must therefore be recorded before the infection, or an adaptation
method robust to contamination must be found (open question).

Other limits: a 3 h window per scenario, always the same infected host (147.32.84.165, with up to 9
others in scenarios 9 to 12), and "normal" labels that only cover 6 hosts (the background traffic is
not verified).

## 7. What remains hard

- **Bot in 2017 (24% ± 9 over 5 seeds)**: the persistence features and the behavior autoencoder
  raised it from 6% to 27% (ROC-AUC 0.97), but most of its flows stay below the threshold. Leads:
  timestamps to the second (those of CIC-IDS2017 are to the minute) to measure the exact
  periodicity, and a sequence model on the history of each host.
- **Change of day**: even on the training network, a fixed threshold set for 1% false alerts gives
  2 to 5% on a never-seen day. The adaptive threshold brings them back to 1.0 to 1.9% (1.4% on
  average) without losing any attack (section 1c).
- **Stealthy botnets**: on the 13 CTU-13 scenarios, excluding flooding attacks, the bots' traffic
  (command, spam, click fraud, peer-to-peer) is still detected at only 5 to 17% (section 6d).
- **Change of network**: without adaptation, the model is unusable on a new network (2018 and
  CTU-13). The autoencoders must be retrained on the local normal traffic, **recorded before any
  infection**: contaminated reference traffic makes the botnet be learned as normal (section 6d).
  Lead: also adapt the gradient boosting (domain adaptation) and train on several networks at once.
- **Volumetric attacks that are stealthy per flow** (HOIC): solved by the context features (0%
  without, 100% with, sections 6b and 6c).

See also the [known biases](methodology.md#7-known-biases-and-limits).
