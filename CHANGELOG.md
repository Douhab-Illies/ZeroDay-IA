# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [Unreleased]

## [1.8.0] - 2026-12-06

- The whole project is now in English: code, command output, web demo, tests, documentation,
  figures, presentation and report. `docs/methodologie.md` and `docs/resultats.md` become
  `docs/methodology.md` and `docs/results.md`; the report moves to `docs/report/`.
- Renamed outputs and options: suffixes `_sans-FAMILY` -> `_no-FAMILY` (models and results),
  `_20fev` -> `_feb20`, `_contamine` -> `_contaminated`; `CSV/CSE-CIC-IDS2018-officiel/` ->
  `CSV/CSE-CIC-IDS2018-official/`; `zeroday-ai ctu13 --max-fond` -> `--max-local`; demo link
  `?exemple=` -> `?example=`. Existing local files must be renamed the same way.
- `zeroday-ai lofo --replot` redraws the heatmap from the saved JSON, without recomputing.
- Cross-network figures: the scenario name is shown once above each block of variants.
- Repository: citation file (`CITATION.cff`, Zenodo DOIs for the software and the preprint),
  contributing guide, security policy, issue and pull request templates, Dependabot, package build
  check in CI, release tags for every version.

## [1.7.0] - 2026-12-06

- Adaptive threshold tested on the 13 CTU-13 scenarios (two more adaptation scenarios in
  `zeroday-ai ctu13`). On its own, on the 2017 model: 2% false alerts after 30 minutes, like a
  manual recalibration but without a reference capture, and no detection: normal traffic must be
  relearned. With the adapted autoencoders: median detection 13.0% instead of 9.6%, false alerts
  0.4% instead of 0.3%. Measurements after warm-up added.
- Adaptive threshold: the first computed threshold is no longer rise-limited (the initial gap is
  not a drift). Split by day: 1.4% false alerts on average instead of 1.7%, with no loss of
  detection.

## [1.6.0] - 2026-12-06

- Adaptive threshold (`detector/adaptive.py`): recomputed every minute on the previous 3 hours,
  without labels. The quarter of minutes with the most alerts is ignored (a massive attack does not
  raise the threshold) and the rise is limited to 2 per hour (long attack at the start of the
  window). On the split by day: 1.7% false alerts on average instead of 2.8%, no attack lost except
  Bot (38.9% instead of 46.8%, against 20.4% for the best fixed threshold at the same rate). A plain
  sliding quantile gets fooled (DoS 6.6%).
- `zeroday-ai days` compares fixed and adaptive thresholds; `--save-scores` keeps the per-connection
  surprises to study other rules without retraining.
- Demo: "Adaptive threshold" toggle (captures longer than 30 minutes).
- The minute of each connection is kept as metadata (`Minute`, never a feature); the dataset is
  otherwise identical.

## [1.5.0] - 2026-12-06

- Variability measured: `zeroday-ai lofo --seeds 42 1 2 3 4` redoes the split and the training for
  each seed. Final model: 89.0% ± 1.2 mean per family, Bot 24% ± 9; the behavior component improves
  Bot for every seed (+8 to +18 points). Seed configurable in `ZeroDayAI`.
- Split by day: `zeroday-ai days` trains on 4 days and tests on the fifth. The day's families are
  detected (Bot 47%), but with 2 to 5% false alerts instead of 1%: the threshold must be
  recalibrated. Port scans labeled BENIGN found in CIC-IDS2017 (15% of Thursday's benign traffic),
  and false alerts also reported excluding that traffic.
- Full CTU-13: `zeroday-ai ctu13 --scenario all` tests the 13 scenarios (7 botnets) with the
  infected hosts of each README. Median detection 9.6% (weighted 27.3%), from 0 to 92% depending on
  the botnet, false alerts ≤ 0.6%; v1.2: median 3.0%. Ranking of several infected hosts.
- `.bz2` captures read without decompression, connections cached as parquet, captures cut in the
  middle of a packet accepted; a failed scenario no longer stops the others.

## [1.4.0] - 2026-12-05

- Test on a real never-seen botnet: CTU-13, scenario 13 (Virut), with a model trained without any
  bot (`zeroday-ai ctu13`, `make ctu13`). Autoencoders adapted to the network: 16.8% of the botnet's
  connections and 84% of its command channel detected for 0.5% false alerts, infected host ranked
  2nd out of 90 (v1.2: 0.8%, 27th). Adaptation traffic already contaminated by the bot cancels the
  detection (0.3%): documented limit.
- Ranking of the hosts by share of connections in alert (analyst metric).
- Cutting of pcapng captures (`trim_pcap`).

## [1.3.0] - 2026-12-05

- Detection of stealthy attacks: 5 more context features (persistence of a pair over 1 h,
  regularity of its contacts, new destinations) and a second autoencoder dedicated to the behavior
  features, added to the fusion. Zero-day detection of Bot: 6.3% -> 26.5%; mean per family:
  86.9% -> 89.4%; total: 99.6% -> 99.7%. HOIC (raw 2018 captures): 100% even at 0.1% false alerts,
  carried by the behavior autoencoder.
- Demo: new interface, light and sober (theme, typography, rules rather than cards, Lucide icons,
  empty, loading and error states), "possible bot communication" profile.

## [1.2.0] - 2026-12-05

- Web demo (`zeroday-ai demo`, Streamlit): analysis of a pcap file, incidents with a likely attack
  profile, timeline, explanation of each alert, threshold set on normal reference traffic, CSV
  export. Clean interface (no "Deploy" button, no links to external services, no usage
  statistics). Two example captures taken from CSE-CIC-IDS2018
  (`zeroday-ai demo --download-examples`, remote zip read with HTTP Range requests).
- Flow extraction from a pcap with the CICFlowMeter-V3 features, bugs included (flags of the first
  packet only and permuted columns, first packet counted twice, TCP window of the last backward
  packet...), validated at 99.6% or more on each feature against the official 2018 flows
  (`zeroday-ai flows`).
- HOIC tested with context from the raw captures: 100% detection by a model trained without DDoS
  (0% without context). `zeroday-ai train --exclude FAMILY`.
- The model saves the surprises of the reference benign traffic: threshold adjustable to other
  false alert rates (`threshold_for(..., target_fpr=)`, `expected_fpr`).

## [1.1.0] - 2026-12-05

- Cross-network test on CSE-CIC-IDS2018: model trained on CIC-IDS2017, tested on 2018 without any
  labeled 2018 attack, with three scenarios (no adaptation, recalibrated threshold, autoencoder
  retrained on normal 2018 traffic).
- Loading of CSE-CIC-IDS2018 in the 2017 format: version by attack type
  (`zeroday-ai preprocess --cic2018`) and day of 20/02/2018 with IPs, for the context features
  (`--cic2018 --context`).
- `zeroday-ai cross-dataset`: options `--with-ips`, `--context`, `--exclude FAMILY` (test both
  zero-day and cross-network) and `--replot`.
- Documentation: sections 6 and 6b of `docs/results.md`, summary of the results in the README.

## [1.0.0] - 2026-12-05

- ZeroDay-AI: autoencoder and gradient boosting, surprise calibration, sum fusion, threshold at
  1% false positives.
- Context features over 1 and 5 minute windows.
- Leave-one-family-out evaluation on CIC-IDS2017, Isolation Forest and autoencoder baselines.
- Installable package, `zeroday-ai` command, tests, continuous integration, MIT license.

[Unreleased]: https://github.com/Douhab-Illies/ZeroDay-IA/compare/v1.8.0...HEAD
[1.8.0]: https://github.com/Douhab-Illies/ZeroDay-IA/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/Douhab-Illies/ZeroDay-IA/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/Douhab-Illies/ZeroDay-IA/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/Douhab-Illies/ZeroDay-IA/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/Douhab-Illies/ZeroDay-IA/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/Douhab-Illies/ZeroDay-IA/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Douhab-Illies/ZeroDay-IA/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Douhab-Illies/ZeroDay-IA/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Douhab-Illies/ZeroDay-IA/releases/tag/v1.0.0
