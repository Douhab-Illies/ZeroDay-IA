"""Cross-network test: ZeroDay-AI trained on CIC-IDS2017, tested on CSE-CIC-IDS2018.

The two datasets come from different networks (hosts, period, AWS infrastructure for 2018).

Two 2018 test sets:
  - by default, the version by attack type (14 types, no IPs): per-flow features only;
  - --with-ips: the day of 20/02/2018 of the official version, the only one with IPs. It allows
    testing the model with context features (--context) on DDoS LOIC-HTTP.
--exclude FAMILY removes a family from the 2017 training: the attack becomes a zero-day, tested
on another network as well (for example --exclude DDoS with --with-ips).

Three scenarios, from the strictest to the most realistic:
  - "no adaptation": model and threshold learned entirely on 2017;
  - "recalibrated threshold": same model, but calibration and threshold redone on BENIGN 2018 traffic;
  - "adapted AE": in addition, the autoencoder is retrained on benign 2018 traffic.
                  Gradient boosting, which needs labeled attacks, stays the 2017 one.
No scenario uses any labeled 2018 attack: only normal traffic of the new network, which can be
recorded without knowing anything about the attacks.

Usage: zeroday-ai cross-dataset [--no-ports] [--with-ips [--context]] [--exclude DDoS]
"""
import argparse
import json
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from zeroday_ai.common import PROCESSED_2018, PROCESSED_2018_CTX, RESULTS, SEED
from zeroday_ai.detector.data import FAMILIES, add_port_features, balanced_attack_index, load_dataset, variant_tag
from zeroday_ai.detector.model import ZeroDayAI

VARIANTS = {
    "AE": (["autoencoder"], "max"),
    "GBM": (["gbm"], "max"),
    "AE+GBM sum": (["autoencoder", "gbm"], "sum"),
}
SCENARIOS = ("no adaptation", "recalibrated threshold", "adapted AE")
MIN_FLOWS = 100  # below this, a detection rate is meaningless (failed 2018 attacks)
MAX_USABLE_FPR = 0.05  # above this, detections mean nothing: the column is grayed out


def load_2018(features, max_benign, with_ips=False, seed=SEED):
    path = PROCESSED_2018_CTX if with_ips else PROCESSED_2018
    if not path.exists():
        raise SystemExit("No 2018 data: run "
                         f"`zeroday-ai preprocess --cic2018{' --context' * with_ips}` first.")
    df = add_port_features(pd.read_parquet(path))
    missing = [f for f in features if f not in df.columns]
    if missing:
        raise SystemExit(f"Features missing from 2018: {missing}")
    rng = np.random.default_rng(seed)
    benign = np.flatnonzero((df.Label == "BENIGN").to_numpy())
    # Three disjoint benign batches: training of the adapted AE, recalibration, test
    benign = rng.permutation(benign)[: 3 * max_benign]
    train_b, recal, test_b = np.array_split(benign, 3)
    attacks = np.flatnonzero((df.Label != "BENIGN").to_numpy())
    X = df[features].to_numpy(np.float32)
    meta = df[["Label", "Family"]]
    return X[train_b], X[recal], X[test_b], X[attacks], meta.iloc[attacks].reset_index(drop=True)


class AdaptedAE:
    """Autoencoders retrained on 2018 benign traffic, combined with the 2017 gradient boosting.

    Exposes the same interface as ZeroDayAI (surprisals, fuse, threshold_for) for evaluate().
    Both models are calibrated on the same benign batch, split the same way (same seed):
    their reference surprises are therefore aligned flow by flow.
    """

    fuse = staticmethod(ZeroDayAI.fuse)

    def __init__(self, ae_model, gbm_model, target_fpr):
        self.ae_model, self.gbm_model, self.target_fpr = ae_model, gbm_model, target_fpr
        self.val_ref = {**self._unsup(ae_model.val_ref), "gbm": gbm_model.val_ref["gbm"]}

    @staticmethod
    def _unsup(S):
        return {k: v for k, v in S.items() if k in ("autoencoder", "behavior")}

    def surprisals(self, X):
        return {**self._unsup(self.ae_model.surprisals(X)), "gbm": self.gbm_model.surprisals(X)["gbm"]}

    def threshold_for(self, comps, mode="sum"):
        return float(np.quantile(self.fuse(self.val_ref, comps, mode), 1 - self.target_fpr))


def evaluate(model, S_b, S_a, meta_a):
    rows = []
    for name, (comps, mode) in VARIANTS.items():
        thr = model.threshold_for(comps, mode)
        sb, sa = model.fuse(S_b, comps, mode), model.fuse(S_a, comps, mode)
        fpr = float((sb > thr).mean())
        for level in ("Family", "Label"):
            for lab, idx in meta_a.groupby(level).groups.items():
                s = sa[idx]
                y = np.r_[np.zeros(len(sb)), np.ones(len(s))]
                rows.append({"variant": name, "level": level, "attack": lab, "n": len(s), "fpr": fpr,
                             "detection_rate": float((s > thr).mean()),
                             "roc_auc": float(roc_auc_score(y, np.r_[sb, s]))})
        valid = meta_a.Label.map(meta_a.Label.value_counts()) >= MIN_FLOWS
        rows.append({"variant": name, "level": "Total", "attack": f"Total (types >= {MIN_FLOWS} flows)",
                     "n": int(valid.sum()), "fpr": fpr, "detection_rate": float((sa[valid.to_numpy()] > thr).mean()),
                     "roc_auc": np.nan})
    return pd.DataFrame(rows)


def detection_table(res: pd.DataFrame):
    """(detection rate per family, false positive rate) with (scenario, variant) columns."""
    fam = res[res.level.isin(["Family", "Total"])]
    det = fam.pivot_table(index="attack", columns=["scenario", "variant"], values="detection_rate", sort=False)
    det = det.reindex(columns=pd.MultiIndex.from_product([SCENARIOS, VARIANTS]))
    fpr = res.groupby(["scenario", "variant"]).fpr.first().reindex(det.columns)
    return det, fpr


def output_tag(context, ports, with_ips, exclude):
    """File suffix: _noctx_noports (default), _feb20_noports, _feb20_noports_no-DDoS..."""
    return ("_feb20" if with_ips else "") + variant_tag(context, ports) + (f"_no-{exclude}" if exclude else "")


def plot(json_path):
    """Heatmap of the results, can be redrawn without recomputing: zeroday-ai cross-dataset [--no-ports] --replot"""
    data = json.loads(Path(json_path).read_text())
    det, fpr = detection_table(pd.DataFrame(data["rows"]))
    fig, ax = plt.subplots(figsize=(16, max(3.8, 0.55 * det.shape[0] + 2.8)))
    ax.imshow(det.to_numpy(), cmap="RdYlGn", vmin=0, vmax=1, aspect="auto")
    for j, col in enumerate(det.columns):
        unusable = fpr[col] > MAX_USABLE_FPR
        if unusable:
            ax.axvspan(j - 0.5, j + 0.5, color="lightgrey", alpha=0.85, zorder=2)
        for i in range(det.shape[0]):
            ax.text(j, i, f"{det.iat[i, j]:.0%}", ha="center", va="center", fontsize=10, zorder=3,
                    color="grey" if unusable else "black")
    nv = len(VARIANTS)
    for k, scenario in enumerate(SCENARIOS):
        if k:
            ax.axvline(k * nv - 0.5, c="black", lw=2, zorder=4)
        # scenario name once, above its block of variants
        ax.annotate(scenario, xy=(k * nv + (nv - 1) / 2, 1), xycoords=("data", "axes fraction"),
                    xytext=(0, 4), textcoords="offset points", ha="center", va="bottom", fontweight="bold")
    labels = [f"{v.replace(' sum', chr(10) + 'sum')}\nFP {fpr[(s, v)]:.1%}"
              + ("\n⚠ unusable" if fpr[(s, v)] > MAX_USABLE_FPR else "") for s, v in det.columns]
    title = "Trained on CIC-IDS2017"
    if data.get("exclude"):
        title += f" without {data['exclude']}"
    title += ", tested on CSE-CIC-IDS2018"
    title += " (20/02, with IPs)" if data.get("with_ips") else ""
    title += f"\ncontext: {'yes' if data.get('context') else 'no'}, ports: {'yes' if data['ports'] else 'no'}"
    ax.set(xticks=range(det.shape[1]), xticklabels=labels, yticks=range(det.shape[0]), yticklabels=det.index)
    ax.set_title(title, pad=24)
    fig.tight_layout()
    fig.savefig(Path(json_path).with_suffix(".png"), dpi=130)
    plt.close(fig)


def main():
    p = argparse.ArgumentParser(description="Trains on CIC-IDS2017 and tests on CSE-CIC-IDS2018.")
    p.add_argument("--no-ports", action="store_true", help="without the port categories")
    p.add_argument("--with-ips", action="store_true",
                   help="tests on the day of 20/02/2018 with IPs (`preprocess --cic2018 --context`)")
    p.add_argument("--context", action="store_true", help="with the context features (implies --with-ips)")
    p.add_argument("--exclude", choices=FAMILIES, help="family removed from the 2017 training (zero-day)")
    p.add_argument("--max-benign", type=int, default=1_000_000,
                   help="benign 2018 flows for recalibration, and as many for the test")
    p.add_argument("--cap", type=int, default=20_000)
    p.add_argument("--quick", action="store_true", help="quick test on a subsample")
    p.add_argument("--replot", action="store_true", help="only redraws the figure from the existing JSON")
    args = p.parse_args()
    t0 = time.time()
    args.with_ips |= args.context
    tag = output_tag(args.context, not args.no_ports, args.with_ips, args.exclude)
    if args.context:                # behavior component: only with the context features
        VARIANTS["Behavior"] = (["behavior"], "max")
        VARIANTS["AE+Beh.+GBM sum"] = (["autoencoder", "behavior", "gbm"], "sum")
    if args.replot:
        plot(RESULTS / f"cross_dataset{tag}.json")
        return

    # --- Training on 2017: all known families, except --exclude
    df, feats = load_dataset(context=args.context, ports=not args.no_ports)
    X = df[feats].to_numpy(np.float32)
    lab, split = df.Label.to_numpy(), df.split.to_numpy()
    benign = lab == "BENIGN"
    b_tr, b_va = np.flatnonzero(benign & (split == "train")), np.flatnonzero(benign & (split == "val"))
    known = np.flatnonzero(~benign & (split == "train") & (df.Family.to_numpy() != args.exclude))
    known = known[balanced_attack_index(lab[known], args.cap)]
    if args.quick:
        rng = np.random.default_rng(0)
        b_tr, b_va = rng.choice(b_tr, 150_000, replace=False), rng.choice(b_va, 60_000, replace=False)
        args.max_benign = min(args.max_benign, 100_000)
    print(f"Training on CIC-IDS2017: {len(feats)} features, context={'yes' if args.context else 'no'}, "
          f"ports={'no' if args.no_ports else 'yes'}, excluded family: {args.exclude or 'none'}")
    model = ZeroDayAI(feats, fusion=["autoencoder", "gbm"], mode="sum")
    model.fit_unsupervised(X[b_tr], X[b_va], epochs=5 if args.quick else 60)
    model.fit_supervised(X[b_tr], X[known], epochs=1 if args.quick else 12)
    model.calibrate(X[b_va])
    del df, X

    # --- Test on 2018
    X_train18, X_recal, X_b, X_a, meta_a = load_2018(feats, args.max_benign, with_ips=args.with_ips)
    print(f"\nCSE-CIC-IDS2018: {len(X_b):,} benign test flows, {len(X_a):,} attacks "
          f"({len(X_recal):,} benign for recalibration, {len(X_train18):,} for the adapted AE)")
    results = []
    for scenario in SCENARIOS:
        current = model
        if scenario == "recalibrated threshold":
            model.calibrate(X_recal)
        elif scenario == "adapted AE":
            print("\nRetraining the autoencoder on 2018 benign traffic...")
            ae18 = ZeroDayAI(feats, fusion=["autoencoder"], mode="max")
            cut = int(0.8 * len(X_train18))
            ae18.fit_unsupervised(X_train18[:cut], X_train18[cut:], epochs=5 if args.quick else 60)
            ae18.calibrate(X_recal)
            current = AdaptedAE(ae18, model, model.target_fpr)
        r = evaluate(current, current.surprisals(X_b), current.surprisals(X_a), meta_a)
        r.insert(0, "scenario", scenario)
        results.append(r)
    res = pd.concat(results, ignore_index=True)

    # --- Output
    det, fpr = detection_table(res)
    print("\n============ DETECTION ON CSE-CIC-IDS2018 (model trained on 2017) ============")
    print(det.to_string(float_format="{:.1%}".format))
    print("\nFalse positives on 2018 benign traffic:")
    print(fpr.to_string(float_format="{:.2%}".format))
    main_variant = list(VARIANTS)[-1]
    lab_tab = res[(res.level == "Label") & (res.variant == main_variant)].pivot_table(
        index=["attack"], columns="scenario", values="detection_rate").reindex(columns=list(SCENARIOS))
    lab_tab.insert(0, "flows", res[res.level == "Label"].groupby("attack").n.first())
    print(f"\n{main_variant}, by attack type:")
    print(lab_tab.sort_values("flows", ascending=False).to_string(
        formatters={"flows": "{:,}".format, **{s: "{:.1%}".format for s in SCENARIOS}}))

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"cross_dataset{tag}"
    with open(out.with_suffix(".json"), "w") as f:
        json.dump({"ports": not args.no_ports, "context": args.context, "with_ips": args.with_ips,
                   "exclude": args.exclude, "quick": args.quick, "features": feats,
                   "n_benign_test": len(X_b), "n_attacks": len(X_a),
                   "rows": res.replace({np.nan: None}).to_dict("records")}, f, indent=2, ensure_ascii=False)

    plot(out.with_suffix(".json"))
    print(f"\n-> {out.with_suffix('.json')}, {out.with_suffix('.png')} ({(time.time() - t0) / 60:.1f} min)")


if __name__ == "__main__":
    main()
