"""Zero-day evaluation of ZeroDay-AI, "leave-one-family-out".

For each attack family F: the model is trained without ANY example of F (only benign traffic
and the 7 other families), the threshold is set on benign traffic, then we measure how many
flows of F are detected. It is the most honest simulation of a never-seen attack.

Usage: zeroday-ai lofo [--quick] [--no-context] [--no-ports] [--seeds 1 2 3 4 5] [--replot]
"""
import argparse
import json
import time

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from zeroday_ai.common import RESULTS, SEED
from zeroday_ai.detector.data import FAMILIES, balanced_attack_index, load_dataset, resplit, variant_tag
from zeroday_ai.detector.model import ZeroDayAI

# name -> (components, fusion mode)
VARIANTS = {
    "AE": (["autoencoder"], "max"),
    "DeepSAD": (["deepsad"], "max"),
    "GBM": (["gbm"], "max"),
    "AE+GBM max": (["autoencoder", "gbm"], "max"),
    "AE+GBM sum": (["autoencoder", "gbm"], "sum"),
    "AE+DeepSAD sum": (["autoencoder", "deepsad"], "sum"),
    "All max": (["autoencoder", "deepsad", "gbm"], "max"),
    "All sum": (["autoencoder", "deepsad", "gbm"], "sum"),
    "Behavior": (["behavior"], "max"),
    "AE+Beh.+GBM sum": (["autoencoder", "behavior", "gbm"], "sum"),
}


def run_lofo(df, feats, seed, quick=False, cap=20_000):
    """One full run (8 families); returns the rows per family and per attack type."""
    X = df[feats].to_numpy(np.float32)
    lab, fam, split = df.Label.to_numpy(), df.Family.to_numpy(), df.split.to_numpy()
    benign = lab == "BENIGN"
    b_tr, b_va, b_te = (np.flatnonzero(benign & (split == s)) for s in ("train", "val", "test"))
    if quick:
        rng = np.random.default_rng(0)
        b_tr, b_va, b_te = (rng.choice(a, min(len(a), n), replace=False) for a, n in
                            ((b_tr, 150_000), (b_va, 60_000), (b_te, 60_000)))
    ae_epochs, sad_epochs = (5, 2) if quick else (60, 12)
    print(f"{len(feats)} features | benign train {len(b_tr):,} / val {len(b_va):,} / test {len(b_te):,}")

    model = ZeroDayAI(feats, seed=seed)
    variants = {n: v for n, v in VARIANTS.items() if model.beh_idx or "behavior" not in v[0]}
    print("\n== Autoencoder (benign only, shared by all folds) ==")
    model.fit_unsupervised(X[b_tr], X[b_va], epochs=ae_epochs)

    rows, label_rows = [], []
    for held in FAMILIES:
        print(f"\n== Simulated zero-day: {held} (absent from training) ==")
        known = np.flatnonzero(~benign & (fam != held) & (split == "train"))
        known = known[balanced_attack_index(lab[known], cap, seed)]
        print(f"  known attacks: {len(known):,} flows, {len(np.unique(lab[known]))} types")
        model.fit_supervised(X[b_tr], X[known], epochs=sad_epochs)
        model.calibrate(X[b_va])

        held_idx = np.flatnonzero(fam == held)       # the whole family: it was never seen
        S_b, S_h = model.surprisals(X[b_te]), model.surprisals(X[held_idx])
        for name, (comps, mode) in variants.items():
            thr = model.threshold_for(comps, mode)
            sb, sh = model.fuse(S_b, comps, mode), model.fuse(S_h, comps, mode)
            rows.append({
                "seed": seed, "family": held, "variant": name, "n": len(held_idx),
                "detection_rate": float((sh > thr).mean()),
                "test_fpr": float((sb > thr).mean()),
                "roc_auc": float(roc_auc_score(np.r_[np.zeros(len(sb)), np.ones(len(sh))], np.r_[sb, sh])),
            })
            for attack in np.unique(lab[held_idx]):
                m = lab[held_idx] == attack
                label_rows.append({"seed": seed, "family": held, "label": attack, "variant": name,
                                   "n": int(m.sum()), "detection_rate": float((sh[m] > thr).mean())})
        r = pd.DataFrame(rows[-len(variants):]).set_index("variant")
        print(r[["detection_rate", "test_fpr", "roc_auc"]].to_string(float_format="{:.3f}".format))
    return rows, label_rows, list(variants)


def summarize(rows, variants):
    """Family x variant table (detection rate), with the mean per family and the weighted total."""
    res = pd.DataFrame(rows)
    det = res.pivot(index="family", columns="variant", values="detection_rate").loc[FAMILIES, variants]
    n = res.groupby("family").n.first().loc[FAMILIES]
    det.loc["Mean per family"] = det.loc[FAMILIES].mean()
    det.loc["Total (weighted by flows)"] = (det.loc[FAMILIES].mul(n, axis=0)).sum() / n.sum()
    fpr = res.groupby("variant").test_fpr.mean()[variants]
    return det, n, fpr


def plot(det, n, best, tag):
    """Heatmap family x variant; the best variant's column is in bold."""
    fig, ax = plt.subplots(figsize=(11, 6.5))
    ax.imshow(det.to_numpy(), cmap="RdYlGn", vmin=0, vmax=1, aspect="auto")
    for i in range(det.shape[0]):
        for j in range(det.shape[1]):
            ax.text(j, i, f"{det.iat[i, j]:.0%}", ha="center", va="center", fontsize=10,
                    fontweight="bold" if det.columns[j] == best else None)
    ax.axhline(len(FAMILIES) - 0.5, c="black", lw=1.5)
    ax.set(xticks=range(det.shape[1]), xticklabels=det.columns, yticks=range(det.shape[0]),
           yticklabels=[f"{f} (n={n[f]:,})" if f in n else f for f in det.index],
           title=f"ZeroDay-AI{tag}: detection of NEVER-seen attack families (FPR 1%)")
    plt.setp(ax.get_xticklabels(), rotation=20, ha="right")
    fig.tight_layout()
    fig.savefig(RESULTS / f"zeroday_ai_lofo{tag}.png", dpi=130)
    plt.close(fig)


def replot(tag):
    """Redraws the heatmap from the saved JSON, without recomputing: zeroday-ai lofo [--no-ports] --replot"""
    data = json.loads((RESULTS / f"zeroday_ai_lofo{tag}.json").read_text())
    det = pd.DataFrame(data["summary"])
    n = pd.DataFrame(data["families"]).groupby("family").n.first()
    plot(det, n, data["best_variant"], tag)
    print(f"-> results/zeroday_ai_lofo{tag}.png")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true", help="quick test on a subsample")
    p.add_argument("--cap", type=int, default=20_000, help="max examples per known attack type")
    p.add_argument("--no-context", action="store_true", help="without the ctx_* context features")
    p.add_argument("--no-ports", action="store_true", help="without the port categories")
    p.add_argument("--seeds", type=int, nargs="+", default=[SEED],
                   help="several seeds: new data split and new training each time, "
                        "results as mean ± standard deviation")
    p.add_argument("--replot", action="store_true", help="only redraws the figure from the existing JSON")
    args = p.parse_args()
    t_start = time.time()
    tag = variant_tag(not args.no_context, not args.no_ports)
    if args.replot:
        return replot(tag)

    df, feats = load_dataset(context=not args.no_context, ports=not args.no_ports)
    print(f"Variant: context={'no' if args.no_context else 'yes'}, ports={'no' if args.no_ports else 'yes'}")
    if args.seeds != [SEED]:
        return main_seeds(args, df, feats, tag, t_start)

    rows, label_rows, variants = run_lofo(df, feats, SEED, args.quick, args.cap)
    det, n, fpr = summarize(rows, variants)
    best = det.loc["Mean per family"].idxmax()

    print("\n================ ZERO-DAY DETECTION (target FPR 1%) ================")
    print(det.to_string(float_format="{:.1%}".format))
    print("\nMean FPR on the benign test traffic:", " | ".join(f"{k} {v:.2%}" for k, v in fpr.items()))
    print(f"\nBest combination (mean per family): {best} -> {VARIANTS[best]}")

    RESULTS.mkdir(exist_ok=True)
    with open(RESULTS / f"zeroday_ai_lofo{tag}.json", "w") as f:
        json.dump({"quick": args.quick, "context": not args.no_context, "ports": not args.no_ports,
                   "best_variant": best, "best_fusion": VARIANTS[best][0],
                   "best_mode": VARIANTS[best][1],
                   "families": rows, "labels": label_rows,
                   "summary": {k: det[k].to_dict() for k in det.columns},
                   "mean_test_fpr": fpr.to_dict()}, f, indent=2, ensure_ascii=False)

    plot(det, n, best, tag)
    print(f"-> results/zeroday_ai_lofo{tag}.json, results/zeroday_ai_lofo{tag}.png "
          f"({(time.time() - t_start) / 60:.1f} min)")


def main_seeds(args, df, feats, tag, t_start):
    """Same evaluation repeated: for each seed, a new 60/20/20 split and a new training."""
    all_rows, all_labels, per_seed = [], [], {}
    for seed in args.seeds:
        print(f"\n################ Seed {seed} ################")
        rows, label_rows, variants = run_lofo(resplit(df, seed), feats, seed, args.quick, args.cap)
        all_rows += rows
        all_labels += label_rows
        det, _, fpr = summarize(rows, variants)
        per_seed[seed] = {"detection": {k: det[k].to_dict() for k in det.columns}, "test_fpr": fpr.to_dict()}

    stack = pd.concat({s: pd.DataFrame(v["detection"]) for s, v in per_seed.items()})
    mean, std = stack.groupby(level=1).mean(), stack.groupby(level=1).std(ddof=1)
    order = FAMILIES + ["Mean per family", "Total (weighted by flows)"]
    mean, std = mean.loc[order, variants], std.loc[order, variants]
    fpr = pd.DataFrame({s: v["test_fpr"] for s, v in per_seed.items()}).T[variants]
    auc = pd.DataFrame(all_rows).groupby(["family", "variant"]).roc_auc.agg(["mean", "std"])

    print(f"\n======== ZERO-DAY DETECTION, {len(args.seeds)} seeds: mean ± standard deviation ========")
    table = mean.map(lambda v: f"{v:.1%}") + " ± " + std.map(lambda v: f"{100 * v:.1f}")
    print(table.to_string())
    print("\nFPR on the benign test traffic:", " | ".join(f"{k} {fpr[k].mean():.2%} ± {100 * fpr[k].std():.2f}"
                                                for k in variants))

    out = RESULTS / f"zeroday_ai_lofo{tag}_seeds.json"
    RESULTS.mkdir(exist_ok=True)
    with open(out, "w") as f:
        json.dump({"quick": args.quick, "context": not args.no_context, "ports": not args.no_ports,
                   "seeds": args.seeds, "per_seed": per_seed,
                   "mean": {k: mean[k].to_dict() for k in variants},
                   "std": {k: std[k].to_dict() for k in variants},
                   "test_fpr_mean": fpr.mean().to_dict(), "test_fpr_std": fpr.std(ddof=1).to_dict(),
                   "roc_auc": {f"{fa}|{va}": r for (fa, va), r in auc.to_dict("index").items()},
                   "families": all_rows, "labels": all_labels}, f, indent=2, ensure_ascii=False)
    print(f"-> {out} ({(time.time() - t_start) / 60:.1f} min)")


if __name__ == "__main__":
    main()
