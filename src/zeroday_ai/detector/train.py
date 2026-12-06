"""Trains the final ZeroDay-AI model on ALL known families and saves it.

The combination of components is the one chosen by the zero-day evaluation (lofo.py) if it exists.
The evaluation here covers unseen test flows of known families: zero-day performance is in
results/zeroday_ai_lofo.*

Usage: zeroday-ai train [--no-context] [--no-ports] [--fusion autoencoder,gbm] [--out ...]
        zeroday-ai train --no-ports --exclude DDoS --out models/ZeroDay-AI-no-DDoS   (model without one family)
"""
import argparse
import json

import numpy as np

from zeroday_ai.common import MODELS, RESULTS, SEED
from zeroday_ai.detector.data import FAMILIES, balanced_attack_index, load_dataset, variant_tag
from zeroday_ai.detector.model import COMPONENTS, ZeroDayAI
from zeroday_ai.evaluate import evaluate_scores


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fusion", help="comma-separated components (default: best of the LOFO)")
    p.add_argument("--mode", choices=["max", "sum"], help="fusion (default: best of the LOFO)")
    p.add_argument("--out", default=str(MODELS / "ZeroDay-AI"))
    p.add_argument("--cap", type=int, default=20_000)
    p.add_argument("--no-context", action="store_true")
    p.add_argument("--no-ports", action="store_true")
    p.add_argument("--exclude", choices=FAMILIES, help="family removed from the known attacks (zero-day test)")
    args = p.parse_args()
    tag = variant_tag(not args.no_context, not args.no_ports)
    lofo = RESULTS / f"zeroday_ai_lofo{tag}.json"
    if args.exclude:
        tag += f"_no-{args.exclude}"

    fusion, mode = list(COMPONENTS), "sum"
    if lofo.exists():
        best = json.loads(lofo.read_text())
        fusion, mode = best["best_fusion"], best["best_mode"]
    fusion = args.fusion.split(",") if args.fusion else fusion
    mode = args.mode or mode
    assert set(fusion) <= set(COMPONENTS), fusion
    print(f"Fusion: {fusion} ({mode})")

    df, feats = load_dataset(context=not args.no_context, ports=not args.no_ports)
    X = df[feats].to_numpy(np.float32)
    lab, split = df.Label.to_numpy(), df.split.to_numpy()
    benign = lab == "BENIGN"
    b_tr, b_va = np.flatnonzero(benign & (split == "train")), np.flatnonzero(benign & (split == "val"))
    known = np.flatnonzero(~benign & (split == "train") & (df.Family.to_numpy() != args.exclude))
    known = known[balanced_attack_index(lab[known], args.cap)]

    model = ZeroDayAI(feats, fusion=fusion, mode=mode)
    print("== Autoencoder ==")
    model.fit_unsupervised(X[b_tr], X[b_va])
    print(f"== Deep SAD + GBM ({len(known):,} known attacks) ==")
    model.fit_supervised(X[b_tr], X[known])
    model.calibrate(X[b_va])
    model.save(args.out)
    print(f"Model saved to {args.out}")

    test = np.flatnonzero(split == "test")
    meta = df.iloc[test][["Label", "Family", "Day"]].reset_index(drop=True)
    m = np.random.default_rng(SEED).random(len(b_va)) < 0.5     # same half B as calibrate()
    evaluate_scores(f"zeroday_ai{tag}", model.score(X[b_va][~m]), model.score(X[test]), meta,
                    target_fpr=model.target_fpr)


if __name__ == "__main__":
    main()
