"""Baseline 1 : Isolation Forest entraîné sur le trafic bénin seul (features par flux, sans contexte).

Usage : zeroday-ai baseline-iforest
"""
import argparse

import numpy as np
from sklearn.ensemble import IsolationForest

from zeroday_ai.common import SEED, get_splits, load_processed, make_transformer
from zeroday_ai.evaluate import evaluate_scores


def main():
    p = argparse.ArgumentParser(description="Baseline Isolation Forest (bénin seul, features par flux).")
    p.add_argument("--max-train", type=int, default=256_000, help="flux bénins utilisés pour l'entraînement")
    p.add_argument("--target-fpr", type=float, default=0.01)
    args = p.parse_args()
    max_train = args.max_train

    X_tr, X_va, X_te, meta = get_splits(load_processed())
    tf = make_transformer().fit(X_tr)
    X_tr, X_va, X_te = tf.transform(X_tr), tf.transform(X_va), tf.transform(X_te)

    rng = np.random.default_rng(SEED)
    sub = X_tr[rng.choice(len(X_tr), min(max_train, len(X_tr)), replace=False)]
    print(f"Isolation Forest sur {len(sub):,} flux bénins...")
    model = IsolationForest(n_estimators=300, max_samples=512, n_jobs=-1, random_state=SEED).fit(sub)

    # score_samples : élevé = normal -> on inverse
    evaluate_scores("isolation_forest", -model.score_samples(X_va), -model.score_samples(X_te), meta,
                    target_fpr=args.target_fpr)


if __name__ == "__main__":
    main()
