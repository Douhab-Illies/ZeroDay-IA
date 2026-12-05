"""Baseline 1 : Isolation Forest entraîné sur le trafic bénin seul (features par flux, sans contexte).

Usage : python -m src.baselines.isolation_forest
"""
import numpy as np
from sklearn.ensemble import IsolationForest

from src.common import SEED, get_splits, load_processed, make_transformer
from src.evaluate import evaluate_scores


def main(max_train=256_000):
    X_tr, X_va, X_te, meta = get_splits(load_processed())
    tf = make_transformer().fit(X_tr)
    X_tr, X_va, X_te = tf.transform(X_tr), tf.transform(X_va), tf.transform(X_te)

    rng = np.random.default_rng(SEED)
    sub = X_tr[rng.choice(len(X_tr), min(max_train, len(X_tr)), replace=False)]
    print(f"Isolation Forest sur {len(sub):,} flux bénins...")
    model = IsolationForest(n_estimators=300, max_samples=512, n_jobs=-1, random_state=SEED).fit(sub)

    # score_samples : élevé = normal -> on inverse
    evaluate_scores("isolation_forest", -model.score_samples(X_va), -model.score_samples(X_te), meta)


if __name__ == "__main__":
    main()
