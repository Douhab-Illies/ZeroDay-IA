"""Découpages pour mesurer la robustesse : nouveau tirage 60/20/20."""
import numpy as np
import pandas as pd

from zeroday_ai.detector.data import resplit


def _df(n=20_000):
    rng = np.random.default_rng(0)
    return pd.DataFrame({"Label": np.where(rng.random(n) < 0.8, "BENIGN", "DoS"), "split": "x"})


def test_resplit_proportions_and_determinism():
    df = _df()
    a, b, c = resplit(df, 1), resplit(df, 1), resplit(df, 2)
    assert (a.split == b.split).all() and (a.split != c.split).any()
    for part in (a[a.Label == "BENIGN"], a[a.Label != "BENIGN"]):
        share = part.split.value_counts(normalize=True)
        assert abs(share["train"] - 0.6) < 0.02 and abs(share["val"] - 0.2) < 0.02
    assert (df.split == "x").all()                       # l'original n'est pas modifié
