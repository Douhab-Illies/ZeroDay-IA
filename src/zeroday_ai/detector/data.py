"""Data for ZeroDay-AI: features (port categories), splits and balanced sampling."""
import numpy as np
import pandas as pd

from zeroday_ai.common import META_COLS, SEED, load_processed

FAMILIES = ["DoS", "DDoS", "PortScan", "Bot", "BruteForce", "WebAttack", "Infiltration", "Heartbleed"]

# A port number is not a quantity: 443 is not "more" than 80.
PORT_GROUPS = {
    "port_ftp": [20, 21],
    "port_ssh": [22],
    "port_dns": [53],
    "port_http": [80, 8000, 8080, 8888],
    "port_https": [443, 8443],
    "port_smb_netbios": [137, 138, 139, 445],
    "port_mail": [25, 110, 143, 465, 587, 993, 995],
}


def add_port_features(df: pd.DataFrame) -> pd.DataFrame:
    p = df.pop("Destination Port").to_numpy()
    known = np.zeros(len(p), dtype=bool)
    for name, ports in PORT_GROUPS.items():
        m = np.isin(p, ports)
        df[name] = m.astype(np.float32)
        known |= m
    df["port_other_wellknown"] = (~known & (p < 1024)).astype(np.float32)
    df["port_registered"] = (~known & (p >= 1024) & (p < 49152)).astype(np.float32)
    df["port_dynamic"] = (~known & (p >= 49152)).astype(np.float32)
    return df


def variant_tag(context=True, ports=True) -> str:
    """Suffix of result files: '' for the full configuration, '_noctx', '_noports'..."""
    return ("" if context else "_noctx") + ("" if ports else "_noports")


def load_dataset(context=True, ports=True):
    """Returns (df, features).

    Always loaded from the context dataset (same flows for every variant);
    context=False drops the ctx_* features, ports=False drops the port categories.

    Benign traffic keeps its 60/20/20 split. Attacks get a 60/20/20 split too:
    only their "train" part may serve as examples of known attacks.
    """
    df = add_port_features(load_processed(context=True))
    attack = (df.Label != "BENIGN").to_numpy()
    r = np.random.default_rng(SEED + 1).random(attack.sum())
    df.loc[attack, "split"] = np.where(r < 0.6, "train", np.where(r < 0.8, "val", "test"))
    feats = [c for c in df.columns if c not in META_COLS
             and (context or not c.startswith("ctx_"))
             and (ports or not c.startswith("port_"))]
    return df, feats


def resplit(df: pd.DataFrame, seed: int) -> pd.DataFrame:
    """New 60/20/20 draw of benign traffic and attacks, to measure the variability due to the split.

    With seed=SEED, gives back exactly the split of preprocess and load_dataset.
    """
    df = df.copy()
    benign = (df.Label == "BENIGN").to_numpy()
    r = np.random.default_rng(seed).random(len(df))
    split = np.where(r < 0.6, "train", np.where(r < 0.8, "val", "test"))
    ra = np.random.default_rng(seed + 1).random((~benign).sum())
    split[~benign] = np.where(ra < 0.6, "train", np.where(ra < 0.8, "val", "test"))
    df["split"] = split
    return df


def balanced_attack_index(labels: np.ndarray, cap: int, seed=SEED) -> np.ndarray:
    """At most `cap` examples per attack type, so that DoS Hulk does not drown out rare attacks."""
    rng = np.random.default_rng(seed)
    out = []
    for lab in np.unique(labels):
        idx = np.flatnonzero(labels == lab)
        out.append(rng.choice(idx, min(cap, len(idx)), replace=False))
    return np.sort(np.concatenate(out))
