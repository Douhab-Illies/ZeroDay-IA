"""Données pour ZeroDay-AI : features (port catégorisé), splits et échantillonnage équilibré."""
import numpy as np
import pandas as pd

from zeroday_ai.common import META_COLS, SEED, load_processed

FAMILIES = ["DoS", "DDoS", "PortScan", "Bot", "BruteForce", "WebAttack", "Infiltration", "Heartbleed"]

# Le numéro de port n'est pas une quantité : 443 n'est pas « plus » que 80.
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
    """Suffixe des fichiers de résultats : '' pour la config complète, '_noctx', '_noports'..."""
    return ("" if context else "_noctx") + ("" if ports else "_noports")


def load_dataset(context=True, ports=True):
    """Renvoie (df, features).

    Toujours chargé depuis le dataset avec contexte (mêmes flux pour toutes les variantes) ;
    context=False retire les features ctx_*, ports=False retire les catégories de port.

    Le bénin garde son split 60/20/20. Les attaques reçoivent aussi un split 60/20/20 :
    seul leur « train » peut servir d'exemples d'attaques connues.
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
    """Nouveau tirage 60/20/20 du bénin et des attaques, pour mesurer la variabilité due au découpage.

    Avec seed=SEED, redonne exactement le découpage de preprocess et de load_dataset.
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
    """Au plus `cap` exemples par type d'attaque, pour que DoS Hulk n'écrase pas les attaques rares."""
    rng = np.random.default_rng(seed)
    out = []
    for lab in np.unique(labels):
        idx = np.flatnonzero(labels == lab)
        out.append(rng.choice(idx, min(cap, len(idx)), replace=False))
    return np.sort(np.concatenate(out))
