"""Chemins, chargement des données et transformation des features partagés par tous les scripts."""
import os
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler


def _project_root() -> Path:
    """Dossier du projet (CSV/, data/, results/, models/).

    ZERODAY_HOME s'il est défini ; sinon la racine du dépôt (installation éditable) ;
    sinon le dossier courant.
    """
    if "ZERODAY_HOME" in os.environ:
        return Path(os.environ["ZERODAY_HOME"]).resolve()
    repo = Path(__file__).resolve().parents[2]
    return repo if (repo / "pyproject.toml").exists() else Path.cwd()


ROOT = _project_root()
RAW_DIR = ROOT / "CSV" / "MachineLearningCVE"
PROCESSED = ROOT / "data" / "processed" / "cicids2017.parquet"
RAW_DIR_CTX = ROOT / "CSV" / "TrafficLabelling "   # le nom du dossier d'origine finit par un espace
PROCESSED_CTX = ROOT / "data" / "processed" / "cicids2017_ctx.parquet"
RAW_DIR_2018 = ROOT / "CSV" / "CSE-CIC-IDS2018"
PROCESSED_2018 = ROOT / "data" / "processed" / "cse-cicids2018.parquet"
RAW_DIR_2018_OFFICIAL = ROOT / "CSV" / "CSE-CIC-IDS2018-officiel"   # version officielle, un CSV par jour
PROCESSED_2018_CTX = ROOT / "data" / "processed" / "cse-cicids2018_20fev_ctx.parquet"
RESULTS = ROOT / "results"
MODELS = ROOT / "models"
SEED = 42

META_COLS = ["Label", "Family", "Day", "Minute", "split"]


def load_processed(context=False) -> pd.DataFrame:
    path = PROCESSED_CTX if context else PROCESSED
    if not path.exists():
        raise SystemExit(f"Données absentes : lance d'abord `zeroday-ai preprocess{' --context' * context}`.")
    return pd.read_parquet(path)


def pick_device():
    """GPU Apple (MPS), sinon CUDA, sinon CPU."""
    import torch  # import local : preprocess n'a pas besoin de torch

    if torch.backends.mps.is_available():
        return torch.device("mps")
    if torch.cuda.is_available():
        return torch.device("cuda")
    return torch.device("cpu")


def feature_columns(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if c not in META_COLS]


def get_splits(df: pd.DataFrame):
    """Renvoie (X_train, X_val, X_test, test_meta).

    train / val : trafic bénin uniquement (le modèle ne voit JAMAIS d'attaque).
    test        : bénin jamais vu + toutes les attaques -> chaque attaque est un « zero-day ».
    """
    feats = feature_columns(df)
    tr, va, te = (df[df.split == s] for s in ("train", "val", "test"))
    return (
        tr[feats].to_numpy(np.float32),
        va[feats].to_numpy(np.float32),
        te[feats].to_numpy(np.float32),
        te[["Label", "Family", "Day"]].reset_index(drop=True),
    )


def _signed_log1p(x):
    return np.sign(x) * np.log1p(np.abs(x))


def _clip(x):
    return np.clip(x, -10, 10).astype(np.float32)


def make_transformer() -> Pipeline:
    """log signé (queues très lourdes), standardisation, puis écrêtage à ±10 écarts-types."""
    return Pipeline([
        ("log", FunctionTransformer(_signed_log1p)),
        ("scale", StandardScaler()),
        ("clip", FunctionTransformer(_clip)),
    ])
