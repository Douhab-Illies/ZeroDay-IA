"""Paths, data loading and feature transformation shared by all scripts."""
import os
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler


def _project_root() -> Path:
    """Project folder (CSV/, data/, results/, models/).

    ZERODAY_HOME if set; otherwise the repository root (editable install);
    otherwise the current directory.
    """
    if "ZERODAY_HOME" in os.environ:
        return Path(os.environ["ZERODAY_HOME"]).resolve()
    repo = Path(__file__).resolve().parents[2]
    return repo if (repo / "pyproject.toml").exists() else Path.cwd()


ROOT = _project_root()
RAW_DIR = ROOT / "CSV" / "MachineLearningCVE"
PROCESSED = ROOT / "data" / "processed" / "cicids2017.parquet"
RAW_DIR_CTX = ROOT / "CSV" / "TrafficLabelling "   # the original folder name ends with a space
PROCESSED_CTX = ROOT / "data" / "processed" / "cicids2017_ctx.parquet"
RAW_DIR_2018 = ROOT / "CSV" / "CSE-CIC-IDS2018"
PROCESSED_2018 = ROOT / "data" / "processed" / "cse-cicids2018.parquet"
RAW_DIR_2018_OFFICIAL = ROOT / "CSV" / "CSE-CIC-IDS2018-official"   # official version, one CSV per day
PROCESSED_2018_CTX = ROOT / "data" / "processed" / "cse-cicids2018_20fev_ctx.parquet"
RESULTS = ROOT / "results"
MODELS = ROOT / "models"
SEED = 42

META_COLS = ["Label", "Family", "Day", "Minute", "split"]


def load_processed(context=False) -> pd.DataFrame:
    path = PROCESSED_CTX if context else PROCESSED
    if not path.exists():
        raise SystemExit(f"No data: run `zeroday-ai preprocess{' --context' * context}` first.")
    return pd.read_parquet(path)


def pick_device():
    """Apple GPU (MPS), otherwise CUDA, otherwise CPU."""
    import torch  # local import: preprocess does not need torch

    if torch.backends.mps.is_available():
        return torch.device("mps")
    if torch.cuda.is_available():
        return torch.device("cuda")
    return torch.device("cpu")


def feature_columns(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if c not in META_COLS]


def get_splits(df: pd.DataFrame):
    """Returns (X_train, X_val, X_test, test_meta).

    train / val: benign traffic only (the model NEVER sees an attack).
    test       : unseen benign + all attacks -> every attack is a "zero-day".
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
    """Signed log (very heavy tails), standardization, then clipping at ±10 standard deviations."""
    return Pipeline([
        ("log", FunctionTransformer(_signed_log1p)),
        ("scale", StandardScaler()),
        ("clip", FunctionTransformer(_clip)),
    ])
