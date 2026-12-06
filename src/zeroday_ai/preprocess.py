"""Cleans the 8 CIC-IDS2017 CSVs and produces the ready-to-use dataset.

Usage:
  zeroday-ai preprocess            # MachineLearningCVE -> data/processed/cicids2017.parquet
  zeroday-ai preprocess --context  # TrafficLabelling + context features (IPs, time)
                                 #   -> data/processed/cicids2017_ctx.parquet
  zeroday-ai preprocess --cic2018  # CSE-CIC-IDS2018 in the 2017 format -> data/processed/cse-cicids2018.parquet
  zeroday-ai preprocess --cic2018 --context  # day of 20/02/2018 with IPs -> context features
"""
import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from zeroday_ai.common import (
    META_COLS,
    PROCESSED,
    PROCESSED_2018,
    PROCESSED_2018_CTX,
    PROCESSED_CTX,
    RAW_DIR,
    RAW_DIR_2018,
    RAW_DIR_2018_OFFICIAL,
    RAW_DIR_CTX,
    SEED,
)
from zeroday_ai.context import ID_COLS, add_context_features, parse_timestamp

FAMILY = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "Bot": "Bot",
    "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
    "Web Attack - Brute Force": "WebAttack", "Web Attack - XSS": "WebAttack",
    "Web Attack - Sql Injection": "WebAttack",
    "Infiltration": "Infiltration",
    "Heartbleed": "Heartbleed",
}


def clean_label(s: str) -> str:
    s = s.strip()
    if s.startswith("Web Attack"):  # the dash is badly encoded in the original CSVs
        for key, name in (("Brute", "Brute Force"), ("XSS", "XSS"), ("Sql", "Sql Injection")):
            if key in s:
                return f"Web Attack - {name}"
    return s


def load_file(path, context=False) -> pd.DataFrame:
    df = pd.read_csv(path, encoding="latin-1", low_memory=False)
    df.columns = df.columns.str.strip()
    if context:
        df = df.dropna(subset=["Flow ID"])  # the Thursday morning CSV has ~290,000 empty rows
        # minute of the day: metadata (time order), never a feature
        df["Minute"] = parse_timestamp(df["Timestamp"])[1].astype(np.float32)
        df = add_context_features(df).drop(columns=ID_COLS)
    # "Fwd Header Length" appears twice: pandas renames the copy "Fwd Header Length.1"
    dup = [c for c in df.columns if c.endswith(".1") and c[:-2] in df.columns]
    df = df.drop(columns=dup)
    df["Label"] = df["Label"].astype(str).map(clean_label)
    df["Day"] = path.name.split("-")[0]
    feats = df.columns.difference(["Label", "Day", "Minute"])
    df[feats] = df[feats].apply(pd.to_numeric, errors="coerce").astype(np.float32)
    return df


def build(raw_dir: Path, out: Path, context=False) -> pd.DataFrame:
    """Reads all CSVs in raw_dir, cleans them and writes the parquet `out`."""
    files = sorted(Path(raw_dir).glob("*.csv"))
    if not files:
        raise SystemExit(f"No CSV found in {raw_dir}")
    df = pd.concat([load_file(f, context) for f in files], ignore_index=True)
    n0 = len(df)
    print(f"{n0:,} rows loaded from {len(files)} files")

    feats = df.columns.difference(["Label", "Day", "Minute"])
    df[feats] = df[feats].replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=feats)
    print(f"  - {n0 - len(df):,} rows with Inf/NaN dropped")

    # Impossible negative values (CICFlowMeter overflows) -> 0.
    # Only Init_Win_bytes_* legitimately uses -1 ("not available").
    nonneg = [c for c in feats if not c.startswith("Init_Win_bytes")]
    n_neg = int((df[nonneg] < 0).any(axis=1).sum())
    df[nonneg] = df[nonneg].clip(lower=0)
    print(f"  - {n_neg:,} rows with impossible negative values set to 0")

    n1 = len(df)
    df = df.drop_duplicates(subset=list(feats) + ["Label"])
    print(f"  - {n1 - len(df):,} duplicates dropped")

    constant = [c for c in feats if df[c].nunique() <= 1]
    df = df.drop(columns=constant)
    print(f"  - {len(constant)} constant columns dropped: {constant}")

    unknown = set(df.Label) - set(FAMILY)
    if unknown:
        raise SystemExit(f"Unknown labels: {unknown}")
    df["Family"] = df.Label.map(FAMILY)

    # Benign split 60/20/20 into train/val/test; all attacks go to test.
    rng = np.random.default_rng(SEED)
    benign = (df.Label == "BENIGN").to_numpy()
    r = rng.random(len(df))
    df["split"] = np.where(~benign, "test", np.where(r < 0.6, "train", np.where(r < 0.8, "val", "test")))

    df = df.reset_index(drop=True)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)

    print(f"\n{len(df):,} rows, {len(df.columns.difference(META_COLS))} features -> {out}")
    print(df.groupby(["split", "Family"]).size().rename("flows").to_string())
    return df


def main():
    p = argparse.ArgumentParser(description="Cleans the CIC-IDS2017 CSVs.")
    p.add_argument("--context", action="store_true", help="adds the context features (files with IPs)")
    p.add_argument("--cic2018", action="store_true",
                   help="CSE-CIC-IDS2018, for the cross-network test (with --context: day of 20/02, with IPs)")
    args = p.parse_args()
    if args.cic2018 and args.context:
        from zeroday_ai.cic2018 import FILE_WITH_IPS, build_2018_context

        build_2018_context(RAW_DIR_2018_OFFICIAL / FILE_WITH_IPS, PROCESSED_2018_CTX)
    elif args.cic2018:
        from zeroday_ai.cic2018 import build_2018

        build_2018(RAW_DIR_2018, PROCESSED_2018)
    elif args.context:
        build(RAW_DIR_CTX, PROCESSED_CTX, context=True)
    else:
        build(RAW_DIR, PROCESSED)


if __name__ == "__main__":
    main()
