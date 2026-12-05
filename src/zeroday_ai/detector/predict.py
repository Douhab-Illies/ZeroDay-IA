"""Analyse un CSV de flux (format CICFlowMeter) avec le modèle ZeroDay-AI sauvegardé.

Usage : zeroday-ai predict chemin/flux.csv [--model models/ZeroDay-AI] [--out results/predictions.csv]

Si le modèle utilise les features de contexte, le CSV doit contenir Source IP, Destination IP et
Timestamp (format TrafficLabelling). --no-hour-fix désactive la correction d'heure propre à CIC-IDS2017.
"""
import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from zeroday_ai.common import MODELS, RESULTS
from zeroday_ai.context import add_context_features
from zeroday_ai.detector.data import add_port_features
from zeroday_ai.detector.model import ZeroDayAI


def prepare(df: pd.DataFrame, features, hour_fix=True) -> np.ndarray:
    """Même nettoyage que src/preprocess.py, sans supprimer de lignes."""
    df.columns = df.columns.str.strip()
    if any(f.startswith("ctx_") for f in features):
        need = [c for c in ("Source IP", "Destination IP", "Timestamp") if c not in df.columns]
        if need:
            raise SystemExit(f"Ce modèle utilise le contexte : colonnes manquantes {need} (format TrafficLabelling)")
        df = add_context_features(df, cic_hour_fix=hour_fix)
    df = df.drop(columns=[c for c in df.columns if c.endswith(".1") and c[:-2] in df.columns])
    df = add_port_features(df.assign(**{"Destination Port": pd.to_numeric(df["Destination Port"], errors="coerce")
                                        .fillna(0)}))
    missing = [f for f in features if f not in df.columns]
    if missing:
        raise SystemExit(f"Colonnes manquantes dans le CSV : {missing}")
    X = df[features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    nonneg = [c for c in features if not c.startswith("Init_Win_bytes")]
    X[nonneg] = X[nonneg].clip(lower=0)
    return X.to_numpy(np.float32)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("csv")
    p.add_argument("--model", default=str(MODELS / "ZeroDay-AI"))
    p.add_argument("--out", default=str(RESULTS / "predictions.csv"))
    p.add_argument("--no-hour-fix", action="store_true")
    args = p.parse_args()

    model = ZeroDayAI.load(args.model)
    raw = pd.read_csv(args.csv, encoding="latin-1", low_memory=False)
    raw.columns = raw.columns.str.strip()
    if "Flow ID" in raw.columns:
        raw = raw.dropna(subset=["Flow ID"]).reset_index(drop=True)
    alert, score, S = model.predict(prepare(raw.copy(), model.features, not args.no_hour_fix))

    out = pd.DataFrame({"alert": alert, "score": score, **{f"score_{k}": v for k, v in S.items()}})
    if "Label" in raw.columns:
        out.insert(0, "Label", raw["Label"].astype(str).str.strip().to_numpy())
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(args.out, index=False)

    print(f"{len(out):,} flux analysés | {alert.sum():,} alertes ({alert.mean():.2%}) -> {args.out}")
    if "Label" in out:
        print(out.groupby("Label").alert.agg(flux="size", alertes="sum", taux="mean")
              .to_string(float_format="{:.1%}".format))


if __name__ == "__main__":
    main()
