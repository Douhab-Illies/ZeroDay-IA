"""Chargement de CSE-CIC-IDS2018 au format de CIC-IDS2017, pour tester le modèle sur un autre réseau.

Deux sources :
  - la version organisée par type d'attaque (un CSV par attaque, avec du trafic bénin), sans IP ni
    timestamp : seules les features par flux sont disponibles (build_2018) ;
  - la version officielle (« Processed Traffic Data for ML Algorithms », un CSV par jour). Seule la
    journée du mardi 20/02/2018 y garde les IP : elle permet de calculer les features de contexte
    (build_2018_context). Elle contient du trafic bénin et une attaque, DDoS LOIC-HTTP.

Usage : zeroday-ai preprocess --cic2018 [--context]
"""
from pathlib import Path

import numpy as np
import pandas as pd

# Noms abrégés de CICFlowMeter (2018) -> noms de CIC-IDS2017. « Protocol » n'existe pas en 2017.
COLUMN_MAP = {
    "Dst Port": "Destination Port",
    "Flow Duration": "Flow Duration",
    "Tot Fwd Pkts": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Fwd Pkt Len Std": "Fwd Packet Length Std",
    "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Bwd Pkt Len Min": "Bwd Packet Length Min",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
    "Bwd Pkt Len Std": "Bwd Packet Length Std",
    "Flow Byts/s": "Flow Bytes/s",
    "Flow Pkts/s": "Flow Packets/s",
    "Flow IAT Mean": "Flow IAT Mean",
    "Flow IAT Std": "Flow IAT Std",
    "Flow IAT Max": "Flow IAT Max",
    "Flow IAT Min": "Flow IAT Min",
    "Fwd IAT Tot": "Fwd IAT Total",
    "Fwd IAT Mean": "Fwd IAT Mean",
    "Fwd IAT Std": "Fwd IAT Std",
    "Fwd IAT Max": "Fwd IAT Max",
    "Fwd IAT Min": "Fwd IAT Min",
    "Bwd IAT Tot": "Bwd IAT Total",
    "Bwd IAT Mean": "Bwd IAT Mean",
    "Bwd IAT Std": "Bwd IAT Std",
    "Bwd IAT Max": "Bwd IAT Max",
    "Bwd IAT Min": "Bwd IAT Min",
    "Fwd PSH Flags": "Fwd PSH Flags",
    "Bwd PSH Flags": "Bwd PSH Flags",
    "Fwd URG Flags": "Fwd URG Flags",
    "Bwd URG Flags": "Bwd URG Flags",
    "Fwd Header Len": "Fwd Header Length",
    "Bwd Header Len": "Bwd Header Length",
    "Fwd Pkts/s": "Fwd Packets/s",
    "Bwd Pkts/s": "Bwd Packets/s",
    "Pkt Len Min": "Min Packet Length",
    "Pkt Len Max": "Max Packet Length",
    "Pkt Len Mean": "Packet Length Mean",
    "Pkt Len Std": "Packet Length Std",
    "Pkt Len Var": "Packet Length Variance",
    "FIN Flag Cnt": "FIN Flag Count",
    "SYN Flag Cnt": "SYN Flag Count",
    "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count",
    "ACK Flag Cnt": "ACK Flag Count",
    "URG Flag Cnt": "URG Flag Count",
    "CWE Flag Count": "CWE Flag Count",
    "ECE Flag Cnt": "ECE Flag Count",
    "Down/Up Ratio": "Down/Up Ratio",
    "Pkt Size Avg": "Average Packet Size",
    "Fwd Seg Size Avg": "Avg Fwd Segment Size",
    "Bwd Seg Size Avg": "Avg Bwd Segment Size",
    "Fwd Byts/b Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Pkts/b Avg": "Fwd Avg Packets/Bulk",
    "Fwd Blk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Byts/b Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Pkts/b Avg": "Bwd Avg Packets/Bulk",
    "Bwd Blk Rate Avg": "Bwd Avg Bulk Rate",
    "Subflow Fwd Pkts": "Subflow Fwd Packets",
    "Subflow Fwd Byts": "Subflow Fwd Bytes",
    "Subflow Bwd Pkts": "Subflow Bwd Packets",
    "Subflow Bwd Byts": "Subflow Bwd Bytes",
    "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "Init Bwd Win Byts": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
    "Active Mean": "Active Mean",
    "Active Std": "Active Std",
    "Active Max": "Active Max",
    "Active Min": "Active Min",
    "Idle Mean": "Idle Mean",
    "Idle Std": "Idle Std",
    "Idle Max": "Idle Max",
    "Idle Min": "Idle Min",
}

# Label 2018 -> (label au format 2017, famille). HOIC et LOIC-UDP n'existent pas dans 2017.
LABEL_MAP = {
    "Benign": ("BENIGN", "BENIGN"),
    "Bot": ("Bot", "Bot"),
    "Brute Force -Web": ("Web Attack - Brute Force", "WebAttack"),
    "Brute Force -XSS": ("Web Attack - XSS", "WebAttack"),
    "SQL Injection": ("Web Attack - Sql Injection", "WebAttack"),
    "DDOS attack-HOIC": ("DDoS HOIC", "DDoS"),
    "DDOS attack-LOIC-UDP": ("DDoS LOIC-UDP", "DDoS"),
    "DDoS attacks-LOIC-HTTP": ("DDoS LOIC-HTTP", "DDoS"),
    "DoS attacks-GoldenEye": ("DoS GoldenEye", "DoS"),
    "DoS attacks-Hulk": ("DoS Hulk", "DoS"),
    "DoS attacks-SlowHTTPTest": ("DoS Slowhttptest", "DoS"),
    "DoS attacks-Slowloris": ("DoS slowloris", "DoS"),
    "FTP-BruteForce": ("FTP-Patator", "BruteForce"),
    "SSH-Bruteforce": ("SSH-Patator", "BruteForce"),
    "Infilteration": ("Infiltration", "Infiltration"),
}

FEATURES = list(COLUMN_MAP.values())


# Colonnes d'identification de la version officielle -> noms de CIC-IDS2017 (voir context.py)
ID_MAP = {"Src IP": "Source IP", "Dst IP": "Destination IP", "Timestamp": "Timestamp"}
# Le seul fichier officiel qui garde les IP (le nom « Thuesday » est celui de l'archive d'origine)
FILE_WITH_IPS = "Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv"


def _to_2017_format(df: pd.DataFrame, name: str) -> pd.DataFrame:
    df.columns = df.columns.str.strip()
    missing = set(COLUMN_MAP) - set(df.columns)
    if missing:
        raise SystemExit(f"{name} : colonnes manquantes {sorted(missing)}")
    labels = df["Label"].astype(str).str.strip()
    df = df[labels != "Label"]  # en-têtes répétés au milieu de certains fichiers officiels
    labels = labels[labels != "Label"]
    unknown = set(labels) - set(LABEL_MAP)
    if unknown:
        raise SystemExit(f"{name} : labels inconnus {unknown}")
    out = df[list(COLUMN_MAP)].rename(columns=COLUMN_MAP).apply(pd.to_numeric, errors="coerce")
    out = out.astype(np.float32)
    out["Label"] = labels.map(lambda s: LABEL_MAP[s][0]).to_numpy()
    out["Family"] = labels.map(lambda s: LABEL_MAP[s][1]).to_numpy()
    return out


def load_file(path) -> pd.DataFrame:
    out = _to_2017_format(pd.read_csv(path, engine="pyarrow"), Path(path).name)
    out["Source"] = Path(path).stem
    return out


def clean(df: pd.DataFrame, extra_features=()) -> pd.DataFrame:
    """Même nettoyage que pour 2017 (Inf/NaN, valeurs négatives, doublons)."""
    n0 = len(df)
    feats = FEATURES + list(extra_features)
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=feats)
    nonneg = [c for c in FEATURES if not c.startswith("Init_Win_bytes")]
    df[nonneg] = df[nonneg].clip(lower=0)
    # Doublons repérés par empreinte de ligne : beaucoup moins de mémoire que drop_duplicates sur 10 M de lignes
    h = pd.util.hash_pandas_object(df[feats + ["Label"]], index=False)
    df = df[~h.duplicated().to_numpy()]
    print(f"    {n0:,} -> {len(df):,} flux après nettoyage")
    return df


def build_2018(raw_dir: Path, out: Path) -> pd.DataFrame:
    files = sorted(Path(raw_dir).glob("*.csv"))
    if not files:
        raise SystemExit(f"Aucun CSV trouvé dans {raw_dir}")
    parts = []
    for f in files:
        print(f"  {f.name}")
        parts.append(clean(load_file(f)))
    print("  Doublons entre fichiers (le trafic bénin est partagé) :")
    df = clean(pd.concat(parts, ignore_index=True)).reset_index(drop=True)
    df["Source"] = df["Source"].astype("category")
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    print(f"\n{len(df):,} flux -> {out}")
    print(df.groupby(["Family", "Label"], observed=True).size().rename("flux").to_string())
    return df


def build_2018_context(path: Path, out: Path, chunksize=1_000_000) -> pd.DataFrame:
    """Journée du 20/02/2018 (version officielle, avec IP) -> features par flux + features de contexte.

    Comme pour 2017, le contexte est calculé sur tous les flux de la journée, avant le nettoyage.
    L'heure y est aussi notée sur 12 h sans AM/PM (08 h à 12 h, puis 01 h à 07 h) : même correction.
    """
    from zeroday_ai.context import add_context_features

    path = Path(path)
    if not path.exists():
        raise SystemExit(f"{path} absent : télécharge la version officielle de CSE-CIC-IDS2018 (voir README).")
    parts = []
    for i, chunk in enumerate(pd.read_csv(path, chunksize=chunksize, low_memory=False)):
        chunk.columns = chunk.columns.str.strip()
        ids = chunk[list(ID_MAP)].rename(columns=ID_MAP)
        part = _to_2017_format(chunk, path.name)
        ids = ids.loc[part.index]
        for c in ("Source IP", "Destination IP"):
            part[c] = ids[c].astype(str).str.strip().astype("category")
        part["Timestamp"] = ids["Timestamp"].to_numpy()
        parts.append(part)
        print(f"    {(i + 1) * chunksize:,} lignes lues", end="\r")
    df = pd.concat(parts, ignore_index=True)
    del parts
    print(f"\n  {len(df):,} flux, calcul des features de contexte...")
    df = add_context_features(df, cic_hour_fix=True)
    df = df.drop(columns=["Source IP", "Destination IP", "Timestamp"])
    ctx = [c for c in df.columns if c.startswith("ctx_")]
    df = clean(df, extra_features=ctx).reset_index(drop=True)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    print(f"\n{len(df):,} flux -> {out}")
    print(df.groupby(["Family", "Label"], observed=True).size().rename("flux").to_string())
    return df
