"""Features de contexte : le comportement de la machine autour de chaque flux.

Un flux de scan de ports ou de bot paraît banal tout seul. Ce qui le trahit, c'est le contexte :
une source qui contacte 500 ports différents dans la minute, une cible visée par des dizaines
de sources, etc. Ces features sont des comptages par fenêtre de temps ; les IP elles-mêmes ne
sont jamais données au modèle (elles sont propres au réseau du dataset).
"""
import numpy as np
import pandas as pd

ID_COLS = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Protocol", "Timestamp"]
WINDOWS = (1, 5)  # minutes


def parse_timestamp(ts: pd.Series, cic_hour_fix=True):
    """'d/m/yyyy H:MM[:SS]' -> (date, minute de la journée).

    Les CSV de CIC-IDS2017 notent l'heure sur 12 h sans AM/PM : pendant les heures de bureau
    (8 h - 17 h), « 1:30 » veut dire 13 h 30. cic_hour_fix ajoute 12 h aux heures < 8.
    """
    parts = ts.astype(str).str.strip().str.split(" ", n=1, expand=True)
    hm = parts[1].str.split(":", expand=True)
    hour = pd.to_numeric(hm[0], errors="coerce")
    minute = pd.to_numeric(hm[1], errors="coerce")
    if cic_hour_fix:
        hour = hour.where(hour >= 8, hour + 12)
    return parts[0].to_numpy(), (hour * 60 + minute).to_numpy()


def add_context_features(df: pd.DataFrame, cic_hour_fix=True) -> pd.DataFrame:
    """Ajoute les colonnes ctx_* à partir de Source IP, Destination IP, Destination Port, Timestamp."""
    date, minute = parse_timestamp(df["Timestamp"], cic_hour_fix)
    g = pd.DataFrame({
        "date": date,
        "src": df["Source IP"].astype(str).str.strip().to_numpy(),
        "dst": df["Destination IP"].astype(str).str.strip().to_numpy(),
        "dport": pd.to_numeric(df["Destination Port"], errors="coerce").to_numpy(),
    })
    new = {}
    for w in WINDOWS:
        g["t"] = np.floor_divide(minute, w)
        src, dst, pair = ["date", "t", "src"], ["date", "t", "dst"], ["date", "t", "src", "dst"]
        new[f"ctx_src_flows_{w}m"] = g.groupby(src).dport.transform("size")      # volume émis
        new[f"ctx_src_dports_{w}m"] = g.groupby(src).dport.transform("nunique")  # scan de ports
        new[f"ctx_src_dsts_{w}m"] = g.groupby(src).dst.transform("nunique")      # balayage d'hôtes
        new[f"ctx_dst_flows_{w}m"] = g.groupby(dst).dport.transform("size")      # (D)DoS
        new[f"ctx_dst_srcs_{w}m"] = g.groupby(dst).src.transform("nunique")      # DDoS distribué
        new[f"ctx_pair_flows_{w}m"] = g.groupby(pair).dport.transform("size")    # brute force
        new[f"ctx_pair_dports_{w}m"] = g.groupby(pair).dport.transform("nunique")  # scan d'un hôte
    for k, v in new.items():
        df[k] = v.to_numpy(np.float32)
    return df
