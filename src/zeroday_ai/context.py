"""Features de contexte : le comportement de la machine autour de chaque flux.

Un flux de scan de ports ou de bot paraît banal tout seul. Ce qui le trahit, c'est le contexte :
une source qui contacte 500 ports différents dans la minute, une cible visée par des dizaines
de sources, etc. Ces features sont des comptages par fenêtre de temps ; les IP elles-mêmes ne
sont jamais données au modèle (elles sont propres au réseau du dataset).

Deux familles visent les attaques discrètes, qui ne font pas de volume :
- persistance (fenêtre d'1 h) : un bot contacte son serveur de commande toutes les 1 à 2 minutes,
  pendant des heures, avec peu de connexions à chaque fois. Les paires normales actives aussi
  longtemps le sont en général avec beaucoup plus de connexions par minute ;
- nouveauté : une machine compromise contacte des machines qu'elle n'avait jamais contactées.
  Ces features ne sont calculées qu'après WARMUP minutes d'historique (0 avant), sinon tout le
  début d'une capture paraîtrait nouveau.
"""
import numpy as np
import pandas as pd

ID_COLS = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Protocol", "Timestamp"]
WINDOWS = (1, 5)  # minutes
LONG_WINDOW = 60  # minutes, persistance
WARMUP = 60       # minutes d'historique avant de juger qu'une destination est nouvelle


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
    g["minute"] = minute
    new |= _persistence_features(g)
    new |= _novelty_features(g)
    for k, v in new.items():
        df[k] = np.asarray(v, dtype=np.float32)
    return df


def _persistence_features(g: pd.DataFrame) -> dict:
    """Par paire source -> destination, sur des fenêtres d'1 h : connexions, minutes actives, régularité.

    Régularité = 1 / (1 + coefficient de variation des écarts entre minutes actives) : 1 pour une
    paire active à intervalles constants, proche de 0 pour une activité en rafales ; 0 s'il y a moins
    de 3 minutes actives (pas assez pour juger).
    """
    g = g.assign(t=np.floor_divide(g.minute, LONG_WINDOW))
    pair = ["date", "t", "src", "dst"]
    out = {f"ctx_pair_flows_{LONG_WINDOW}m": g.groupby(pair).dport.transform("size")}
    act = g[pair + ["minute"]].dropna().drop_duplicates().sort_values(pair + ["minute"])
    act["gap"] = act.groupby(pair).minute.diff()
    st = act.groupby(pair).agg(minutes=("minute", "size"), mean=("gap", "mean"), std=("gap", "std"))
    cv = st["std"].fillna(0) / st["mean"]
    st["regularity"] = np.where(st.minutes >= 3, 1 / (1 + cv), 0.0)
    keys = pd.MultiIndex.from_frame(g[pair])
    out[f"ctx_pair_minutes_{LONG_WINDOW}m"] = st.minutes.reindex(keys).fillna(0).to_numpy()
    out[f"ctx_pair_regularity_{LONG_WINDOW}m"] = st.regularity.reindex(keys).fillna(0).to_numpy()
    return out


def _novelty_features(g: pd.DataFrame) -> dict:
    """Première connexion de la paire dans la capture, nouvelles destinations de la source en 1 h."""
    first = g.groupby(["date", "src", "dst"]).minute.transform("min")
    start = g.groupby("date").minute.transform("min")
    judged = first >= start + WARMUP                        # assez d'historique pour dire « nouveau »
    new_pair = judged & (g.minute == first)
    # destinations contactées pour la première fois par la source, dans la même fenêtre d'1 h
    t = np.floor_divide(g.minute, LONG_WINDOW)
    firsts = pd.DataFrame({"date": g.date, "src": g.src, "dst": g.dst,
                           "t": np.floor_divide(first, LONG_WINDOW)})[judged.to_numpy()].drop_duplicates()
    n_new = firsts.groupby(["date", "t", "src"]).size()
    keys = pd.MultiIndex.from_arrays([g.date, t, g.src])
    return {"ctx_new_pair": new_pair.to_numpy(),
            f"ctx_src_new_dsts_{LONG_WINDOW}m": n_new.reindex(keys).fillna(0).to_numpy()}
