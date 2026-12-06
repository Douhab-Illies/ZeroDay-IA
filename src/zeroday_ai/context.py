"""Context features: the behavior of the host around each flow.

A port-scan or bot flow looks harmless on its own. What gives it away is the context:
a source that contacts 500 different ports within a minute, a target hit by dozens of
sources, etc. These features are counts per time window; the IPs themselves are never
given to the model (they are specific to the dataset's network).

Two families target stealthy attacks, which make no volume:
- persistence (1 h window): a bot contacts its command server every 1 to 2 minutes, for
  hours, with few connections each time. Normal pairs active for as long usually make many
  more connections per minute;
- novelty: a compromised host contacts hosts it had never contacted before.
  These features are only computed after WARMUP minutes of history (0 before), otherwise the
  whole start of a capture would look new.
"""
import numpy as np
import pandas as pd

ID_COLS = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Protocol", "Timestamp"]
WINDOWS = (1, 5)  # minutes
LONG_WINDOW = 60  # minutes, persistence
WARMUP = 60       # minutes of history before a destination can be judged new


def parse_timestamp(ts: pd.Series, cic_hour_fix=True):
    """'d/m/yyyy H:MM[:SS]' -> (date, minute of the day).

    The CIC-IDS2017 CSVs write the hour on a 12 h clock without AM/PM: during office hours
    (8 am - 5 pm), "1:30" means 1:30 pm. cic_hour_fix adds 12 h to hours < 8.
    """
    parts = ts.astype(str).str.strip().str.split(" ", n=1, expand=True)
    hm = parts[1].str.split(":", expand=True)
    hour = pd.to_numeric(hm[0], errors="coerce")
    minute = pd.to_numeric(hm[1], errors="coerce")
    if cic_hour_fix:
        hour = hour.where(hour >= 8, hour + 12)
    return parts[0].to_numpy(), (hour * 60 + minute).to_numpy()


def add_context_features(df: pd.DataFrame, cic_hour_fix=True) -> pd.DataFrame:
    """Adds the ctx_* columns from Source IP, Destination IP, Destination Port, Timestamp."""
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
        new[f"ctx_src_flows_{w}m"] = g.groupby(src).dport.transform("size")      # volume sent
        new[f"ctx_src_dports_{w}m"] = g.groupby(src).dport.transform("nunique")  # port scan
        new[f"ctx_src_dsts_{w}m"] = g.groupby(src).dst.transform("nunique")      # host sweep
        new[f"ctx_dst_flows_{w}m"] = g.groupby(dst).dport.transform("size")      # (D)DoS
        new[f"ctx_dst_srcs_{w}m"] = g.groupby(dst).src.transform("nunique")      # distributed DoS
        new[f"ctx_pair_flows_{w}m"] = g.groupby(pair).dport.transform("size")    # brute force
        new[f"ctx_pair_dports_{w}m"] = g.groupby(pair).dport.transform("nunique")  # scan of one host
    g["minute"] = minute
    new |= _persistence_features(g)
    new |= _novelty_features(g)
    for k, v in new.items():
        df[k] = np.asarray(v, dtype=np.float32)
    return df


def _persistence_features(g: pd.DataFrame) -> dict:
    """Per source -> destination pair, over 1 h windows: connections, active minutes, regularity.

    Regularity = 1 / (1 + coefficient of variation of the gaps between active minutes): 1 for a
    pair active at constant intervals, close to 0 for bursty activity; 0 if there are fewer than
    3 active minutes (not enough to judge).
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
    """First connection of the pair in the capture, new destinations of the source within 1 h."""
    first = g.groupby(["date", "src", "dst"]).minute.transform("min")
    start = g.groupby("date").minute.transform("min")
    judged = first >= start + WARMUP                        # enough history to call it "new"
    new_pair = judged & (g.minute == first)
    # destinations contacted for the first time by the source, in the same 1 h window
    t = np.floor_divide(g.minute, LONG_WINDOW)
    firsts = pd.DataFrame({"date": g.date, "src": g.src, "dst": g.dst,
                           "t": np.floor_divide(first, LONG_WINDOW)})[judged.to_numpy()].drop_duplicates()
    n_new = firsts.groupby(["date", "t", "src"]).size()
    keys = pd.MultiIndex.from_arrays([g.date, t, g.src])
    return {"ctx_new_pair": new_pair.to_numpy(),
            f"ctx_src_new_dsts_{LONG_WINDOW}m": n_new.reindex(keys).fillna(0).to_numpy()}
