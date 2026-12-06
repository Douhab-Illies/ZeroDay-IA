"""Analysis of a capture for the demo: flows -> alerts -> explained incidents.

No dependency on Streamlit, so that it can be tested. The ZeroDay-AI model flags anomalous flows;
it does not name the attack. Alerts are grouped into incidents (one source targeting one
destination), and each incident gets a likely profile deduced from its behavior (simple rules on
the context features), plus the features that deviate most from normal traffic.
"""
from dataclasses import dataclass

import numpy as np
import pandas as pd

from zeroday_ai.detector.adaptive import AdaptiveThreshold
from zeroday_ai.detector.model import ZeroDayAI
from zeroday_ai.detector.predict import prepare
from zeroday_ai.pcap.flows import FLAG_COLUMNS

# Readable labels of the most telling features
FEATURE_LABELS = {
    "ctx_src_flows_1m": "connections opened by the source in 1 min",
    "ctx_src_dports_1m": "different ports targeted by the source in 1 min",
    "ctx_src_dsts_1m": "different hosts targeted by the source in 1 min",
    "ctx_dst_flows_1m": "connections received by the destination in 1 min",
    "ctx_dst_srcs_1m": "different sources targeting the destination in 1 min",
    "ctx_pair_flows_1m": "connections from the source to this destination in 1 min",
    "ctx_pair_dports_1m": "ports of this destination targeted by the source in 1 min",
    "ctx_src_flows_5m": "connections opened by the source in 5 min",
    "ctx_src_dports_5m": "different ports targeted by the source in 5 min",
    "ctx_src_dsts_5m": "different hosts targeted by the source in 5 min",
    "ctx_dst_flows_5m": "connections received by the destination in 5 min",
    "ctx_dst_srcs_5m": "different sources targeting the destination in 5 min",
    "ctx_pair_flows_5m": "connections from the source to this destination in 5 min",
    "ctx_pair_dports_5m": "ports of this destination targeted by the source in 5 min",
    "ctx_pair_flows_60m": "connections from the source to this destination in 1 h",
    "ctx_pair_minutes_60m": "active minutes of the pair over 1 h",
    "ctx_pair_regularity_60m": "regularity of the pair's contacts (0 to 1)",
    "ctx_new_pair": "first connection to this destination",
    "ctx_src_new_dsts_60m": "new destinations of the source in 1 h",
    "Flow Duration": "connection duration (µs)",
    "Total Fwd Packets": "packets sent",
    "Total Backward Packets": "packets received in response",
    "Total Length of Fwd Packets": "bytes sent",
    "Total Length of Bwd Packets": "bytes received in response",
    "Flow Bytes/s": "throughput (bytes/s)",
    "Flow Packets/s": "throughput (packets/s)",
    "Init_Win_bytes_forward": "initial TCP window of the source",
    "Init_Win_bytes_backward": "TCP window of the destination (last packet)",
}
# Flag columns: CICFlowMeter shifts them (see pcap/flows.py); the real flag is shown
_FLAG_NAMES = {0x01: "FIN", 0x02: "SYN", 0x04: "RST", 0x08: "PSH", 0x10: "ACK", 0x20: "URG", 0x40: "ECE", 0x80: "CWR"}
FLAG_FEATURES = {col: f"TCP {_FLAG_NAMES[bit]} flag on the first packet" for col, bit in FLAG_COLUMNS.items()}
FLAG_FEATURES["Fwd PSH Flags"] = FLAG_FEATURES["SYN Flag Count"]
FLAG_FEATURES["Fwd URG Flags"] = FLAG_FEATURES["CWE Flag Count"]
FEATURE_LABELS |= FLAG_FEATURES

BRUTE_FORCE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 445: "SMB", 5900: "VNC",
                     110: "POP3", 143: "IMAP", 25: "SMTP", 3306: "MySQL", 1433: "SQL Server"}
WEB_PORTS = {80, 443, 8000, 8080, 8443, 8888}


@dataclass
class Analysis:
    flows: pd.DataFrame       # one row per flow: identifiers, score, alert
    incidents: pd.DataFrame   # one row per incident (source -> destination)
    threshold: float
    expected_fpr: float | None
    features: np.ndarray      # model features (raw), aligned with flows
    adaptive: bool = False    # threshold recomputed minute by minute ("threshold" column of flows)


def typical_values(model: ZeroDayAI) -> pd.Series:
    """"Typical" value of each feature in the normal training traffic.

    The transformer standardizes log(1+x) on benign traffic: the learned mean, brought back to the
    original scale, is a typical value (geometric mean) of normal traffic.
    """
    mean = model.tf.named_steps["scale"].mean_
    return pd.Series(np.sign(mean) * np.expm1(np.abs(mean)), index=model.features)


def analyze(model: ZeroDayAI, flows: pd.DataFrame, threshold: float | None = None, adaptive: bool = False,
            target_fpr: float | None = None) -> Analysis:
    """Scores the connections and groups them into incidents.

    adaptive: threshold recomputed every minute on the previous 3 hours of the capture
    (detector/adaptive.py), from the target false alert rate (target_fpr).
    """
    X = prepare(flows.copy(), model.features, hour_fix=False)
    S = model.surprisals(X)
    score = model.fuse(S, model.fusion, model.mode)
    thr = model.threshold if threshold is None else threshold
    out = flows[["Timestamp", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol"]].copy()
    out["time"] = pd.to_datetime(out.Timestamp, format="%d/%m/%Y %H:%M:%S", utc=True)
    out["score"] = score
    for k, v in S.items():
        out[f"score_{k}"] = v
    adaptive = adaptive and model.val_ref is not None
    if adaptive:
        ref = model.fuse(model.val_ref, model.fusion, model.mode)
        # the reference keeps the order of its connections (time order for a reference capture)
        ada = AdaptiveThreshold(ref, np.arange(len(ref)), target_fpr or model.target_fpr)
        minutes = ((out.time - out.time.min()).dt.total_seconds() // 60).to_numpy()
        out["threshold"] = ada.thresholds(score, minutes)
    else:
        out["threshold"] = thr
    out["alert"] = score > out["threshold"]
    fpr = model.expected_fpr(thr) if model.val_ref is not None else None
    ctx = pd.DataFrame(X, columns=model.features, index=out.index)
    return Analysis(out, build_incidents(out, ctx), thr, fpr, X, adaptive)


def attack_profile(c: pd.Series, dport: int, n_sources_on_dst: int) -> tuple[str, str]:
    """(profile, reason) from the medians of an incident's context features."""
    if c["ctx_pair_dports_1m"] >= 20 or c["ctx_src_dports_1m"] >= 50:
        return "Port scan", f"{c['ctx_src_dports_1m']:,.0f} different ports targeted in 1 min"
    if c["ctx_src_dsts_1m"] >= 20:
        return "Network sweep", f"{c['ctx_src_dsts_1m']:,.0f} different hosts targeted in 1 min"
    if dport in BRUTE_FORCE_PORTS and c["ctx_pair_flows_1m"] >= 10:
        return (f"{BRUTE_FORCE_PORTS[dport]} brute force",
                f"{c['ctx_pair_flows_1m']:,.0f} connections per minute to port {dport}")
    # the source itself must take part in the volume: an isolated probe to an attacked target is not a DDoS
    if c["ctx_dst_flows_1m"] >= 300 and n_sources_on_dst >= 3 and c["ctx_pair_flows_1m"] >= 20:
        return ("Distributed denial of service (DDoS)",
                f"{c['ctx_dst_flows_1m']:,.0f} connections per minute to the target, "
                f"{n_sources_on_dst} sources in alert")
    if c["ctx_pair_flows_1m"] >= 200:
        return "Denial of service (DoS)", f"{c['ctx_pair_flows_1m']:,.0f} connections per minute to the target"
    # regular, low-volume contacts over a long time: beacon of a bot to its server
    minutes = c.get("ctx_pair_minutes_60m", 0)
    if minutes >= 20 and c.get("ctx_pair_regularity_60m", 0) >= 0.6 \
            and c.get("ctx_pair_flows_60m", 0) <= 10 * minutes:
        return ("Possible bot communication",
                f"regular contacts during {minutes:.0f} minutes of the hour, little data each time")
    if dport in WEB_PORTS:
        return "Possible web attack", "web traffic with unusual behavior"
    return "Anomaly", "behavior far from normal traffic, no known profile"


def build_incidents(flows: pd.DataFrame, X: pd.DataFrame) -> pd.DataFrame:
    a = flows[flows.alert]
    if a.empty:
        return pd.DataFrame(columns=["source", "destination", "port", "profile", "reason", "flows",
                                     "start", "end", "score_max", "alert_share"])
    pair_total = flows.groupby(["Source IP", "Destination IP"]).size()
    srcs_on_dst = a.groupby("Destination IP")["Source IP"].nunique()
    rows = []
    for (src, dst), g in a.groupby(["Source IP", "Destination IP"], sort=False):
        med = X.loc[g.index].median()
        dport = int(g["Destination Port"].mode().iat[0])
        profile, reason = attack_profile(med, dport, int(srcs_on_dst.get(dst, 1)))
        rows.append({"source": src, "destination": dst, "port": dport,
                     "distinct_ports": int(g["Destination Port"].nunique()),
                     "profile": profile, "reason": reason, "flows": len(g),
                     "alert_share": len(g) / pair_total[(src, dst)],
                     "start": g.time.min(), "end": g.time.max(), "score_max": float(g.score.max())})
    inc = pd.DataFrame(rows).sort_values(["flows", "score_max"], ascending=False).reset_index(drop=True)
    inc.insert(0, "incident", np.arange(1, len(inc) + 1))
    return inc


def explain(model: ZeroDayAI, X_rows: np.ndarray, top: int = 6) -> pd.DataFrame:
    """Features that deviate most from normal traffic (in standard deviations, on the log scale).

    Duplicates ("Fwd PSH Flags" copies a flag column) are shown only once.
    For a flag, "value" and "usual" are shares of connections (0 to 1).
    """
    X_rows = np.asarray(X_rows, dtype=np.float32)
    z = model.tf.transform(X_rows)
    zmed = np.median(z, axis=0)
    typ = typical_values(model)
    rows, seen = [], set()
    for i in np.argsort(-np.abs(zmed)):
        name = model.features[i]
        label = FEATURE_LABELS.get(name, name)
        if label in seen:
            continue
        seen.add(label)
        is_flag = name in FLAG_FEATURES
        value = X_rows[:, i].mean() if is_flag else np.median(X_rows[:, i])
        # 0/1 flag: the learned mean of log(1+x) is p·log 2, hence the share p of connections
        usual = model.tf.named_steps["scale"].mean_[i] / np.log(2) if is_flag else typ[name]
        rows.append({"feature": label, "value": float(value), "usual": float(usual),
                     "deviation": float(zmed[i]), "flag": is_flag})
        if len(rows) == top:
            break
    return pd.DataFrame(rows)
