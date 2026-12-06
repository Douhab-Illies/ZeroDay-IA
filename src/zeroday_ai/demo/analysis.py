"""Analyse d'une capture pour la démo : flux -> alertes -> incidents expliqués.

Sans dépendance à Streamlit, pour être testable. Le modèle ZeroDay-AI signale des flux anormaux ;
il ne nomme pas l'attaque. Les alertes sont regroupées en incidents (une source qui vise une
destination), et chaque incident reçoit un profil probable déduit de son comportement (règles
simples sur les features de contexte), plus les features qui s'écartent le plus du trafic normal.
"""
from dataclasses import dataclass

import numpy as np
import pandas as pd

from zeroday_ai.detector.adaptive import AdaptiveThreshold
from zeroday_ai.detector.model import ZeroDayAI
from zeroday_ai.detector.predict import prepare
from zeroday_ai.pcap.flows import FLAG_COLUMNS

# Libellés lisibles des features les plus parlantes
FEATURE_LABELS = {
    "ctx_src_flows_1m": "connexions ouvertes par la source en 1 min",
    "ctx_src_dports_1m": "ports différents visés par la source en 1 min",
    "ctx_src_dsts_1m": "machines différentes visées par la source en 1 min",
    "ctx_dst_flows_1m": "connexions reçues par la destination en 1 min",
    "ctx_dst_srcs_1m": "sources différentes visant la destination en 1 min",
    "ctx_pair_flows_1m": "connexions de la source vers cette destination en 1 min",
    "ctx_pair_dports_1m": "ports de cette destination visés par la source en 1 min",
    "ctx_src_flows_5m": "connexions ouvertes par la source en 5 min",
    "ctx_src_dports_5m": "ports différents visés par la source en 5 min",
    "ctx_src_dsts_5m": "machines différentes visées par la source en 5 min",
    "ctx_dst_flows_5m": "connexions reçues par la destination en 5 min",
    "ctx_dst_srcs_5m": "sources différentes visant la destination en 5 min",
    "ctx_pair_flows_5m": "connexions de la source vers cette destination en 5 min",
    "ctx_pair_dports_5m": "ports de cette destination visés par la source en 5 min",
    "ctx_pair_flows_60m": "connexions de la source vers cette destination en 1 h",
    "ctx_pair_minutes_60m": "minutes actives de la paire sur 1 h",
    "ctx_pair_regularity_60m": "régularité des contacts de la paire (0 à 1)",
    "ctx_new_pair": "première connexion vers cette destination",
    "ctx_src_new_dsts_60m": "nouvelles destinations de la source en 1 h",
    "Flow Duration": "durée de la connexion (µs)",
    "Total Fwd Packets": "paquets envoyés",
    "Total Backward Packets": "paquets reçus en réponse",
    "Total Length of Fwd Packets": "octets envoyés",
    "Total Length of Bwd Packets": "octets reçus en réponse",
    "Flow Bytes/s": "débit (octets/s)",
    "Flow Packets/s": "débit (paquets/s)",
    "Init_Win_bytes_forward": "fenêtre TCP initiale de la source",
    "Init_Win_bytes_backward": "fenêtre TCP de la destination (dernier paquet)",
}
# Colonnes de flags : CICFlowMeter les décale (voir pcap/flows.py) ; on affiche le flag réel
_FLAG_NAMES = {0x01: "FIN", 0x02: "SYN", 0x04: "RST", 0x08: "PSH", 0x10: "ACK", 0x20: "URG", 0x40: "ECE", 0x80: "CWR"}
FLAG_FEATURES = {col: f"drapeau TCP {_FLAG_NAMES[bit]} sur le premier paquet" for col, bit in FLAG_COLUMNS.items()}
FLAG_FEATURES["Fwd PSH Flags"] = FLAG_FEATURES["SYN Flag Count"]
FLAG_FEATURES["Fwd URG Flags"] = FLAG_FEATURES["CWE Flag Count"]
FEATURE_LABELS |= FLAG_FEATURES

BRUTE_FORCE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 445: "SMB", 5900: "VNC",
                     110: "POP3", 143: "IMAP", 25: "SMTP", 3306: "MySQL", 1433: "SQL Server"}
WEB_PORTS = {80, 443, 8000, 8080, 8443, 8888}


@dataclass
class Analysis:
    flows: pd.DataFrame       # une ligne par flux : identifiants, score, alerte
    incidents: pd.DataFrame   # une ligne par incident (source -> destination)
    threshold: float
    expected_fpr: float | None
    features: np.ndarray      # features du modèle (brutes), alignées sur flows
    adaptive: bool = False    # seuil recalculé minute par minute (colonne « seuil » de flows)


def typical_values(model: ZeroDayAI) -> pd.Series:
    """Valeur « typique » de chaque feature dans le trafic normal d'entraînement.

    Le transformateur standardise log(1+x) sur le bénin : la moyenne apprise, remise à l'échelle
    d'origine, est une valeur typique (moyenne géométrique) du trafic normal.
    """
    mean = model.tf.named_steps["scale"].mean_
    return pd.Series(np.sign(mean) * np.expm1(np.abs(mean)), index=model.features)


def analyze(model: ZeroDayAI, flows: pd.DataFrame, threshold: float | None = None, adaptive: bool = False,
            target_fpr: float | None = None) -> Analysis:
    """Note les connexions et les regroupe en incidents.

    adaptive : seuil recalculé chaque minute sur les 3 heures précédentes de la capture
    (detector/adaptive.py), à partir du taux de fausses alertes visé (target_fpr).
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
        # la référence garde l'ordre de ses connexions (ordre du temps pour une capture de référence)
        ada = AdaptiveThreshold(ref, np.arange(len(ref)), target_fpr or model.target_fpr)
        minutes = ((out.time - out.time.min()).dt.total_seconds() // 60).to_numpy()
        out["seuil"] = ada.thresholds(score, minutes)
    else:
        out["seuil"] = thr
    out["alert"] = score > out["seuil"]
    fpr = model.expected_fpr(thr) if model.val_ref is not None else None
    ctx = pd.DataFrame(X, columns=model.features, index=out.index)
    return Analysis(out, build_incidents(out, ctx), thr, fpr, X, adaptive)


def attack_profile(c: pd.Series, dport: int, n_sources_on_dst: int) -> tuple[str, str]:
    """(profil, justification) à partir des médianes des features de contexte d'un incident."""
    if c["ctx_pair_dports_1m"] >= 20 or c["ctx_src_dports_1m"] >= 50:
        return "Scan de ports", f"{c['ctx_src_dports_1m']:.0f} ports différents visés en 1 min"
    if c["ctx_src_dsts_1m"] >= 20:
        return "Balayage du réseau", f"{c['ctx_src_dsts_1m']:.0f} machines différentes visées en 1 min"
    if dport in BRUTE_FORCE_PORTS and c["ctx_pair_flows_1m"] >= 10:
        return (f"Force brute {BRUTE_FORCE_PORTS[dport]}",
                f"{c['ctx_pair_flows_1m']:.0f} connexions par minute vers le port {dport}")
    # la source doit elle-même participer au volume : une sonde isolée vers une cible attaquée n'est pas un DDoS
    if c["ctx_dst_flows_1m"] >= 300 and n_sources_on_dst >= 3 and c["ctx_pair_flows_1m"] >= 20:
        return ("Déni de service distribué (DDoS)",
                f"{c['ctx_dst_flows_1m']:.0f} connexions par minute vers la cible, "
                f"{n_sources_on_dst} sources en alerte")
    if c["ctx_pair_flows_1m"] >= 200:
        return "Déni de service (DoS)", f"{c['ctx_pair_flows_1m']:.0f} connexions par minute vers la cible"
    # contacts réguliers et peu volumineux, pendant longtemps : balise d'un bot vers son serveur
    minutes = c.get("ctx_pair_minutes_60m", 0)
    if minutes >= 20 and c.get("ctx_pair_regularity_60m", 0) >= 0.6 \
            and c.get("ctx_pair_flows_60m", 0) <= 10 * minutes:
        return ("Communication de bot possible",
                f"contacts réguliers pendant {minutes:.0f} minutes sur l'heure, peu de données à chaque fois")
    if dport in WEB_PORTS:
        return "Attaque web possible", "trafic web au comportement inhabituel"
    return "Anomalie", "comportement éloigné du trafic normal, sans profil connu"


def build_incidents(flows: pd.DataFrame, X: pd.DataFrame) -> pd.DataFrame:
    a = flows[flows.alert]
    if a.empty:
        return pd.DataFrame(columns=["source", "destination", "port", "profil", "raison", "flux",
                                     "début", "fin", "score_max", "part_alerte"])
    pair_total = flows.groupby(["Source IP", "Destination IP"]).size()
    srcs_on_dst = a.groupby("Destination IP")["Source IP"].nunique()
    rows = []
    for (src, dst), g in a.groupby(["Source IP", "Destination IP"], sort=False):
        med = X.loc[g.index].median()
        dport = int(g["Destination Port"].mode().iat[0])
        profil, raison = attack_profile(med, dport, int(srcs_on_dst.get(dst, 1)))
        rows.append({"source": src, "destination": dst, "port": dport,
                     "ports_distincts": int(g["Destination Port"].nunique()),
                     "profil": profil, "raison": raison, "flux": len(g),
                     "part_alerte": len(g) / pair_total[(src, dst)],
                     "début": g.time.min(), "fin": g.time.max(), "score_max": float(g.score.max())})
    inc = pd.DataFrame(rows).sort_values(["flux", "score_max"], ascending=False).reset_index(drop=True)
    inc.insert(0, "incident", np.arange(1, len(inc) + 1))
    return inc


def explain(model: ZeroDayAI, X_rows: np.ndarray, top: int = 6) -> pd.DataFrame:
    """Features qui s'écartent le plus du trafic normal (en écarts-types, sur l'échelle log).

    Les doublons (« Fwd PSH Flags » recopie une colonne de flags) ne sont montrés qu'une fois.
    Pour un flag, « valeur » et « habituel » sont des parts de connexions (0 à 1).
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
        # flag 0/1 : la moyenne apprise de log(1+x) vaut p·log 2, d'où la part p de connexions
        usual = model.tf.named_steps["scale"].mean_[i] / np.log(2) if is_flag else typ[name]
        rows.append({"feature": label, "valeur": float(value), "habituel": float(usual),
                     "écart": float(zmed[i]), "flag": is_flag})
        if len(rows) == top:
            break
    return pd.DataFrame(rows)
