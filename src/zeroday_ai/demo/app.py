"""Démo web de ZeroDay-AI : on charge un fichier pcap, l'application affiche les attaques détectées.

Lancement : zeroday-ai demo   (ou make demo)
"""
import copy
import os
import tempfile
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st
import torch

from zeroday_ai.common import MODELS, ROOT
from zeroday_ai.demo import ui
from zeroday_ai.demo.analysis import analyze, explain
from zeroday_ai.detector.model import ZeroDayAI
from zeroday_ai.detector.predict import prepare
from zeroday_ai.pcap.flows import PcapError, compute_features, read_packets

EXAMPLES = Path(os.environ.get("ZERODAY_DEMO_DIR", ROOT / "data" / "demo"))   # zeroday-ai demo --download-examples
MIN_REFERENCE = 2000
SENSITIVITY = {"Prudente": 0.001, "Normale": 0.01, "Large": 0.05}

st.set_page_config(page_title="ZeroDay-AI", page_icon=":material/shield:", layout="wide",
                   # menu sans les liens vers Streamlit (aide, signalement de bug)
                   menu_items={"Get help": None, "Report a bug": None,
                               "About": "**ZeroDay-AI** : détection d'attaques réseau, y compris jamais vues. "
                                        "Démo d'analyse d'un fichier pcap."})


@st.cache_resource
def load_model():
    path = MODELS / "ZeroDay-AI"
    if not (path / "config.json").exists():
        ui.error("Modèle introuvable", "Entraîne d'abord le modèle avec make train, puis relance la démo.")
        st.stop()
    return ZeroDayAI.load(path, device=torch.device("cpu"))


@st.cache_data(show_spinner=False, max_entries=4)
def extract(data: bytes, name: str):
    with tempfile.NamedTemporaryFile(suffix=Path(name).suffix) as tmp:
        tmp.write(data)
        tmp.flush()
        packets = read_packets(tmp.name)
    return len(packets), compute_features(packets)


@st.cache_resource(show_spinner=False, max_entries=2, hash_funcs={pd.DataFrame: lambda _: None})
def calibrated_model(ref_bytes: bytes, ref_flows: pd.DataFrame):
    """Copie du modèle dont la calibration et le seuil sont refaits sur un trafic normal de référence."""
    m = copy.copy(load_model())             # calibrate() remplace calib, val_ref et threshold
    m.calibrate(prepare(ref_flows.copy(), m.features, hour_fix=False))
    return m


def fmt_value(v: float) -> str:
    text = f"{v:,.0f}" if abs(v) >= 1e6 else f"{v:,.1f}"
    return text.replace(",", "\u202f").replace(".", ",").removesuffix(",0")


def fmt_int(n) -> str:
    return f"{int(n):,}".replace(",", " ")


def duration(td) -> str:
    s = int(td.total_seconds())
    return f"{s // 3600} h {s % 3600 // 60:02d} min" if s >= 3600 else f"{s // 60} min {s % 60:02d} s"


ui.inject_css()

# ---------------------------------------------------------------- barre latérale
ui.brand()
st.sidebar.subheader("Capture")
uploaded = st.sidebar.file_uploader("Fichier .pcap ou .pcapng", type=["pcap", "pcapng", "cap"])
examples = sorted(EXAMPLES.glob("*.pcap")) if EXAMPLES.exists() else []
example = None
if examples and uploaded is None:
    names = ["Aucun"] + [p.name for p in examples]
    wanted = st.query_params.get("exemple")            # lien direct : ?exemple=ddos_hoic_2018-02-21.pcap
    example = st.sidebar.selectbox("Ou un exemple", names, index=names.index(wanted) if wanted in names else 0)
    example = None if example == "Aucun" else EXAMPLES / example
st.sidebar.subheader("Sensibilité")
sens = st.sidebar.segmented_control("Sensibilité", list(SENSITIVITY), default="Normale",
                                    label_visibility="collapsed") or "Normale"
st.sidebar.caption("Trafic normal signalé à tort : 0,1 %, 1 % ou 5 %.")
adaptive = st.sidebar.toggle("Seuil adaptatif", help="Le seuil est recalculé chaque minute sur les 3 heures "
                             "précédentes de la capture, pour suivre l'évolution du trafic normal. Utile "
                             "pour les captures de plus d'une heure.")
st.sidebar.subheader("Trafic de référence")
reference = st.sidebar.file_uploader("Capture de trafic normal de ton réseau", type=["pcap", "pcapng", "cap"],
                                     key="ref", help="Le seuil d'alerte est alors réglé sur ce trafic, "
                                     "au lieu de celui du réseau d'entraînement. Quelques milliers de "
                                     "connexions suffisent.")

# ---------------------------------------------------------------- état vide
if uploaded is None and example is None:
    st.title("Analyser une capture réseau")
    st.html('<p class="zd-muted" style="max-width:640px">Charge une capture enregistrée avec Wireshark ou '
            'tcpdump. L\'application retrouve les connexions anormales, les regroupe par attaquant et '
            'explique chaque alerte.</p>')
    ui.steps([
        ("Reconstitution des connexions", "Durées, tailles, débits, et comportement de chaque machine "
                                          "sur 1 minute, 5 minutes et 1 heure."),
        ("Notation par ZeroDay-AI", "Deux autoencodeurs qui connaissent le trafic normal, et un "
                                    "classifieur entraîné sur des attaques connues."),
        ("Regroupement en incidents", "Une source qui vise une machine, avec un profil probable et les "
                                      "caractéristiques qui ont déclenché l'alerte."),
    ])
    if examples:
        st.subheader("Exemples")
        for p in examples:
            if st.button(p.name, key=f"ex-{p.name}", icon=":material/description:"):
                st.query_params["exemple"] = p.name
                st.rerun()
    else:
        ui.note("Pas encore d'exemple : <strong>make demo-data</strong> télécharge deux captures "
                "d'attaques réelles (DDoS, force brute SSH).")
    st.stop()

data = uploaded.getvalue() if uploaded is not None else example.read_bytes()
name = uploaded.name if uploaded is not None else example.name
model = load_model()

loading = st.empty()
ui.skeleton(loading, f"Lecture de {name}…")
try:
    n_packets, flows = extract(data, name)
except PcapError as e:
    loading.empty()
    ui.error("Fichier illisible", f"{name} : {e}. Vérifie qu'il s'agit d'une capture .pcap ou .pcapng.")
    st.stop()

if reference is not None:
    ui.skeleton(loading, "Réglage du seuil sur le trafic de référence…")
    try:
        _, ref_flows = extract(reference.getvalue(), reference.name)
    except PcapError as e:
        loading.empty()
        ui.error("Trafic de référence illisible", f"{reference.name} : {e}.")
        st.stop()
    model = calibrated_model(reference.getvalue(), ref_flows)
threshold = model.threshold_for(model.fusion, model.mode, SENSITIVITY[sens])
ui.skeleton(loading, "Analyse des connexions…")
res = analyze(model, flows, threshold, adaptive=adaptive, target_fpr=SENSITIVITY[sens])
loading.empty()
f, inc = res.flows, res.incidents

# ---------------------------------------------------------------- vue d'ensemble
st.html(f'<div class="zd-title" role="heading" aria-level="1">{ui.escape(name)}</div>')
st.html(f'<div class="zd-meta">{f.time.min():%d/%m/%Y, %H:%M} – {f.time.max():%H:%M} UTC · '
        f'{duration(f.time.max() - f.time.min())} · {fmt_int(f["Source IP"].nunique())} adresses sources</div>')
n_alert = int(f.alert.sum())
ui.stats([
    ("Paquets", fmt_int(n_packets), None, False),
    ("Connexions", fmt_int(len(f)), None, False),
    ("En alerte", fmt_int(n_alert), f"{f.alert.mean():.1%}".replace(".", ",").replace("%", "\u202f%"), n_alert > 0),
    ("Incidents", fmt_int(len(inc)), None, len(inc) > 0),
])
if res.adaptive:
    span = f.time.max() - f.time.min()
    if span < pd.Timedelta(minutes=31):
        ui.note("Seuil adaptatif : la capture dure moins de 30 minutes, il faut au moins 30 minutes "
                "d'historique pour le recalculer. Le seuil reste fixe.", kind="info")
    else:
        lo, hi = (f"{v:.2f}".replace(".", ",") for v in (f.seuil.min(), f.seuil.max()))
        ui.note(f"Seuil adaptatif : recalculé chaque minute, entre <strong>{lo}</strong> et "
                f"<strong>{hi}</strong> selon l'heure.", kind="check")
if reference is None:
    ui.note("Seuil appris sur le réseau d'entraînement (CIC-IDS2017). Sur un autre réseau, une partie du "
            "trafic normal peut être signalée : ajoute un <strong>trafic de référence</strong> dans la barre "
            "latérale pour régler le seuil.")
else:
    ui.note(f"Seuil réglé sur <strong>{ui.escape(reference.name)}</strong> ({fmt_int(len(ref_flows))} "
            "connexions).", kind="check")
    if len(ref_flows) < MIN_REFERENCE:
        ui.note(f"Seulement {fmt_int(len(ref_flows))} connexions de référence : le seuil est peu précis. "
                f"Au moins {fmt_int(MIN_REFERENCE)} sont conseillées.", kind="alert")

st.subheader("Attaques détectées")
if inc.empty:
    ui.empty("Aucune connexion au-dessus du seuil. Passe en sensibilité Large pour voir les cas limites.")
else:
    rows = []
    for p, g in inc.groupby("profil"):
        targets = g.destination.value_counts()
        rows.append({
            "profil": p, "incidents": fmt_int(len(g)), "connexions": fmt_int(g.flux.sum()), "n": g.flux.sum(),
            "cibles": f"{targets.index[0]}" + (f" et {len(targets) - 1} autre(s)" if len(targets) > 1 else ""),
            "periode": f"{g['début'].min():%H:%M:%S} – {g['fin'].max():%H:%M:%S}",
        })
    ui.attack_list(sorted(rows, key=lambda r: -r["n"]))

# ---------------------------------------------------------------- chronologie
st.subheader("Chronologie")
per_min = (f.assign(minute=f.time.dt.floor("min"))
           .groupby("minute").agg(normal=("alert", lambda a: int((~a).sum())), alerte=("alert", "sum"))
           .reset_index().melt("minute", var_name="type", value_name="connexions"))
per_min["heure"] = per_min.minute.dt.strftime("%H:%M")
ticks = [v for v in (0, 1, 10, 100, 1_000, 10_000, 100_000, 1_000_000) if v <= max(per_min.connexions.max(), 1) * 10]
chart = alt.Chart(per_min).mark_line(strokeWidth=1.5, interpolate="monotone").encode(
    x=alt.X("heure:O", title=None, axis=alt.Axis(labelAngle=0, labelOverlap=True)),
    # échelle logarithmique : quelques connexions normales restent visibles à côté de milliers d'alertes
    y=alt.Y("connexions:Q", title="connexions par minute", scale=alt.Scale(type="symlog"),
            axis=alt.Axis(values=ticks, labelExpr="replace(format(datum.value, ',d'), ',', '\u202f')")),
    color=alt.Color("type:N", scale=alt.Scale(domain=["normal", "alerte"], range=["#A1A1AA", ui.ALERT]),
                    title=None),
    tooltip=[alt.Tooltip("heure:O", title="minute (UTC)"), alt.Tooltip("type:N", title="type"),
             alt.Tooltip("connexions:Q", format=",d")],
).properties(height=220)
st.altair_chart(ui.chart_theme(chart), width="stretch")

if inc.empty:
    st.stop()

# ---------------------------------------------------------------- incidents
st.subheader("Incidents")
show = inc.assign(
    période=inc["début"].dt.strftime("%H:%M:%S") + " – " + inc["fin"].dt.strftime("%H:%M:%S"),
    trajet=inc.source + " → " + inc.destination + ":" + inc.port.astype(str),
)[["incident", "profil", "trajet", "flux", "part_alerte", "période", "raison"]]
st.dataframe(show, hide_index=True, width="stretch", height=min(38 + 35 * len(show), 360), column_config={
    "incident": st.column_config.NumberColumn("N°", width="small"),
    "profil": "Profil", "trajet": "Source → cible", "période": "Période (UTC)", "raison": "Raison",
    "flux": st.column_config.NumberColumn("En alerte"),
    "part_alerte": st.column_config.ProgressColumn("Part de la paire", format="percent",
                                                   min_value=0, max_value=1),
})

st.subheader("Détail d'un incident")
labels = [f"N° {r.incident} · {r.profil} · {r.source} → {r.destination}" for r in inc.itertuples()]
pick = st.selectbox("Incident", range(len(inc)), format_func=lambda i: labels[i], label_visibility="collapsed")
r = inc.iloc[pick]
sel = (f.alert & (f["Source IP"] == r.source) & (f["Destination IP"] == r.destination)).to_numpy()
st.html(f'<p class="zd-muted"><span style="color:var(--ink);font-weight:500">{ui.escape(r.profil)}</span> : '
        f'{ui.escape(r.raison)}.</p>')
ex = explain(model, res.features[sel])
for col in ("valeur", "habituel"):
    ex[col] = [f"{v * 100:.0f}\u202f% des connexions" if flag else fmt_value(v)
               for v, flag in zip(ex[col], ex.flag, strict=True)]
st.dataframe(ex.drop(columns="flag"), hide_index=True, width="stretch", column_config={
    "feature": "Caractéristique", "valeur": "Dans l'incident (médiane)", "habituel": "Trafic normal",
    "écart": st.column_config.NumberColumn("Écart (σ)", format="%+.1f")})
names = {"autoencoder": "autoencodeur", "behavior": "comportement", "gbm": "classifieur", "deepsad": "Deep SAD"}
comp = f.loc[sel, [f"score_{c}" for c in model.fusion]].median()
st.caption("Surprise médiane par composant : "
           + ", ".join(f"{names.get(k.removeprefix('score_'), k)} {v:.1f}".replace(".", ",") for k, v in comp.items())
           + (". Seuil sur la somme (médiane pendant l'incident) : " if res.adaptive else ". Seuil sur la somme : ")
           + f"{f.loc[sel, 'seuil'].median():.2f}".replace(".", ",") + ".")

st.download_button("Exporter les connexions notées (CSV)", f.drop(columns=["time"]).to_csv(index=False).encode(),
                   file_name=f"{Path(name).stem}_zeroday.csv", icon=":material/download:")
