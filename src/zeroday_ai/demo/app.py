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
from zeroday_ai.demo.analysis import analyze, explain
from zeroday_ai.detector.model import ZeroDayAI
from zeroday_ai.detector.predict import prepare
from zeroday_ai.pcap.flows import PcapError, compute_features, read_packets

EXAMPLES = Path(os.environ.get("ZERODAY_DEMO_DIR", ROOT / "data" / "demo"))   # zeroday-ai demo --download-examples
MIN_REFERENCE = 2000
SENSITIVITY = {"Prudente (0,1 % de fausses alertes)": 0.001,
               "Normale (1 %)": 0.01,
               "Large (5 %)": 0.05}

st.set_page_config(page_title="ZeroDay-AI", page_icon="🛡️", layout="wide",
                   # menu sans les liens vers Streamlit (aide, signalement de bug)
                   menu_items={"Get help": None, "Report a bug": None,
                               "About": "**ZeroDay-AI** : détection d'attaques réseau, y compris jamais vues. "
                                        "Démo d'analyse d'un fichier pcap."})


@st.cache_resource
def load_model():
    path = MODELS / "ZeroDay-AI"
    if not (path / "config.json").exists():
        st.error("Modèle introuvable : lance d'abord `make train` (ou `zeroday-ai train --no-ports`).")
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
    if abs(v) >= 1e6:
        return f"{v:,.0f}".replace(",", " ")
    return f"{v:,.1f}".replace(",", " ").removesuffix(".0")


# ---------------------------------------------------------------- barre latérale
st.sidebar.title("🛡️ ZeroDay-AI")
st.sidebar.caption("Détection d'attaques réseau, y compris jamais vues")
uploaded = st.sidebar.file_uploader("Fichier de capture réseau", type=["pcap", "pcapng", "cap"])
examples = sorted(EXAMPLES.glob("*.pcap")) if EXAMPLES.exists() else []
example = None
if examples and uploaded is None:
    names = ["—"] + [p.name for p in examples]
    wanted = st.query_params.get("exemple")            # lien direct : ?exemple=ddos_hoic_2018-02-21.pcap
    example = st.sidebar.selectbox("…ou un exemple", names, index=names.index(wanted) if wanted in names else 0)
    example = None if example == "—" else EXAMPLES / example
sens = st.sidebar.radio("Sensibilité", list(SENSITIVITY), index=1,
                        help="Taux de fausses alertes visé, mesuré sur le trafic normal de référence.")
with st.sidebar.expander("Adapter au réseau (recommandé)"):
    st.caption("Une capture de trafic **normal** de ton réseau (sans attaque connue), idéalement plusieurs "
               "milliers de connexions. Le seuil d'alerte est alors réglé sur ce trafic, au lieu de celui du "
               "réseau d'entraînement.")
    reference = st.file_uploader("Trafic normal de référence", type=["pcap", "pcapng", "cap"], key="ref")
st.sidebar.markdown("---")
st.sidebar.caption("Le modèle signale les connexions anormales. Le type d'attaque affiché est un profil "
                   "probable, déduit du comportement observé.")

st.title("Analyse d'une capture réseau")
if uploaded is None and example is None:
    st.info("Charge un fichier **.pcap** dans la barre latérale (capture Wireshark ou tcpdump).")
    st.markdown("""
**Ce que fait l'application**
1. Elle reconstitue les **connexions** (flux) de la capture et calcule leurs caractéristiques :
   durées, tailles, débits, et le comportement de chaque machine sur 1 et 5 minutes.
2. Le modèle **ZeroDay-AI** note chaque connexion : un autoencodeur qui connaît le trafic normal,
   et un classifieur entraîné sur des attaques connues.
3. Les connexions anormales sont regroupées en **incidents** (une source qui vise une machine),
   avec un profil d'attaque probable et l'explication de l'alerte.
""")
    st.stop()

data = uploaded.getvalue() if uploaded is not None else example.read_bytes()
name = uploaded.name if uploaded is not None else example.name
model = load_model()

with st.spinner(f"Lecture de {name} et reconstitution des connexions…"):
    try:
        n_packets, flows = extract(data, name)
    except PcapError as e:
        st.error(f"Fichier illisible : {e}")
        st.stop()

if reference is not None:
    with st.spinner("Réglage du seuil sur le trafic de référence…"):
        try:
            _, ref_flows = extract(reference.getvalue(), reference.name)
        except PcapError as e:
            st.error(f"Trafic de référence illisible : {e}")
            st.stop()
        model = calibrated_model(reference.getvalue(), ref_flows)
    if len(ref_flows) < MIN_REFERENCE:
        st.sidebar.warning(f"Seulement {len(ref_flows)} connexions de référence : le seuil sera peu précis "
                           f"(au moins {MIN_REFERENCE} conseillées).")
threshold = model.threshold_for(model.fusion, model.mode, SENSITIVITY[sens])
with st.spinner("Analyse par ZeroDay-AI…"):
    res = analyze(model, flows, threshold)
f, inc = res.flows, res.incidents

# ---------------------------------------------------------------- vue d'ensemble
c = st.columns(5)
c[0].metric("Paquets", f"{n_packets:,}".replace(",", " "))
c[1].metric("Connexions", f"{len(f):,}".replace(",", " "))
c[2].metric("Connexions en alerte", f"{f.alert.sum():,}".replace(",", " "), f"{f.alert.mean():.1%}",
            delta_color="off")
c[3].metric("Incidents", len(inc))
c[4].metric("Durée de la capture", str(f.time.max() - f.time.min()).split(".")[0].replace("0 days ", ""))
st.caption(f"{name} · du {f.time.min():%d/%m/%Y %H:%M} au {f.time.max():%d/%m/%Y %H:%M} (UTC) · "
           f"{f['Source IP'].nunique()} adresses sources")

if inc.empty:
    st.success("Aucune attaque détectée à ce niveau de sensibilité.")
else:
    profiles = inc.groupby("profil").agg(incidents=("incident", "size"), connexions=("flux", "sum"))
    st.subheader("Attaques détectées")
    cols = st.columns(min(len(profiles), 4))
    for col, (p, row) in zip(cols, profiles.sort_values("connexions", ascending=False).iterrows(), strict=False):
        col.error(f"**{p}**  \n{row.incidents} incident(s), {row.connexions:,} connexions".replace(",", " "))

if reference is None:
    st.warning("Le seuil d'alerte vient du réseau d'entraînement (CIC-IDS2017). Sur un autre réseau, une "
               "partie du trafic normal peut être signalée à tort : charge une capture de trafic normal dans "
               "« Adapter au réseau » pour régler le seuil sur ton réseau.", icon="⚠️")
else:
    st.info(f"Seuil réglé sur le trafic normal de référence ({reference.name}).", icon="✅")

# ---------------------------------------------------------------- chronologie
st.subheader("Chronologie")
per_min = (f.assign(minute=f.time.dt.floor("min"))
           .groupby("minute").agg(normal=("alert", lambda a: int((~a).sum())), alerte=("alert", "sum"))
           .reset_index().melt("minute", var_name="type", value_name="connexions"))
per_min["heure"] = per_min.minute.dt.strftime("%H:%M")
ticks = [v for v in (0, 1, 10, 100, 1_000, 10_000, 100_000, 1_000_000) if v <= max(per_min.connexions.max(), 1) * 10]
chart = alt.Chart(per_min).mark_line(point=True, strokeWidth=2).encode(
    x=alt.X("heure:O", title="heure (UTC)", axis=alt.Axis(labelAngle=0, labelOverlap=True)),
    # échelle logarithmique : quelques connexions normales restent visibles à côté de milliers d'alertes
    y=alt.Y("connexions:Q", title="connexions par minute", scale=alt.Scale(type="symlog"),
            axis=alt.Axis(values=ticks, format=",d")),
    color=alt.Color("type:N", scale=alt.Scale(domain=["normal", "alerte"], range=["#4c9be8", "#d62728"]),
                    title=None),
    tooltip=[alt.Tooltip("heure:O", title="minute (UTC)"), "type:N", "connexions:Q"],
).properties(height=260)
st.altair_chart(chart, width="stretch")

if inc.empty:
    st.stop()

# ---------------------------------------------------------------- incidents
st.subheader("Incidents")
show = inc.assign(
    période=inc["début"].dt.strftime("%H:%M:%S") + " → " + inc["fin"].dt.strftime("%H:%M:%S"),
    trajet=inc.source + " → " + inc.destination + ":" + inc.port.astype(str),
)[["incident", "profil", "trajet", "flux", "part_alerte", "période", "raison"]]
st.dataframe(show, hide_index=True, width="stretch", column_config={
    "flux": st.column_config.NumberColumn("connexions en alerte"),
    "part_alerte": st.column_config.ProgressColumn("part de la paire en alerte", format="percent",
                                                   min_value=0, max_value=1),
})

targets = (f[f.alert].groupby("Destination IP")
           .agg(connexions=("alert", "size"), sources=("Source IP", "nunique"))
           .sort_values("connexions", ascending=False).head(10))
left, right = st.columns([1, 2])
left.markdown("**Machines les plus visées**")
left.dataframe(targets, width="stretch")

with right:
    st.markdown("**Pourquoi cette alerte ?**")
    labels = [f"#{r.incident} · {r.profil} · {r.source} → {r.destination}" for r in inc.itertuples()]
    pick = st.selectbox("Incident", range(len(inc)), format_func=lambda i: labels[i], label_visibility="collapsed")
    r = inc.iloc[pick]
    sel = (f.alert & (f["Source IP"] == r.source) & (f["Destination IP"] == r.destination)).to_numpy()
    st.markdown(f"**{r.profil}** : {r.raison}.")
    ex = explain(model, res.features[sel])
    for col in ("valeur", "habituel"):
        ex[col] = [f"{v:.0%} des connexions" if flag else fmt_value(v)
                   for v, flag in zip(ex[col], ex.flag, strict=True)]
    ex = ex.drop(columns="flag")
    st.dataframe(ex, hide_index=True, width="stretch", column_config={
        "feature": "caractéristique", "valeur": "dans l'incident (médiane)", "habituel": "trafic normal",
        "écart": st.column_config.NumberColumn("écart (σ)", format="%+.1f")})
    comp = f.loc[sel, [f"score_{c}" for c in model.fusion]].median()     # composants de la fusion
    st.caption("Surprise médiane par composant : "
               + ", ".join(f"{k.removeprefix('score_')} {v:.1f}" for k, v in comp.items())
               + f" (seuil sur la somme : {res.threshold:.2f})")

st.download_button("Télécharger toutes les connexions notées (CSV)",
                   f.drop(columns=["time"]).to_csv(index=False).encode(), file_name=f"{Path(name).stem}_zeroday.csv")
