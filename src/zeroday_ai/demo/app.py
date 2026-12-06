"""ZeroDay-AI web demo: load a pcap file, the application shows the detected attacks.

Launch: zeroday-ai demo   (or make demo)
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
SENSITIVITY = {"Strict": 0.001, "Normal": 0.01, "Broad": 0.05}

st.set_page_config(page_title="ZeroDay-AI", page_icon=":material/shield:", layout="wide",
                   # menu without the links to Streamlit (help, bug report)
                   menu_items={"Get help": None, "Report a bug": None,
                               "About": "**ZeroDay-AI**: network attack detection, including never-seen attacks. "
                                        "Demo that analyzes a pcap file."})


@st.cache_resource
def load_model():
    path = MODELS / "ZeroDay-AI"
    if not (path / "config.json").exists():
        ui.error("Model not found", "Train the model first with make train, then restart the demo.")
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
    """Copy of the model whose calibration and threshold are redone on normal reference traffic."""
    m = copy.copy(load_model())             # calibrate() replaces calib, val_ref and threshold
    m.calibrate(prepare(ref_flows.copy(), m.features, hour_fix=False))
    return m


def fmt_value(v: float) -> str:
    return (f"{v:,.0f}" if abs(v) >= 1e6 else f"{v:,.1f}").removesuffix(".0")


def fmt_int(n) -> str:
    return f"{int(n):,}"


def duration(td) -> str:
    s = int(td.total_seconds())
    return f"{s // 3600} h {s % 3600 // 60:02d} min" if s >= 3600 else f"{s // 60} min {s % 60:02d} s"


ui.inject_css()

# ---------------------------------------------------------------- sidebar
ui.brand()
st.sidebar.subheader("Capture")
uploaded = st.sidebar.file_uploader(".pcap or .pcapng file", type=["pcap", "pcapng", "cap"])
examples = sorted(EXAMPLES.glob("*.pcap")) if EXAMPLES.exists() else []
example = None
if examples and uploaded is None:
    names = ["None"] + [p.name for p in examples]
    wanted = st.query_params.get("example")            # direct link: ?example=ddos_hoic_2018-02-21.pcap
    example = st.sidebar.selectbox("Or an example", names, index=names.index(wanted) if wanted in names else 0)
    example = None if example == "None" else EXAMPLES / example
st.sidebar.subheader("Sensitivity")
sens = st.sidebar.segmented_control("Sensitivity", list(SENSITIVITY), default="Normal",
                                    label_visibility="collapsed") or "Normal"
st.sidebar.caption("Normal traffic wrongly flagged: 0.1%, 1% or 5%.")
adaptive = st.sidebar.toggle("Adaptive threshold", help="The threshold is recomputed every minute on the previous "
                             "3 hours of the capture, to follow changes in normal traffic. Useful for captures "
                             "longer than one hour.")
st.sidebar.subheader("Reference traffic")
reference = st.sidebar.file_uploader("Capture of normal traffic from your network", type=["pcap", "pcapng", "cap"],
                                     key="ref", help="The alert threshold is then set on this traffic, instead "
                                     "of the training network's. A few thousand connections are enough.")

# ---------------------------------------------------------------- empty state
if uploaded is None and example is None:
    st.title("Analyze a network capture")
    st.html('<p class="zd-muted" style="max-width:640px">Load a capture recorded with Wireshark or '
            'tcpdump. The application finds the anomalous connections, groups them by attacker and '
            'explains each alert.</p>')
    ui.steps([
        ("Connection rebuilding", "Durations, sizes, throughputs, and the behavior of each host "
                                  "over 1 minute, 5 minutes and 1 hour."),
        ("Scoring by ZeroDay-AI", "Two autoencoders that know normal traffic, and a classifier "
                                  "trained on known attacks."),
        ("Grouping into incidents", "One source targeting one host, with a likely profile and the "
                                    "characteristics that triggered the alert."),
    ])
    if examples:
        st.subheader("Examples")
        for p in examples:
            if st.button(p.name, key=f"ex-{p.name}", icon=":material/description:"):
                st.query_params["example"] = p.name
                st.rerun()
    else:
        ui.note("No example yet: <strong>make demo-data</strong> downloads two captures of real "
                "attacks (DDoS, SSH brute force).")
    st.stop()

data = uploaded.getvalue() if uploaded is not None else example.read_bytes()
name = uploaded.name if uploaded is not None else example.name
model = load_model()

loading = st.empty()
ui.skeleton(loading, f"Reading {name}…")
try:
    n_packets, flows = extract(data, name)
except PcapError as e:
    loading.empty()
    ui.error("Unreadable file", f"{name}: {e}. Check that it is a .pcap or .pcapng capture.")
    st.stop()

if reference is not None:
    ui.skeleton(loading, "Setting the threshold on the reference traffic…")
    try:
        _, ref_flows = extract(reference.getvalue(), reference.name)
    except PcapError as e:
        loading.empty()
        ui.error("Unreadable reference traffic", f"{reference.name}: {e}.")
        st.stop()
    model = calibrated_model(reference.getvalue(), ref_flows)
threshold = model.threshold_for(model.fusion, model.mode, SENSITIVITY[sens])
ui.skeleton(loading, "Analyzing the connections…")
res = analyze(model, flows, threshold, adaptive=adaptive, target_fpr=SENSITIVITY[sens])
loading.empty()
f, inc = res.flows, res.incidents

# ---------------------------------------------------------------- overview
st.html(f'<div class="zd-title" role="heading" aria-level="1">{ui.escape(name)}</div>')
st.html(f'<div class="zd-meta">{f.time.min():%Y-%m-%d, %H:%M} – {f.time.max():%H:%M} UTC · '
        f'{duration(f.time.max() - f.time.min())} · {fmt_int(f["Source IP"].nunique())} source addresses</div>')
n_alert = int(f.alert.sum())
ui.stats([
    ("Packets", fmt_int(n_packets), None, False),
    ("Connections", fmt_int(len(f)), None, False),
    ("In alert", fmt_int(n_alert), f"{f.alert.mean():.1%}", n_alert > 0),
    ("Incidents", fmt_int(len(inc)), None, len(inc) > 0),
])
if res.adaptive:
    span = f.time.max() - f.time.min()
    if span < pd.Timedelta(minutes=31):
        ui.note("Adaptive threshold: the capture lasts less than 30 minutes, and at least 30 minutes of "
                "history are needed to recompute it. The threshold stays fixed.", kind="info")
    else:
        lo, hi = (f"{v:.2f}" for v in (f.threshold.min(), f.threshold.max()))
        ui.note(f"Adaptive threshold: recomputed every minute, between <strong>{lo}</strong> and "
                f"<strong>{hi}</strong> depending on the time.", kind="check")
if reference is None:
    ui.note("Threshold learned on the training network (CIC-IDS2017). On another network, part of the "
            "normal traffic may be flagged: add a <strong>reference traffic</strong> in the sidebar to "
            "set the threshold.")
else:
    ui.note(f"Threshold set on <strong>{ui.escape(reference.name)}</strong> ({fmt_int(len(ref_flows))} "
            "connections).", kind="check")
    if len(ref_flows) < MIN_REFERENCE:
        ui.note(f"Only {fmt_int(len(ref_flows))} reference connections: the threshold is imprecise. "
                f"At least {fmt_int(MIN_REFERENCE)} are recommended.", kind="alert")

st.subheader("Detected attacks")
if inc.empty:
    ui.empty("No connection above the threshold. Switch to the Broad sensitivity to see borderline cases.")
else:
    rows = []
    for p, g in inc.groupby("profile"):
        targets = g.destination.value_counts()
        rows.append({
            "profile": p, "incidents": fmt_int(len(g)), "connections": fmt_int(g.flows.sum()), "n": g.flows.sum(),
            "targets": f"{targets.index[0]}" + (f" and {len(targets) - 1} other(s)" if len(targets) > 1 else ""),
            "period": f"{g['start'].min():%H:%M:%S} – {g['end'].max():%H:%M:%S}",
        })
    ui.attack_list(sorted(rows, key=lambda r: -r["n"]))

# ---------------------------------------------------------------- timeline
st.subheader("Timeline")
per_min = (f.assign(minute=f.time.dt.floor("min"))
           .groupby("minute").agg(normal=("alert", lambda a: int((~a).sum())), alert=("alert", "sum"))
           .reset_index().melt("minute", var_name="type", value_name="connections"))
per_min["hour"] = per_min.minute.dt.strftime("%H:%M")
ticks = [v for v in (0, 1, 10, 100, 1_000, 10_000, 100_000, 1_000_000) if v <= max(per_min.connections.max(), 1) * 10]
chart = alt.Chart(per_min).mark_line(strokeWidth=1.5, interpolate="monotone").encode(
    x=alt.X("hour:O", title=None, axis=alt.Axis(labelAngle=0, labelOverlap=True)),
    # log scale: a few normal connections stay visible next to thousands of alerts
    y=alt.Y("connections:Q", title="connections per minute", scale=alt.Scale(type="symlog"),
            axis=alt.Axis(values=ticks, format=",d")),
    color=alt.Color("type:N", scale=alt.Scale(domain=["normal", "alert"], range=["#A1A1AA", ui.ALERT]),
                    title=None),
    tooltip=[alt.Tooltip("hour:O", title="minute (UTC)"), alt.Tooltip("type:N", title="type"),
             alt.Tooltip("connections:Q", format=",d")],
).properties(height=220)
st.altair_chart(ui.chart_theme(chart), width="stretch")

if inc.empty:
    st.stop()

# ---------------------------------------------------------------- incidents
st.subheader("Incidents")
show = inc.assign(
    period=inc["start"].dt.strftime("%H:%M:%S") + " – " + inc["end"].dt.strftime("%H:%M:%S"),
    path=inc.source + " → " + inc.destination + ":" + inc.port.astype(str),
)[["incident", "profile", "path", "flows", "alert_share", "period", "reason"]]
st.dataframe(show, hide_index=True, width="stretch", height=min(38 + 35 * len(show), 360), column_config={
    "incident": st.column_config.NumberColumn("No.", width="small"),
    "profile": "Profile", "path": "Source → target", "period": "Period (UTC)", "reason": "Reason",
    "flows": st.column_config.NumberColumn("In alert"),
    "alert_share": st.column_config.ProgressColumn("Share of the pair", format="percent",
                                                   min_value=0, max_value=1),
})

st.subheader("Incident details")
labels = [f"No. {r.incident} · {r.profile} · {r.source} → {r.destination}" for r in inc.itertuples()]
pick = st.selectbox("Incident", range(len(inc)), format_func=lambda i: labels[i], label_visibility="collapsed")
r = inc.iloc[pick]
sel = (f.alert & (f["Source IP"] == r.source) & (f["Destination IP"] == r.destination)).to_numpy()
st.html(f'<p class="zd-muted"><span style="color:var(--ink);font-weight:500">{ui.escape(r.profile)}</span>: '
        f'{ui.escape(r.reason)}.</p>')
ex = explain(model, res.features[sel])
for col in ("value", "usual"):
    ex[col] = [f"{v * 100:.0f}% of connections" if flag else fmt_value(v)
               for v, flag in zip(ex[col], ex.flag, strict=True)]
st.dataframe(ex.drop(columns="flag"), hide_index=True, width="stretch", column_config={
    "feature": "Characteristic", "value": "In the incident (median)", "usual": "Normal traffic",
    "deviation": st.column_config.NumberColumn("Deviation (σ)", format="%+.1f")})
names = {"autoencoder": "autoencoder", "behavior": "behavior", "gbm": "classifier", "deepsad": "Deep SAD"}
comp = f.loc[sel, [f"score_{c}" for c in model.fusion]].median()
st.caption("Median surprise per component: "
           + ", ".join(f"{names.get(k.removeprefix('score_'), k)} {v:.1f}" for k, v in comp.items())
           + (". Threshold on the sum (median during the incident): " if res.adaptive else ". Threshold on the sum: ")
           + f"{f.loc[sel, 'threshold'].median():.2f}.")

st.download_button("Export the scored connections (CSV)", f.drop(columns=["time"]).to_csv(index=False).encode(),
                   file_name=f"{Path(name).stem}_zeroday.csv", icon=":material/download:")
