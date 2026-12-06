"""Démo : profils d'attaque, regroupement en incidents, explications, application Streamlit."""
import importlib.util

import numpy as np
import pandas as pd
import pytest

from zeroday_ai.common import MODELS, make_transformer
from zeroday_ai.demo.analysis import attack_profile, build_incidents, explain

CTX = ["ctx_src_flows_1m", "ctx_src_dports_1m", "ctx_src_dsts_1m", "ctx_dst_flows_1m", "ctx_dst_srcs_1m",
       "ctx_pair_flows_1m", "ctx_pair_dports_1m"]


def ctx(**kw):
    return pd.Series({c: 1.0 for c in CTX} | {f"ctx_{k}_1m": v for k, v in kw.items()})


@pytest.mark.parametrize("c, port, n_src, expected", [
    (ctx(src_dports=900, pair_dports=900), 80, 1, "Scan de ports"),
    (ctx(src_dsts=50), 445, 1, "Balayage du réseau"),
    (ctx(pair_flows=60), 22, 1, "Force brute SSH"),
    (ctx(dst_flows=9000, pair_flows=900), 80, 10, "Déni de service distribué (DDoS)"),
    (ctx(dst_flows=9000, pair_flows=900), 80, 1, "Déni de service (DoS)"),
    (ctx(dst_flows=9000, pair_flows=1), 445, 10, "Anomalie"),          # sonde isolée vers une cible attaquée
    (pd.concat([ctx(), pd.Series({"ctx_pair_minutes_60m": 45, "ctx_pair_regularity_60m": 0.8,
                                  "ctx_pair_flows_60m": 180})]),
     8080, 1, "Communication de bot possible"),
    (ctx(), 443, 1, "Attaque web possible"),
    (ctx(), 5353, 1, "Anomalie"),
])
def test_attack_profile(c, port, n_src, expected):
    assert attack_profile(c, port, n_src)[0] == expected


def test_build_incidents():
    t = pd.Timestamp("2018-02-21 10:00", tz="UTC")
    flows = pd.DataFrame({
        "Source IP": ["x"] * 4 + ["y"] * 2 + ["z"],
        "Destination IP": ["v"] * 6 + ["w"],
        "Destination Port": [22] * 4 + [80] * 2 + [53],
        "time": [t] * 7,
        "score": [9, 8, 7, 1, 6, 1, 1],
        "alert": [True, True, True, False, True, False, False],
    })
    X = pd.DataFrame({c: 1.0 for c in CTX}, index=flows.index)
    X["ctx_pair_flows_1m"] = 50
    inc = build_incidents(flows, X)
    assert list(inc.source) == ["x", "y"]                  # trié par nombre de connexions en alerte
    assert inc.loc[0, "profil"] == "Force brute SSH"
    assert inc.loc[0, "part_alerte"] == pytest.approx(3 / 4)
    assert build_incidents(flows.assign(alert=False), X).empty


class _Model:
    """Juste ce qu'utilise explain() : features et transformateur appris sur du « normal »."""

    def __init__(self):
        rng = np.random.default_rng(0)
        self.features = ["ctx_dst_flows_1m", "Flow Duration", "PSH Flag Count", "Fwd PSH Flags"]
        normal = np.c_[rng.poisson(30, 5000), rng.exponential(1e5, 5000), rng.random(5000) < 0.25,
                       rng.random(5000) < 0.25].astype(np.float32)
        self.tf = make_transformer().fit(normal)


def test_explain():
    m = _Model()
    attack = np.tile([9000, 1e5, 1, 1], (20, 1)).astype(np.float32)
    ex = explain(m, attack, top=3)
    assert ex.iloc[0]["feature"] == "connexions reçues par la destination en 1 min"
    assert ex.iloc[0]["valeur"] == 9000 and ex.iloc[0]["écart"] > 3
    flag = ex[ex.flag].iloc[0]
    assert flag["feature"] == "drapeau TCP SYN sur le premier paquet"      # nom réel, pas « PSH »
    assert flag["valeur"] == 1 and flag["habituel"] == pytest.approx(0.25, abs=0.03)
    assert ex.feature.is_unique                                          # « Fwd PSH Flags » non répété


@pytest.mark.skipif(not (MODELS / "ZeroDay-AI" / "config.json").exists(), reason="modèle entraîné absent")
def test_app_runs_on_a_capture(tmp_path, monkeypatch):
    """L'application complète tourne sur une capture (scan de ports synthétique)."""
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    from test_pcap import T0, tcp, write_pcap

    pk = []
    for i, port in enumerate(range(1, 400)):
        pk.append((T0 + i * 0.01, tcp("10.0.0.9", "10.0.0.2", 40000, port, 0x02)))
        pk.append((T0 + i * 0.01 + 0.001, tcp("10.0.0.2", "10.0.0.9", port, 40000, 0x14)))
    demo = tmp_path / "demo"
    demo.mkdir()
    write_pcap(demo / "scan.pcap", pk)
    monkeypatch.setenv("ZERODAY_DEMO_DIR", str(demo))
    app_file = importlib.util.find_spec("zeroday_ai.demo.app").origin     # sans l'importer (il s'exécuterait)
    at = AppTest.from_file(app_file, default_timeout=120)
    at.run()
    assert not at.exception
    at.sidebar.selectbox[0].select("scan.pcap").run()
    assert not at.exception
    page = " ".join(str(getattr(e, "value", "")) for e in at.main)
    assert "Connexions" in page and ">399<" in page
    assert "Scan de ports" in page


@pytest.mark.skipif(not (MODELS / "ZeroDay-AI" / "config.json").exists(), reason="modèle entraîné absent")
def test_app_explains_unreadable_file(tmp_path, monkeypatch):
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    demo = tmp_path / "demo"
    demo.mkdir()
    (demo / "abime.pcap").write_bytes(b"ceci n'est pas une capture" * 4)
    monkeypatch.setenv("ZERODAY_DEMO_DIR", str(demo))
    at = AppTest.from_file(importlib.util.find_spec("zeroday_ai.demo.app").origin, default_timeout=120)
    at.run()
    at.sidebar.selectbox[0].select("abime.pcap").run()
    assert not at.exception
    page = " ".join(str(getattr(e, "value", "")) for e in at.main)
    assert "Fichier illisible" in page


@pytest.mark.skipif(not (MODELS / "ZeroDay-AI" / "config.json").exists(), reason="modèle entraîné absent")
def test_app_adaptive_threshold_on_short_capture(tmp_path, monkeypatch):
    """Seuil adaptatif activé sur une capture de quelques secondes : pas d'erreur, et c'est expliqué."""
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    from test_pcap import T0, tcp, write_pcap

    pk = []
    for i, port in enumerate(range(1, 300)):
        pk.append((T0 + i * 0.01, tcp("10.0.0.9", "10.0.0.2", 40000, port, 0x02)))
        pk.append((T0 + i * 0.01 + 0.001, tcp("10.0.0.2", "10.0.0.9", port, 40000, 0x14)))
    demo = tmp_path / "demo"
    demo.mkdir()
    write_pcap(demo / "court.pcap", pk)
    monkeypatch.setenv("ZERODAY_DEMO_DIR", str(demo))
    at = AppTest.from_file(importlib.util.find_spec("zeroday_ai.demo.app").origin, default_timeout=120)
    at.run()
    at.sidebar.toggle[0].set_value(True).run()
    at.sidebar.selectbox[0].select("court.pcap").run()
    assert not at.exception
    page = " ".join(str(getattr(e, "value", "")) for e in at.main)
    assert "moins de 30 minutes" in page
