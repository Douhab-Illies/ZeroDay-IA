"""Test sur CTU-13 : étiquetage des connexions, classement des machines, découpage d'un pcapng."""
import dpkt
import numpy as np
import pandas as pd
from test_pcap import T0, tcp

from zeroday_ai.demo.examples import trim_pcap
from zeroday_ai.detector.ctu13 import MIN_HOST_FLOWS, host_ranking, label_flows


def test_label_flows():
    flows = pd.DataFrame({"Source IP": ["147.32.84.165", "8.8.8.8", "147.32.84.170", "147.32.1.1"],
                          "Destination IP": ["1.2.3.4", "147.32.84.165", "147.32.84.165", "147.32.80.9"]})
    lab = label_flows(flows, ["147.32.84.165"], ["147.32.84.170", "147.32.80.9"])
    assert list(lab) == ["botnet", "botnet", "botnet", "normal"]     # le botnet l'emporte sur « normal »
    assert label_flows(flows.iloc[[1]].assign(**{"Source IP": "9.9.9.9", "Destination IP": "7.7.7.7"}),
                       ["147.32.84.165"], [])[0] == "fond"


def test_host_ranking():
    n = MIN_HOST_FLOWS
    src = np.array(["147.32.0.1"] * n + ["147.32.0.2"] * n + ["147.32.0.3"] * 10 + ["8.8.8.8"] * n)
    alert = np.r_[np.full(n, 0.3) > np.linspace(0, 1, n), np.zeros(n, bool), np.ones(10, bool), np.ones(n, bool)]
    r = host_ranking(alert, src, ["147.32.0.2"])
    assert r["n_hosts"] == 2                 # 147.32.0.3 a trop peu de connexions, 8.8.8.8 n'est pas local
    assert r["rank"] == 2 and r["top"][0][0] == "147.32.0.1"
    assert host_ranking(alert, src, ["147.32.9.9"])["rank"] is None


def test_trim_reads_pcapng(tmp_path):
    src = tmp_path / "cap.pcapng"
    with open(src, "wb") as f:
        w = dpkt.pcapng.Writer(f)
        for i in range(10):
            w.writepkt(tcp("10.0.0.1", "10.0.0.2", 1000, 80, 0x02), ts=T0 + i)
    out = tmp_path / "out.pcap"
    with open(src, "rb") as s, open(out, "wb") as d:
        assert trim_pcap(s, d, T0 + 2, T0 + 5) == 3
    with open(out, "rb") as f:
        assert [round(ts - T0) for ts, _ in dpkt.pcap.Reader(f)] == [2, 3, 4]


def test_host_ranking_several_infected():
    n = MIN_HOST_FLOWS
    hosts = ["147.32.0.1", "147.32.0.2", "147.32.0.3", "147.32.0.4"]
    rates = [0.5, 0.1, 0.4, 0.0]                       # .1 et .3 infectées, aux deux premiers rangs
    src = np.repeat(hosts, n)
    alert = np.concatenate([np.arange(n) < r * n for r in rates])
    r = host_ranking(alert, src, ["147.32.0.1", "147.32.0.3"])
    assert r["ranks"] == [1, 2] and r["infected_in_top"] == 2
    r = host_ranking(alert, src, ["147.32.0.1", "147.32.0.4"])
    assert r["ranks"] == [1, 4] and r["infected_in_top"] == 1


def test_scenario_table():
    from zeroday_ai.detector.ctu13 import CTU13
    assert len(CTU13) == 13 and CTU13[13][0] == "capture20110815-3"
    assert len(CTU13[9][2]) == 10 and len(CTU13[12][2]) == 3
    assert all(inf[0] == "147.32.84.165" for _, _, inf in CTU13.values())


def test_trim_stops_on_cut_capture(tmp_path):
    src = tmp_path / "cap.pcapng"
    with open(src, "wb") as f:
        w = dpkt.pcapng.Writer(f)
        for i in range(10):
            w.writepkt(tcp("10.0.0.1", "10.0.0.2", 1000, 80, 0x02), ts=T0 + i)
    src.write_bytes(src.read_bytes()[:-30])           # dernier paquet coupé
    with open(src, "rb") as s, open(tmp_path / "out.pcap", "wb") as d:
        assert trim_pcap(s, d, T0, T0 + 100) == 9
