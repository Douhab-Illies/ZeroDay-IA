import pandas as pd
import pytest

from zeroday_ai.context import WARMUP, WINDOWS, add_context_features, parse_timestamp


@pytest.mark.parametrize("ts, minute", [
    ("5/7/2017 1:30", 13 * 60 + 30),     # 12 h sans AM/PM : 1:30 = 13 h 30
    ("5/7/2017 5:02", 17 * 60 + 2),
    ("5/7/2017 9:05", 9 * 60 + 5),
    ("5/7/2017 12:59", 12 * 60 + 59),
    ("03/07/2017 08:55:58", 8 * 60 + 55),  # format du lundi, avec secondes
])
def test_parse_timestamp_cic_hours(ts, minute):
    date, m = parse_timestamp(pd.Series([ts]))
    assert m[0] == minute
    assert date[0] == ts.split()[0]


def test_parse_timestamp_without_hour_fix():
    _, m = parse_timestamp(pd.Series(["5/7/2017 1:30"]), cic_hour_fix=False)
    assert m[0] == 90


def _flows(rows):
    return pd.DataFrame(rows, columns=["Timestamp", "Source IP", "Destination IP", "Destination Port"])


@pytest.fixture
def scenario():
    scan = [("6/7/2017 1:30", "10.0.0.1", "10.0.0.2", port) for port in range(1, 101)]
    later = [("6/7/2017 1:33", "10.0.0.1", "10.0.0.2", 80)]        # même fenêtre de 5 min, autre minute
    normal = [("6/7/2017 9:05", "10.0.0.3", "10.0.0.4", 443)] * 3
    other_day = [("7/7/2017 1:30", "10.0.0.1", "10.0.0.2", 22)]   # même heure, autre jour
    return add_context_features(_flows(scan + later + normal + other_day))


def test_all_context_columns_created(scenario):
    ctx = [c for c in scenario.columns if c.startswith("ctx_")]
    assert len(ctx) == 7 * len(WINDOWS) + 5      # + persistance (3) et nouveauté (2)
    assert all(scenario[c].dtype == "float32" for c in ctx)


def test_port_scan_is_visible(scenario):
    scan = scenario.iloc[:100]
    assert (scan.ctx_src_dports_1m == 100).all()
    assert (scan.ctx_pair_dports_1m == 100).all()
    assert (scan.ctx_src_dsts_1m == 1).all()


def test_windows(scenario):
    later = scenario.iloc[100]
    assert later.ctx_src_flows_1m == 1           # seul dans sa minute
    assert later.ctx_src_flows_5m == 101         # regroupé avec le scan sur 5 min


def test_normal_traffic(scenario):
    normal = scenario.iloc[101:104]
    assert (normal.ctx_src_flows_1m == 3).all()
    assert (normal.ctx_src_dports_1m == 1).all()
    assert (normal.ctx_dst_srcs_1m == 1).all()


def test_days_are_separated(scenario):
    assert scenario.iloc[104].ctx_src_flows_5m == 1


def _at(minute, src, dst, port=8080):
    return (f"7/7/2017 {9 + minute // 60}:{minute % 60:02d}", src, dst, port)


def test_persistence_beacon_vs_burst():
    beacon = [_at(m, "10.0.0.5", "1.2.3.4") for m in range(0, 60, 2)]         # toutes les 2 min, 1 h
    burst = [_at(m, "10.0.0.6", "5.6.7.8", 443) for m in (0, 1, 2, 30, 31, 59) for _ in range(20)]
    lone = [_at(10, "10.0.0.7", "9.9.9.9", 53)] * 2
    f = add_context_features(_flows(beacon + burst + lone))
    b, r, o = f.iloc[0], f.iloc[len(beacon)], f.iloc[-1]
    assert b.ctx_pair_flows_60m == 30 and b.ctx_pair_minutes_60m == 30
    assert b.ctx_pair_regularity_60m == pytest.approx(1.0)                     # écarts constants
    assert r.ctx_pair_flows_60m == 120 and r.ctx_pair_minutes_60m == 6
    assert 0 < r.ctx_pair_regularity_60m < 0.6                                  # rafales irrégulières
    assert o.ctx_pair_minutes_60m == 1 and o.ctx_pair_regularity_60m == 0       # trop peu pour juger


def test_novelty_after_warmup():
    usual = [_at(m, "10.0.0.5", "10.0.0.1", 445) for m in range(0, 120, 5)]   # contact habituel
    late = [_at(WARMUP + 10, "10.0.0.5", f"10.0.0.{h}", 445) for h in (20, 21, 22)]
    early = [_at(5, "10.0.0.5", "10.0.0.9", 445)]                              # pendant l'échauffement
    again = [_at(WARMUP + 20, "10.0.0.5", "10.0.0.20", 445)]                   # déjà vue à WARMUP + 10
    f = add_context_features(_flows(usual + late + early + again))
    n = len(usual)
    assert f.ctx_new_pair.iloc[:n].sum() == 0
    assert (f.ctx_new_pair.iloc[n:n + 3] == 1).all()
    assert f.ctx_new_pair.iloc[n + 3] == 0 and f.ctx_new_pair.iloc[n + 4] == 0
    assert f.ctx_src_new_dsts_60m.iloc[n] == 3                                 # 3 nouvelles dans l'heure
    assert f.ctx_src_new_dsts_60m.iloc[n + 3] == 0                             # heure de l'échauffement


def test_short_capture_has_no_novelty():
    f = add_context_features(_flows([_at(m, "10.0.0.5", f"10.0.0.{m}", 22) for m in range(10)]))
    assert (f.ctx_new_pair == 0).all() and (f.ctx_src_new_dsts_60m == 0).all()
