import numpy as np
import pandas as pd
import pytest

from zeroday_ai.common import _signed_log1p, make_transformer
from zeroday_ai.detector.data import PORT_GROUPS, add_port_features, balanced_attack_index, variant_tag


def test_signed_log_is_odd_and_handles_negatives():
    x = np.array([-1000.0, -1.0, 0.0, 1.0, 1000.0])
    y = _signed_log1p(x)
    np.testing.assert_allclose(y, -y[::-1])
    assert y[2] == 0


def test_transformer_output(rng):
    X = rng.lognormal(0, 3, (500, 4)).astype(np.float32)
    X[:, 0] *= -1
    tf = make_transformer().fit(X)
    out = tf.transform(np.vstack([X, np.full((1, 4), 1e30, np.float32)]))
    assert out.dtype == np.float32
    assert out.max() <= 10 and out.min() >= -10      # écrêtage, même pour une valeur extrême
    np.testing.assert_allclose(out[:500].mean(axis=0), 0, atol=1e-4)


@pytest.mark.parametrize("port, group", [
    (21, "port_ftp"), (22, "port_ssh"), (53, "port_dns"), (80, "port_http"), (8080, "port_http"),
    (443, "port_https"), (445, "port_smb_netbios"), (25, "port_mail"),
    (500, "port_other_wellknown"), (5000, "port_registered"), (60000, "port_dynamic"),
])
def test_port_groups(port, group):
    df = add_port_features(pd.DataFrame({"Destination Port": [port], "x": [1.0]}))
    groups = [c for c in df.columns if c.startswith("port_")]
    assert "Destination Port" not in df.columns
    assert df[group].iloc[0] == 1
    assert df[groups].sum(axis=1).iloc[0] == 1     # exactement une catégorie par flux
    assert len(groups) == len(PORT_GROUPS) + 3


def test_balanced_attack_index():
    labels = np.array(["DoS"] * 1000 + ["Bot"] * 10)
    idx = balanced_attack_index(labels, cap=100)
    assert (labels[idx] == "DoS").sum() == 100
    assert (labels[idx] == "Bot").sum() == 10       # les petites classes sont gardées en entier
    assert np.all(np.diff(idx) > 0)
    np.testing.assert_array_equal(idx, balanced_attack_index(labels, cap=100))   # déterministe


@pytest.mark.parametrize("context, ports, tag", [
    (True, True, ""), (True, False, "_noports"), (False, True, "_noctx"), (False, False, "_noctx_noports"),
])
def test_variant_tag(context, ports, tag):
    assert variant_tag(context, ports) == tag
