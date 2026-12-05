import json

import numpy as np
import pandas as pd
import pytest

import zeroday_ai.evaluate as evaluate
from zeroday_ai import __version__
from zeroday_ai.cli import COMMANDS, main
from zeroday_ai.detector.predict import prepare


# ---------------------------------------------------------------- évaluation
def test_evaluate_scores(rng, tmp_path, monkeypatch):
    monkeypatch.setattr(evaluate, "RESULTS", tmp_path)
    val = rng.normal(0, 1, 20_000)
    test = np.r_[rng.normal(0, 1, 10_000), rng.normal(6, 1, 600)]
    meta = pd.DataFrame({
        "Label": ["BENIGN"] * 10_000 + ["DDoS"] * 300 + ["PortScan"] * 300,
        "Family": ["BENIGN"] * 10_000 + ["DDoS"] * 300 + ["PortScan"] * 300,
        "Day": "Friday",
    })
    overall, per_attack = evaluate.evaluate_scores("toy", val, test, meta, target_fpr=0.01)

    assert overall["test_fpr"] == pytest.approx(0.01, abs=0.004)
    assert overall["detection_rate"] > 0.99
    cm = overall["confusion_matrix"]
    assert sum(cm.values()) == len(test)
    assert cm["FP"] + cm["TN"] == 10_000
    assert set(per_attack.attack) == {"DDoS", "PortScan"}
    for name in ("toy_metrics.json", "toy_roc.png", "toy_confusion.png"):
        assert (tmp_path / name).exists()
    assert json.loads((tmp_path / "toy_metrics.json").read_text())["overall"]["roc_auc"] > 0.99


# ---------------------------------------------------------------- préparation d'un CSV à analyser
def _raw():
    return pd.DataFrame({
        " Source IP": ["10.0.0.1", "10.0.0.1", "10.0.0.3"],
        " Destination IP": ["10.0.0.2"] * 3,
        " Timestamp": ["6/7/2017 1:30"] * 3,
        " Destination Port": [80, 81, 443],
        " Flow Duration": [100.0, np.inf, -5.0],
    })


def test_prepare_builds_features_in_order():
    X = prepare(_raw(), ["port_https", "Flow Duration", "ctx_src_dports_1m"])
    assert X.dtype == np.float32 and X.shape == (3, 3)
    np.testing.assert_array_equal(X[:, 0], [0, 0, 1])
    np.testing.assert_array_equal(X[:, 1], [100, 0, 0])   # Inf -> 0, négatif -> 0
    np.testing.assert_array_equal(X[:, 2], [2, 2, 1])


def test_prepare_requires_context_columns():
    with pytest.raises(SystemExit, match="contexte"):
        prepare(_raw().drop(columns=[" Timestamp"]), ["ctx_src_flows_1m"])


def test_prepare_reports_missing_features():
    with pytest.raises(SystemExit, match="manquantes"):
        prepare(_raw(), ["Flow Duration", "Total Fwd Packets"])


# ---------------------------------------------------------------- commande zeroday-ai
def test_cli_usage(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert all(name in out for name in COMMANDS)


def test_cli_version(capsys):
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == __version__


def test_cli_unknown_command(capsys):
    assert main(["nimporte"]) == 2
    assert "Commande inconnue" in capsys.readouterr().err


@pytest.mark.parametrize("command", list(COMMANDS))
def test_cli_subcommand_help(command, capsys):
    with pytest.raises(SystemExit) as exc:
        main([command, "--help"])
    assert exc.value.code == 0
    assert f"zeroday-ai {command}" in capsys.readouterr().out
