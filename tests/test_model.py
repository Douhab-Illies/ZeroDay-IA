import numpy as np
import pytest
import torch

from zeroday_ai.detector.model import Calibrator, ZeroDayAI


def test_calibrator_bounds_and_monotony():
    cal = Calibrator(np.arange(100))
    s = cal(np.array([-1, 0, 50, 98.5, 1000]))
    assert s[0] == 0                                 # moins anormal que tout le bénin
    assert s[-1] == pytest.approx(np.log10(101))     # plus anormal que tout le bénin
    assert np.all(np.diff(s) >= 0)


def test_fuse():
    S = {"a": np.array([1.0, 2.0]), "b": np.array([3.0, 0.0])}
    np.testing.assert_array_equal(ZeroDayAI.fuse(S, ["a", "b"], "sum"), [4, 2])
    np.testing.assert_array_equal(ZeroDayAI.fuse(S, ["a", "b"], "max"), [3, 2])


def test_invalid_mode():
    with pytest.raises(AssertionError):
        ZeroDayAI(["f"], mode="mean")


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    """Un ZeroDay-AI complet entraîné en quelques secondes sur CPU.

    Comme le vrai trafic, le bénin a des features corrélées (40 features issues de 4 facteurs) :
    une attaque inconnue casse ces corrélations, ce que l'autoencodeur repère.
    """
    rng = np.random.default_rng(0)
    mixing = rng.normal(0, 1, (4, 40))

    def benign(n):
        return (rng.normal(0, 1, (n, 4)) @ mixing + rng.normal(0, 0.1, (n, 40))).astype(np.float32)

    known, unseen = benign(400), benign(200)
    known[:, :3] += 8          # attaques connues : décalées sur les features 0-2
    unseen[:, 20:23] += 8      # attaques jamais vues : sur d'autres features
    # La surprise d'un composant plafonne à log10(n + 1), n = moitié du bénin de validation : il faut
    # assez de bénin pour qu'un seul composant très sûr puisse dépasser le seuil (comme sur les vraies données).
    data = {"b_train": benign(3000), "b_val": benign(20_000), "b_test": benign(2000), "known": known, "unseen": unseen}

    torch.manual_seed(0)
    model = ZeroDayAI([f"f{i}" for i in range(40)], fusion=["autoencoder", "gbm"], mode="sum",
                      device=torch.device("cpu"), log=lambda *_: None)
    model.fit_unsupervised(data["b_train"], data["b_val"], epochs=20, bs=128)
    model.fit_supervised(data["b_train"], data["known"], epochs=1, bs=256, attack_bs=64, gbm_benign=2000)
    model.calibrate(data["b_val"])
    return model, data, tmp_path_factory.mktemp("model")


def test_false_positive_rate_near_target(trained):
    model, data, _ = trained
    alert, _, _ = model.predict(data["b_test"])
    assert alert.mean() < 0.03                        # cible : 1 %


def test_detects_known_attacks(trained):
    model, data, _ = trained
    alert, _, _ = model.predict(data["known"])
    assert alert.mean() > 0.95


def test_detects_unseen_attacks(trained):
    """L'autoencodeur repère une anomalie que le classifieur n'a jamais vue."""
    model, data, _ = trained
    alert, _, S = model.predict(data["unseen"])
    assert alert.mean() > 0.9
    assert set(S) == {"autoencoder", "deepsad", "gbm"}


def test_save_load_roundtrip(trained):
    model, data, path = trained
    model.save(path)
    loaded = ZeroDayAI.load(path, device=torch.device("cpu"))
    assert loaded.fusion == model.fusion and loaded.mode == model.mode
    assert loaded.threshold == pytest.approx(model.threshold)
    X = np.vstack([data["b_test"][:100], data["unseen"][:50]])
    np.testing.assert_allclose(loaded.score(X), model.score(X), rtol=1e-5)
    # Les surprises de référence sont sauvegardées : on retrouve le seuil et on peut en choisir d'autres
    assert loaded.threshold_for(loaded.fusion, loaded.mode) == pytest.approx(model.threshold)
    assert loaded.expected_fpr(loaded.threshold) == pytest.approx(model.target_fpr, abs=2e-3)
    assert loaded.threshold_for(loaded.fusion, loaded.mode, target_fpr=0.001) > loaded.threshold
