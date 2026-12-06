import numpy as np
import pytest
import torch

from zeroday_ai.detector.model import Calibrator, ZeroDayAI


def test_calibrator_bounds_and_monotony():
    cal = Calibrator(np.arange(100))
    s = cal(np.array([-1, 0, 50, 98.5, 1000]))
    assert s[0] == 0                                 # less anomalous than all the benign traffic
    assert s[-1] == pytest.approx(np.log10(101))     # more anomalous than all the benign traffic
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
    """A full ZeroDay-AI trained in a few seconds on CPU.

    Like real traffic, the benign traffic has correlated features (40 features from 4 factors):
    an unknown attack breaks these correlations, which the autoencoder spots.
    """
    rng = np.random.default_rng(0)
    mixing = rng.normal(0, 1, (4, 40))

    def benign(n):
        return (rng.normal(0, 1, (n, 4)) @ mixing + rng.normal(0, 0.1, (n, 40))).astype(np.float32)

    known, unseen = benign(400), benign(200)
    known[:, :3] += 8          # known attacks: shifted on features 0-2
    unseen[:, 20:23] += 8      # never-seen attacks: on other features
    # The surprise of a component is capped at log10(n + 1), n = half of the benign validation traffic: enough
    # benign traffic is needed for a single very confident component to exceed the threshold (as on the real data).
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
    assert alert.mean() < 0.03                        # target: 1%


def test_detects_known_attacks(trained):
    model, data, _ = trained
    alert, _, _ = model.predict(data["known"])
    assert alert.mean() > 0.95


def test_detects_unseen_attacks(trained):
    """The autoencoder spots an anomaly the classifier has never seen."""
    model, data, _ = trained
    alert, _, S = model.predict(data["unseen"])
    assert alert.mean() > 0.9
    assert set(S) == {"autoencoder", "deepsad", "gbm"}     # no ctx_* features: no "behavior"


def test_save_load_roundtrip(trained):
    model, data, path = trained
    model.save(path)
    loaded = ZeroDayAI.load(path, device=torch.device("cpu"))
    assert loaded.fusion == model.fusion and loaded.mode == model.mode
    assert loaded.threshold == pytest.approx(model.threshold)
    X = np.vstack([data["b_test"][:100], data["unseen"][:50]])
    np.testing.assert_allclose(loaded.score(X), model.score(X), rtol=1e-5)
    # The reference surprises are saved: the threshold is found again and others can be chosen
    assert loaded.threshold_for(loaded.fusion, loaded.mode) == pytest.approx(model.threshold)
    assert loaded.expected_fpr(loaded.threshold) == pytest.approx(model.target_fpr, abs=2e-3)
    assert loaded.threshold_for(loaded.fusion, loaded.mode, target_fpr=0.001) > loaded.threshold


def test_behavior_component(tmp_path):
    """The ctx_* features have their own autoencoder, saved and reloaded with the model."""
    rng = np.random.default_rng(1)
    mixing = rng.normal(0, 1, (4, 40))

    def benign(n):
        return (rng.normal(0, 1, (n, 4)) @ mixing + rng.normal(0, 0.1, (n, 40))).astype(np.float32)

    names = [f"ctx_f{i}" if i < 6 else f"f{i}" for i in range(40)]
    model = ZeroDayAI(names, fusion=["autoencoder", "behavior"], mode="sum", device=torch.device("cpu"),
                      log=lambda *_: None)
    assert model.beh_idx == list(range(6))
    b_train, b_val = benign(3000), benign(20_000)
    model.fit_unsupervised(b_train, b_val, epochs=15, bs=128)
    model.fit_supervised(b_train, benign(200) + 8, epochs=1, bs=256, attack_bs=64, gbm_benign=2000)
    model.calibrate(b_val)
    discreet = benign(300)
    discreet[:, :2] += 3                               # anomalous behavior, ordinary flows
    S = model.surprisals(discreet)
    assert set(S) == {"autoencoder", "behavior", "deepsad", "gbm"}
    assert np.median(S["behavior"]) > 2                # beyond 99% of the benign traffic
    model.save(tmp_path)
    loaded = ZeroDayAI.load(tmp_path, device=torch.device("cpu"))
    np.testing.assert_allclose(loaded.score(discreet), model.score(discreet), rtol=1e-5)


def test_default_fusion_without_context_features():
    assert ZeroDayAI(["f0", "f1"]).fusion == ["autoencoder", "deepsad", "gbm"]
    assert "behavior" in ZeroDayAI(["f0", "ctx_f1"]).fusion
