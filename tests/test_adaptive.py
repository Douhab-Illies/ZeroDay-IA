"""Adaptive threshold: follows the drift of normal traffic without being fooled by a massive attack."""
import numpy as np
import pytest

from zeroday_ai.detector.adaptive import AdaptiveThreshold, trimmed_rate

PER_MIN = 300


def stream(minutes, shift=0.0, seed=0):
    rng = np.random.default_rng(seed)
    m = np.repeat(np.arange(minutes), PER_MIN)
    return rng.normal(shift, 1.0, len(m)), m


@pytest.fixture(scope="module")
def ref():
    s, m = stream(240, seed=1)
    return s, m


def test_trimmed_rate_ignores_busiest_minutes():
    scores = np.r_[np.zeros(90), np.ones(10)]          # 10 minutes fully in alert out of 100
    groups = np.arange(100)
    assert trimmed_rate(scores, groups, 0.5, trim=0.0) == pytest.approx(0.10)
    assert trimmed_rate(scores, groups, 0.5, trim=0.25) == 0.0


def test_static_matches_reference_quantile(ref):
    a = AdaptiveThreshold(*ref, method="static")
    s, m = stream(200, seed=2)
    thr = a.thresholds(s, m)
    assert np.allclose(thr, a.static) and (s > thr).mean() == pytest.approx(0.01, abs=0.003)


def test_follows_drift(ref):
    s, m = stream(400, shift=0.5, seed=3)               # normal traffic more "surprising" than in the reference
    static = AdaptiveThreshold(*ref, method="static")
    adapt = AdaptiveThreshold(*ref, window=120, method="trimmed", max_rise=None)
    late = m >= 150                                     # after warm-up
    assert (s[late] > static.thresholds(s, m)[late]).mean() > 0.03
    assert (s[late] > adapt.thresholds(s, m)[late]).mean() == pytest.approx(0.01, abs=0.004)


def test_massive_attack_does_not_raise_threshold(ref):
    s, m = stream(400, seed=4)
    attack = (m >= 300) & (m < 320) & (np.arange(len(s)) % 2 == 0)   # 20 min, half of the connections
    s = np.where(attack, 8.0, s)
    trimmed = AdaptiveThreshold(*ref, window=120, trim=0.25, max_rise=None).thresholds(s, m)
    quantile = AdaptiveThreshold(*ref, window=120, method="quantile", max_rise=None).thresholds(s, m)
    assert (s[attack] > trimmed[attack]).mean() == 1.0
    after = (m >= 320) & (m < 400)                      # the attack is in the window: the plain quantile rises
    assert np.median(quantile[after]) > 5 > np.median(trimmed[after])


def test_warmup_uses_static(ref):
    a = AdaptiveThreshold(*ref, min_minutes=30)
    s, m = stream(60, shift=2.0, seed=5)
    thr = a.thresholds(s, m)
    assert np.allclose(thr[m < 30], a.static) and not np.allclose(thr[m >= 31], a.static)


def test_rise_limit_protects_against_long_attack_early(ref):
    """One-hour attack right after warm-up: it dominates a still short window."""
    s, m = stream(240, seed=6)
    attack = (m >= 40) & (m < 100) & (np.arange(len(s)) % 10 == 0)    # 10% of the connections, 60 min
    s = np.where(attack, 4.0, s)
    free = AdaptiveThreshold(*ref, window=180, trim=0.25, max_rise=None).thresholds(s, m)
    limited = AdaptiveThreshold(*ref, window=180, trim=0.25, max_rise=1.0).thresholds(s, m)
    assert (s[attack] > free[attack]).mean() < 0.8           # without a limit, the threshold rises and hides the attack
    assert (s[attack] > limited[attack]).mean() > 0.95
    assert limited.max() <= AdaptiveThreshold(*ref).static + 1.0 * 240 / 60 + 1e-9


def test_first_threshold_not_rise_limited(ref):
    """New network: the original threshold is very far from the right one; the first computed threshold catches up."""
    s, m = stream(120, shift=4.0, seed=7)
    a = AdaptiveThreshold(*ref, window=180, max_rise=0.5)
    thr = a.thresholds(s, m)
    late = m >= 40
    assert thr[late].min() > a.static + 3                  # not slowed down by the rise limit
    assert (s[late] > thr[late]).mean() == pytest.approx(0.01, abs=0.005)
