"""Adaptive threshold: recomputed every minute on recent traffic, without labels.

A threshold set once for 1% false alerts drifts as soon as the traffic changes (another day,
another network). Here, the threshold of minute t is recomputed from the connections of the
`window` previous minutes (never from minute t itself: usable in real time).

The trap: recent traffic also contains the attacks. A plain sliding quantile ("quantile") rises
with a massive attack and ends up hiding it. The chosen method ("trimmed") looks at the alert
rate minute by minute and ignores the `trim` share of minutes where it is highest: an attack
that occupies less than `trim` of the window's minutes does not move the threshold. The threshold
is chosen so that this rate, averaged over the remaining minutes, is the same as on the reference
traffic at the original threshold. As this rate depends on the number of connections per minute
(more noise in a small minute), the reference is cut, in time order, into groups of the same size
as the minutes of the analyzed traffic.

Finally, the rise of the threshold is limited to `max_rise` per hour: the natural drift of traffic
is slow (a few tenths over several hours), whereas a long attack that fills most of a still short
window (start of the day) would make it jump within minutes. Decreases are free.
The first threshold, computed as soon as `min_minutes` minutes of history are available, is not
limited: on a new network, the original threshold may be very far from the right one, and that gap
is not a drift to slow down.
"""
import numpy as np

METHODS = ("static", "quantile", "trimmed")


class _Groups:
    """Groups (minutes) precomputed once, to evaluate the rate quickly at many thresholds."""

    def __init__(self, groups):
        _, self.inv = np.unique(groups, return_inverse=True)
        self.n = np.bincount(self.inv)
        self.keep = lambda trim: max(1, int(np.ceil(len(self.n) * (1 - trim))))

    def rate(self, scores, x, trim):
        r = np.bincount(self.inv, weights=scores > x, minlength=len(self.n)) / self.n
        k = self.keep(trim)
        return float(np.partition(r, k - 1)[:k].mean()) if k < len(r) else float(r.mean())


def trimmed_rate(scores, groups, x, trim):
    """Mean per minute of the share of scores > x, without the `trim` share of highest minutes."""
    return _Groups(groups).rate(np.asarray(scores), x, trim)


def _solve(scores, groups, target, trim, iters=25):
    """Smallest threshold x such that the "trimmed" rate is <= target (it decreases with x)."""
    g = _Groups(groups)
    lo, hi = float(scores.min()) - 1e-6, float(scores.max())
    if g.rate(scores, lo, trim) <= target:
        return lo
    for _ in range(iters):
        mid = (lo + hi) / 2
        if g.rate(scores, mid, trim) <= target:
            hi = mid
        else:
            lo = mid
    return hi


class AdaptiveThreshold:
    """Threshold recomputed every minute on the `window` previous minutes.

    ref_scores, ref_order: scores of the reference benign traffic and a time key (minute, or day and
    minute encoded as one integer); they set the original threshold and the target alert rate.
    """

    MIN_MINUTES = 30                      # minimum history before recomputing the threshold

    def __init__(self, ref_scores, ref_order, target_fpr=0.01, window=180, trim=0.25, min_minutes=MIN_MINUTES,
                 max_rise=2.0, method="trimmed"):
        assert method in METHODS, method
        self.method, self.window, self.trim, self.min_minutes = method, window, trim, min_minutes
        self.max_rise = max_rise          # maximum rise of the threshold per hour (None: no limit)
        self.target_fpr = target_fpr
        ref_scores = np.asarray(ref_scores, dtype=np.float64)
        self.static = float(np.quantile(ref_scores, 1 - target_fpr))
        self._ref = ref_scores[np.argsort(np.asarray(ref_order), kind="stable")]    # in time order
        self._targets = {}

    def target_for(self, per_minute: float) -> float:
        """"Trimmed" rate of the reference at the original threshold, groups of `per_minute`."""
        size = max(10, int(round(per_minute, -1 if per_minute < 1000 else -2)))
        if size not in self._targets:
            groups = np.arange(len(self._ref)) // size
            self._targets[size] = trimmed_rate(self._ref, groups, self.static, self.trim)
        return self._targets[size]

    def thresholds(self, scores, minutes):
        """Threshold applied to each connection (same order as `scores`), minute by minute."""
        scores = np.asarray(scores, dtype=np.float64)
        minutes = np.asarray(minutes).astype(np.int64)
        out = np.full(len(scores), self.static)
        if self.method == "static" or len(scores) == 0:
            return out
        order = np.argsort(minutes, kind="stable")
        s, m = scores[order], minutes[order]
        uniq, starts = np.unique(m, return_index=True)
        ends = np.r_[starts[1:], len(m)]
        thr_sorted = np.full(len(s), self.static)
        prev, prev_t = self.static, None
        for i, t in enumerate(uniq):
            lo = np.searchsorted(m, t - self.window, side="left")      # window [t - window, t[
            hi = starts[i]
            if len(np.unique(m[lo:hi])) < self.min_minutes:
                prev, prev_t = self.static, None
                continue                                     # not enough history yet: original threshold
            ws, wm = s[lo:hi], m[lo:hi]
            if self.method == "quantile":
                thr = float(np.quantile(ws, 1 - self.target_fpr))
            else:
                per_minute = float(np.median(np.bincount(wm - wm.min())[np.bincount(wm - wm.min()) > 0]))
                thr = _solve(ws, wm, self.target_for(per_minute), self.trim)
            if self.max_rise is not None and prev_t is not None:
                thr = min(thr, prev + self.max_rise * (t - prev_t) / 60)
            prev, prev_t = thr, t
            thr_sorted[starts[i]:ends[i]] = thr
        out[order] = thr_sorted
        return out
