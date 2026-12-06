"""Seuil adaptatif : recalculé chaque minute sur le trafic récent, sans étiquette.

Un seuil fixé une fois pour 1 % de fausses alertes dérive dès que le trafic change (autre jour,
autre réseau). Ici, le seuil de la minute t est recalculé à partir des connexions des `window`
minutes précédentes (jamais de la minute t elle-même : utilisable en temps réel).

Le piège : le trafic récent contient aussi les attaques. Un simple quantile glissant (« quantile »)
monte avec une attaque massive et finit par la masquer. La méthode retenue (« trimmed ») regarde le
taux d'alertes minute par minute et ignore la part `trim` des minutes où il est le plus élevé : une
attaque qui occupe moins de `trim` des minutes de la fenêtre ne déplace pas le seuil. Le seuil est
choisi pour que ce taux, moyenné hors minutes ignorées, soit le même que sur le trafic de référence
au seuil d'origine. Comme ce taux dépend du nombre de connexions par minute (plus de bruit dans une
petite minute), la référence est découpée, dans l'ordre du temps, en groupes de la même taille que les
minutes du trafic analysé.

Enfin, la hausse du seuil est limitée à `max_rise` par heure : la dérive naturelle du trafic est lente
(quelques dixièmes en plusieurs heures), alors qu'une attaque longue qui occupe l'essentiel d'une
fenêtre encore courte (début de journée) le ferait sauter en quelques minutes. La baisse est libre.
Le premier seuil, calculé dès que `min_minutes` minutes d'historique sont disponibles, n'est pas
limité : sur un nouveau réseau, le seuil d'origine peut être très loin du bon, et cet écart n'est pas
une dérive à freiner.
"""
import numpy as np

METHODS = ("static", "quantile", "trimmed")


class _Groups:
    """Groupes (minutes) précalculés une fois, pour évaluer vite le taux à de nombreux seuils."""

    def __init__(self, groups):
        _, self.inv = np.unique(groups, return_inverse=True)
        self.n = np.bincount(self.inv)
        self.keep = lambda trim: max(1, int(np.ceil(len(self.n) * (1 - trim))))

    def rate(self, scores, x, trim):
        r = np.bincount(self.inv, weights=scores > x, minlength=len(self.n)) / self.n
        k = self.keep(trim)
        return float(np.partition(r, k - 1)[:k].mean()) if k < len(r) else float(r.mean())


def trimmed_rate(scores, groups, x, trim):
    """Moyenne par minute de la part des scores > x, sans la part `trim` des minutes les plus hautes."""
    return _Groups(groups).rate(np.asarray(scores), x, trim)


def _solve(scores, groups, target, trim, iters=25):
    """Plus petit seuil x tel que le taux « hors minutes agitées » soit <= target (il décroît avec x)."""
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
    """Seuil recalculé chaque minute sur les `window` minutes précédentes.

    ref_scores, ref_order : scores du bénin de référence et une clé de temps (minute, ou jour et
    minute encodés en un entier) ; ils fixent le seuil d'origine et le taux d'alerte visé.
    """

    MIN_MINUTES = 30                      # historique minimal avant de recalculer le seuil

    def __init__(self, ref_scores, ref_order, target_fpr=0.01, window=180, trim=0.25, min_minutes=MIN_MINUTES,
                 max_rise=2.0, method="trimmed"):
        assert method in METHODS, method
        self.method, self.window, self.trim, self.min_minutes = method, window, trim, min_minutes
        self.max_rise = max_rise          # hausse maximale du seuil par heure (None : pas de limite)
        self.target_fpr = target_fpr
        ref_scores = np.asarray(ref_scores, dtype=np.float64)
        self.static = float(np.quantile(ref_scores, 1 - target_fpr))
        self._ref = ref_scores[np.argsort(np.asarray(ref_order), kind="stable")]    # dans l'ordre du temps
        self._targets = {}

    def target_for(self, per_minute: float) -> float:
        """Taux « hors minutes agitées » de la référence au seuil d'origine, groupes de `per_minute`."""
        size = max(10, int(round(per_minute, -1 if per_minute < 1000 else -2)))
        if size not in self._targets:
            groups = np.arange(len(self._ref)) // size
            self._targets[size] = trimmed_rate(self._ref, groups, self.static, self.trim)
        return self._targets[size]

    def thresholds(self, scores, minutes):
        """Seuil appliqué à chaque connexion (même ordre que `scores`), minute par minute."""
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
            lo = np.searchsorted(m, t - self.window, side="left")      # fenêtre [t - window, t[
            hi = starts[i]
            if len(np.unique(m[lo:hi])) < self.min_minutes:
                prev, prev_t = self.static, None
                continue                                     # pas encore assez d'historique : seuil d'origine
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
