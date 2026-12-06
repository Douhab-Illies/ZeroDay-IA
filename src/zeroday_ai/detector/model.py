"""ZeroDay-AI : détecteur hybride d'attaques réseau, conçu pour les attaques jamais vues.

Composants disponibles :
  - autoencoder : appris sur le bénin seul ; détecte tout écart au trafic normal (non supervisé).
  - behavior    : un second autoencodeur, sur les seules features de comportement (ctx_*). Dans
                  l'autoencodeur principal, un écart sur quelques features de contexte se noie dans
                  l'erreur de reconstruction des ~70 features par flux ; isolées, elles pèsent
                  pleinement. C'est ce qui trahit les attaques discrètes (bot, infiltration).
  - deepsad     : Deep SAD (Ruff et al., 2020) ; une hypersphère autour du bénin, les attaques
                  connues sont repoussées loin du centre. Évalué, mais non retenu dans la fusion
                  finale (il n'apporte rien une fois le gradient boosting présent).
  - gbm         : gradient boosting bénin/attaque ; excellent sur les attaques connues et leurs variantes.

Chaque score est converti en « surprise » calibrée sur du bénin : -log10(proportion de flux bénins
au moins aussi anormaux). Fusion des composants choisis :
  - "max" : il suffit qu'un composant trouve le flux très anormal ;
  - "sum" : somme des surprises (méthode de Fisher), cumule des signaux faibles concordants.
Le seuil est fixé sur du bénin seul, pour un taux de faux positifs cible.
"""
import json
import time
from pathlib import Path

import joblib
import numpy as np
import torch
from sklearn.ensemble import HistGradientBoostingClassifier
from torch import nn

from zeroday_ai.common import SEED, make_transformer, pick_device
from zeroday_ai.models.autoencoder import AutoEncoder

COMPONENTS = ("autoencoder", "behavior", "deepsad", "gbm")
BEHAVIOR_PREFIX = "ctx_"
AE_ARCH = dict(hidden=(128, 64), latent=16)


class DeepSADNet(nn.Module):
    """Sans biais : sinon le réseau peut tout envoyer sur le centre (solution triviale)."""

    def __init__(self, n_features: int, hidden=(128, 64), rep=32):
        super().__init__()
        layers, d = [], n_features
        for h in hidden:
            layers += [nn.Linear(d, h, bias=False), nn.LeakyReLU(0.1)]
            d = h
        layers.append(nn.Linear(d, rep, bias=False))
        self.net = nn.Sequential(*layers)

    def forward(self, x):
        return self.net(x)


VAL_PREFIX = "val_ref__"


class Calibrator:
    """Score brut -> surprise = -log10((nb de bénins de référence >= score + 1) / (n + 1))."""

    def __init__(self, ref):
        self.ref = np.sort(np.asarray(ref, dtype=np.float64))

    def __call__(self, s):
        n = len(self.ref)
        k = n - np.searchsorted(self.ref, np.asarray(s, dtype=np.float64), side="left")
        return -np.log10((k + 1) / (n + 1))


class ZeroDayAI:
    def __init__(self, features, fusion=COMPONENTS, mode="sum", target_fpr=0.01, device=None, log=print,
                 seed=SEED):
        assert mode in ("max", "sum"), mode
        self.seed = seed                      # initialisation des réseaux, échantillonnages, arbres
        self.features = list(features)
        self.fusion = list(fusion)
        self.mode = mode
        self.target_fpr = target_fpr
        self.device = device or pick_device()
        self.log = log
        self.tf = self.ae = self.dsad = self.center = self.gbm = None
        self.tf_beh = self.ae_beh = None
        self.beh_idx = [i for i, f in enumerate(self.features) if f.startswith(BEHAVIOR_PREFIX)]
        if not self.beh_idx:                  # sans features de contexte, pas de composant comportement
            self.fusion = [c for c in self.fusion if c != "behavior"]
        self.calib, self.val_ref, self.threshold = {}, None, None

    # ------------------------------------------------------------------ utilitaires
    def _t(self, X):
        return torch.from_numpy(self.tf.transform(X)).to(self.device)

    @torch.no_grad()
    def _dsad_score(self, t, bs=65_536):
        self.dsad.eval()
        return torch.cat([((self.dsad(b) - self.center) ** 2).sum(1) for b in t.split(bs)])

    # ------------------------------------------------------------------ entraînement
    def _t_beh(self, X):
        return torch.from_numpy(self.tf_beh.transform(X[:, self.beh_idx])).to(self.device)

    def fit_unsupervised(self, Xb, Xb_val, epochs=60, bs=1024, lr=1e-3, patience=6):
        """Transformation des features + autoencodeurs (complet et comportement), sur le bénin uniquement."""
        self.tf = make_transformer().fit(Xb)
        self.ae = self._train_ae(self._t(Xb), self._t(Xb_val), "AE", epochs, bs, lr, patience)
        if self.beh_idx:
            self.tf_beh = make_transformer().fit(Xb[:, self.beh_idx])
            self.ae_beh = self._train_ae(self._t_beh(Xb), self._t_beh(Xb_val), "AE comportement",
                                         epochs, bs, lr, patience)

    def _train_ae(self, tr, va, name, epochs, bs, lr, patience):
        torch.manual_seed(self.seed)
        ae = AutoEncoder(tr.shape[1], **AE_ARCH).to(self.device)
        opt = torch.optim.Adam(ae.parameters(), lr=lr)
        sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, factor=0.5, patience=2)
        best, best_state, bad = float("inf"), None, 0
        for ep in range(1, epochs + 1):
            t0 = time.time()
            ae.train()
            for idx in torch.randperm(len(tr), device=self.device).split(bs):
                if len(idx) < 2:
                    continue
                b = tr[idx]
                loss = ((ae(b) - b) ** 2).mean()
                opt.zero_grad()
                loss.backward()
                opt.step()
            val = ae.anomaly_score(va).mean().item()
            sched.step(val)
            if val < best - 1e-5:
                best, bad = val, 0
                best_state = {k: v.detach().clone() for k, v in ae.state_dict().items()}
            else:
                bad += 1
            if ep % 5 == 0 or ep == 1 or bad >= patience:
                self.log(f"  [{name}] epoch {ep:2d} | val {val:.5f} | best {best:.5f} | {time.time() - t0:.1f}s")
            if bad >= patience:
                break
        ae.load_state_dict(best_state)
        return ae.eval()

    def fit_supervised(self, Xb, Xa, epochs=12, bs=1024, attack_bs=256, lr=1e-3, eta=1.0,
                       gbm_benign=400_000):
        """Deep SAD + gradient boosting, avec le bénin et les attaques CONNUES (Xa)."""
        torch.manual_seed(self.seed)
        rng = np.random.default_rng(self.seed)
        tb, ta = self._t(Xb), self._t(Xa)

        # --- Deep SAD
        net = DeepSADNet(tb.shape[1]).to(self.device)
        with torch.no_grad():
            init = torch.from_numpy(rng.choice(len(tb), min(200_000, len(tb)), replace=False)).to(self.device)
            c = net(tb[init]).mean(0)
            c[(c.abs() < 0.1) & (c >= 0)] = 0.1   # centre loin de 0 : évite l'effondrement
            c[(c.abs() < 0.1) & (c < 0)] = -0.1
        opt = torch.optim.Adam(net.parameters(), lr=lr, weight_decay=1e-6)
        for ep in range(1, epochs + 1):
            t0 = time.time()
            net.train()
            tot_b = tot_a = 0.0
            for idx in torch.randperm(len(tb), device=self.device).split(bs):
                ia = torch.randint(len(ta), (attack_bs,), device=self.device)
                db = ((net(tb[idx]) - c) ** 2).sum(1)
                da = ((net(ta[ia]) - c) ** 2).sum(1)
                loss = (db.sum() + eta * (1.0 / (da + 1e-6)).sum()) / (len(idx) + attack_bs)
                opt.zero_grad()
                loss.backward()
                opt.step()
                tot_b += db.mean().item()
                tot_a += da.mean().item()
            if ep % 4 == 0 or ep == 1:
                n = -(-len(tb) // bs)
                self.log(f"  [DeepSAD] epoch {ep:2d} | dist bénin {tot_b / n:.4f} | dist attaques {tot_a / n:.2f}"
                         f" | {time.time() - t0:.1f}s")
        self.dsad, self.center = net.eval(), c

        # --- Gradient boosting
        t0 = time.time()
        sub = rng.choice(len(Xb), min(gbm_benign, len(Xb)), replace=False)
        Xg = np.vstack([tb[torch.from_numpy(sub).to(self.device)].cpu().numpy(), ta.cpu().numpy()])
        yg = np.r_[np.zeros(len(sub)), np.ones(len(ta))]
        self.gbm = HistGradientBoostingClassifier(
            max_iter=400, learning_rate=0.1, max_leaf_nodes=63, l2_regularization=1.0,
            class_weight="balanced", early_stopping=True, validation_fraction=0.1,
            n_iter_no_change=20, random_state=self.seed,
        ).fit(Xg, yg)
        self.log(f"  [GBM] {self.gbm.n_iter_} arbres | {time.time() - t0:.1f}s")

    def calibrate(self, Xb_val):
        """Moitié A du bénin de validation : calibration des scores. Moitié B : seuil d'alerte."""
        m = np.random.default_rng(SEED).random(len(Xb_val)) < 0.5
        self.calib = {k: Calibrator(v) for k, v in self.component_scores(Xb_val[m]).items()}
        self.val_ref = self.surprisals(Xb_val[~m])
        self.threshold = self.threshold_for(self.fusion, self.mode)

    # ------------------------------------------------------------------ scores
    def component_scores(self, X):
        t = self._t(X)
        out = {}
        if self.ae is not None:
            out["autoencoder"] = self.ae.anomaly_score(t).cpu().numpy()
        if self.ae_beh is not None:
            out["behavior"] = self.ae_beh.anomaly_score(self._t_beh(X)).cpu().numpy()
        if self.dsad is not None:
            out["deepsad"] = self._dsad_score(t).cpu().numpy()
        if self.gbm is not None:
            out["gbm"] = self.gbm.decision_function(t.cpu().numpy())
        return out

    def surprisals(self, X):
        return {k: self.calib[k](v) for k, v in self.component_scores(X).items()}

    @staticmethod
    def fuse(S, comps, mode="sum"):
        stack = np.stack([S[c] for c in comps])
        return stack.max(axis=0) if mode == "max" else stack.sum(axis=0)

    def threshold_for(self, comps, mode="sum", target_fpr=None):
        fpr = self.target_fpr if target_fpr is None else target_fpr
        return float(np.quantile(self.fuse(self.val_ref, comps, mode), 1 - fpr))

    def expected_fpr(self, threshold):
        """Part du bénin de référence (moitié B) au-dessus d'un seuil donné."""
        return float((self.fuse(self.val_ref, self.fusion, self.mode) > threshold).mean())

    def score(self, X):
        return self.fuse(self.surprisals(X), self.fusion, self.mode)

    def predict(self, X):
        """Renvoie (alerte booléenne, score, surprises par composant)."""
        S = self.surprisals(X)
        s = self.fuse(S, self.fusion, self.mode)
        return s > self.threshold, s, S

    # ------------------------------------------------------------------ sauvegarde
    def save(self, path):
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.tf, path / "transformer.joblib")
        joblib.dump(self.gbm, path / "gbm.joblib")
        torch.save(self.ae.state_dict(), path / "autoencoder.pt")
        torch.save(self.dsad.state_dict(), path / "deepsad.pt")
        if self.ae_beh is not None:
            joblib.dump(self.tf_beh, path / "transformer_behavior.joblib")
            torch.save(self.ae_beh.state_dict(), path / "behavior.pt")
        refs = {k: c.ref for k, c in self.calib.items()}
        if self.val_ref is not None:     # surprises du bénin de référence : seuils pour d'autres taux
            refs |= {f"{VAL_PREFIX}{k}": v for k, v in self.val_ref.items()}
        np.savez_compressed(path / "calibration.npz", **refs)
        cfg = {
            "name": "ZeroDay-AI", "features": self.features, "fusion": self.fusion, "mode": self.mode,
            "target_fpr": self.target_fpr, "threshold": self.threshold,
            "center": self.center.cpu().tolist(), "ae_arch": AE_ARCH,
        }
        (path / "config.json").write_text(json.dumps(cfg, indent=2, ensure_ascii=False))

    @classmethod
    def load(cls, path, device=None):
        path = Path(path)
        cfg = json.loads((path / "config.json").read_text())
        m = cls(cfg["features"], cfg["fusion"], cfg["mode"], cfg["target_fpr"], device=device)
        m.tf = joblib.load(path / "transformer.joblib")
        m.gbm = joblib.load(path / "gbm.joblib")
        d = len(cfg["features"])
        m.ae = AutoEncoder(d, hidden=tuple(cfg["ae_arch"]["hidden"]), latent=cfg["ae_arch"]["latent"])
        m.ae.load_state_dict(torch.load(path / "autoencoder.pt", map_location="cpu"))
        m.ae = m.ae.to(m.device).eval()
        m.dsad = DeepSADNet(d)
        m.dsad.load_state_dict(torch.load(path / "deepsad.pt", map_location="cpu"))
        m.dsad = m.dsad.to(m.device).eval()
        m.center = torch.tensor(cfg["center"], device=m.device)
        if (path / "behavior.pt").exists():
            m.tf_beh = joblib.load(path / "transformer_behavior.joblib")
            m.ae_beh = AutoEncoder(len(m.beh_idx), hidden=tuple(cfg["ae_arch"]["hidden"]),
                                   latent=cfg["ae_arch"]["latent"])
            m.ae_beh.load_state_dict(torch.load(path / "behavior.pt", map_location="cpu"))
            m.ae_beh = m.ae_beh.to(m.device).eval()
        cal = np.load(path / "calibration.npz")
        m.calib = {k: Calibrator(cal[k]) for k in cal.files if not k.startswith(VAL_PREFIX)}
        val = {k[len(VAL_PREFIX):]: cal[k] for k in cal.files if k.startswith(VAL_PREFIX)}
        m.val_ref = val or None
        m.threshold = cfg["threshold"]
        return m
