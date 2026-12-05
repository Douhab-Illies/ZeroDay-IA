"""Test inter-réseaux : ZeroDay-AI entraîné sur CIC-IDS2017, testé sur CSE-CIC-IDS2018.

Les deux datasets viennent de réseaux différents (machines, période, infrastructure AWS pour 2018).

Deux jeux de test 2018 :
  - par défaut, la version par type d'attaque (14 types, sans IP) : features par flux uniquement ;
  - --with-ips : la journée du 20/02/2018 de la version officielle, la seule avec les IP. Elle permet
    de tester le modèle avec features de contexte (--context) sur du DDoS LOIC-HTTP.
--exclude FAMILLE retire une famille de l'entraînement 2017 : l'attaque devient un zero-day, testé en
plus sur un autre réseau (par exemple --exclude DDoS avec --with-ips).

Trois scénarios, du plus strict au plus réaliste :
  - « sans adaptation » : modèle et seuil appris entièrement sur 2017 ;
  - « seuil recalibré » : même modèle, mais calibration et seuil refaits sur du trafic BÉNIN de 2018 ;
  - « AE adapté »       : en plus, l'autoencodeur est réentraîné sur du trafic bénin de 2018.
                          Le gradient boosting, qui a besoin d'attaques étiquetées, reste celui de 2017.
Aucun scénario n'utilise d'attaque étiquetée de 2018 : seulement du trafic normal du nouveau réseau,
qu'on peut enregistrer sans rien savoir des attaques.

Usage : zeroday-ai cross-dataset [--no-ports] [--with-ips [--context]] [--exclude DDoS]
"""
import argparse
import json
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from zeroday_ai.common import PROCESSED_2018, PROCESSED_2018_CTX, RESULTS, SEED
from zeroday_ai.detector.data import FAMILIES, add_port_features, balanced_attack_index, load_dataset, variant_tag
from zeroday_ai.detector.model import ZeroDayAI

VARIANTS = {
    "AE": (["autoencoder"], "max"),
    "GBM": (["gbm"], "max"),
    "AE+GBM somme": (["autoencoder", "gbm"], "sum"),
}
SCENARIOS = ("sans adaptation", "seuil recalibré", "AE adapté")
MIN_FLOWS = 100  # en dessous, un taux de détection n'a pas de sens (attaques ratées de 2018)
MAX_USABLE_FPR = 0.05  # au-delà, les détections ne veulent rien dire : la colonne est grisée


def load_2018(features, max_benign, with_ips=False, seed=SEED):
    path = PROCESSED_2018_CTX if with_ips else PROCESSED_2018
    if not path.exists():
        raise SystemExit("Données 2018 absentes : lance d'abord "
                         f"`zeroday-ai preprocess --cic2018{' --context' * with_ips}`.")
    df = add_port_features(pd.read_parquet(path))
    missing = [f for f in features if f not in df.columns]
    if missing:
        raise SystemExit(f"Features absentes de 2018 : {missing}")
    rng = np.random.default_rng(seed)
    benign = np.flatnonzero((df.Label == "BENIGN").to_numpy())
    # Trois lots de bénin disjoints : entraînement de l'AE adapté, recalibration, test
    benign = rng.permutation(benign)[: 3 * max_benign]
    train_b, recal, test_b = np.array_split(benign, 3)
    attacks = np.flatnonzero((df.Label != "BENIGN").to_numpy())
    X = df[features].to_numpy(np.float32)
    meta = df[["Label", "Family"]]
    return X[train_b], X[recal], X[test_b], X[attacks], meta.iloc[attacks].reset_index(drop=True)


class AdaptedAE:
    """Autoencodeurs réentraînés sur le bénin de 2018, combinés au gradient boosting de 2017.

    Expose la même interface que ZeroDayAI (surprisals, fuse, threshold_for) pour evaluate().
    Les deux modèles sont calibrés sur le même lot de bénin, découpé de la même façon (même graine) :
    leurs surprises de référence sont donc alignées flux par flux.
    """

    fuse = staticmethod(ZeroDayAI.fuse)

    def __init__(self, ae_model, gbm_model, target_fpr):
        self.ae_model, self.gbm_model, self.target_fpr = ae_model, gbm_model, target_fpr
        self.val_ref = {**self._unsup(ae_model.val_ref), "gbm": gbm_model.val_ref["gbm"]}

    @staticmethod
    def _unsup(S):
        return {k: v for k, v in S.items() if k in ("autoencoder", "behavior")}

    def surprisals(self, X):
        return {**self._unsup(self.ae_model.surprisals(X)), "gbm": self.gbm_model.surprisals(X)["gbm"]}

    def threshold_for(self, comps, mode="sum"):
        return float(np.quantile(self.fuse(self.val_ref, comps, mode), 1 - self.target_fpr))


def evaluate(model, S_b, S_a, meta_a):
    rows = []
    for name, (comps, mode) in VARIANTS.items():
        thr = model.threshold_for(comps, mode)
        sb, sa = model.fuse(S_b, comps, mode), model.fuse(S_a, comps, mode)
        fpr = float((sb > thr).mean())
        for level in ("Family", "Label"):
            for lab, idx in meta_a.groupby(level).groups.items():
                s = sa[idx]
                y = np.r_[np.zeros(len(sb)), np.ones(len(s))]
                rows.append({"variant": name, "level": level, "attack": lab, "n": len(s), "fpr": fpr,
                             "detection_rate": float((s > thr).mean()),
                             "roc_auc": float(roc_auc_score(y, np.r_[sb, s]))})
        valid = meta_a.Label.map(meta_a.Label.value_counts()) >= MIN_FLOWS
        rows.append({"variant": name, "level": "Total", "attack": f"Total (types >= {MIN_FLOWS} flux)",
                     "n": int(valid.sum()), "fpr": fpr, "detection_rate": float((sa[valid.to_numpy()] > thr).mean()),
                     "roc_auc": np.nan})
    return pd.DataFrame(rows)


def detection_table(res: pd.DataFrame):
    """(taux de détection par famille, taux de faux positifs) avec les colonnes (scénario, variante)."""
    fam = res[res.level.isin(["Family", "Total"])]
    det = fam.pivot_table(index="attack", columns=["scenario", "variant"], values="detection_rate", sort=False)
    det = det.reindex(columns=pd.MultiIndex.from_product([SCENARIOS, VARIANTS]))
    fpr = res.groupby(["scenario", "variant"]).fpr.first().reindex(det.columns)
    return det, fpr


def output_tag(context, ports, with_ips, exclude):
    """Suffixe des fichiers : _noctx_noports (par défaut), _20fev_noports, _20fev_noports_sans-DDoS..."""
    return ("_20fev" if with_ips else "") + variant_tag(context, ports) + (f"_sans-{exclude}" if exclude else "")


def plot(json_path):
    """Heatmap des résultats, régénérable sans recalcul : zeroday-ai cross-dataset [--no-ports] --replot"""
    data = json.loads(Path(json_path).read_text())
    det, fpr = detection_table(pd.DataFrame(data["rows"]))
    fig, ax = plt.subplots(figsize=(15, max(3.5, 0.55 * det.shape[0] + 2.5)))
    ax.imshow(det.to_numpy(), cmap="RdYlGn", vmin=0, vmax=1, aspect="auto")
    for j, col in enumerate(det.columns):
        unusable = fpr[col] > MAX_USABLE_FPR
        if unusable:
            ax.axvspan(j - 0.5, j + 0.5, color="lightgrey", alpha=0.85, zorder=2)
        for i in range(det.shape[0]):
            ax.text(j, i, f"{det.iat[i, j]:.0%}", ha="center", va="center", fontsize=10, zorder=3,
                    color="grey" if unusable else "black")
    for k in range(1, len(SCENARIOS)):
        ax.axvline(k * len(VARIANTS) - 0.5, c="black", lw=2, zorder=4)
    labels = [f"{v}\n{s}\nFP {fpr[(s, v)]:.1%}" + ("\n⚠ inutilisable" if fpr[(s, v)] > MAX_USABLE_FPR else "")
              for s, v in det.columns]
    title = "Entraîné sur CIC-IDS2017"
    if data.get("exclude"):
        title += f" sans {data['exclude']}"
    title += ", testé sur CSE-CIC-IDS2018"
    title += " (20/02, avec IP)" if data.get("with_ips") else ""
    title += f"\ncontexte : {'oui' if data.get('context') else 'non'}, ports : {'oui' if data['ports'] else 'non'}"
    ax.set(xticks=range(det.shape[1]), xticklabels=labels, yticks=range(det.shape[0]), yticklabels=det.index,
           title=title)
    fig.tight_layout()
    fig.savefig(Path(json_path).with_suffix(".png"), dpi=130)
    plt.close(fig)


def main():
    p = argparse.ArgumentParser(description="Entraîne sur CIC-IDS2017 et teste sur CSE-CIC-IDS2018.")
    p.add_argument("--no-ports", action="store_true", help="sans les catégories de port")
    p.add_argument("--with-ips", action="store_true",
                   help="teste sur la journée du 20/02/2018 avec IP (`preprocess --cic2018 --context`)")
    p.add_argument("--context", action="store_true", help="avec les features de contexte (implique --with-ips)")
    p.add_argument("--exclude", choices=FAMILIES, help="famille retirée de l'entraînement 2017 (zero-day)")
    p.add_argument("--max-benign", type=int, default=1_000_000,
                   help="flux bénins de 2018 pour la recalibration, et autant pour le test")
    p.add_argument("--cap", type=int, default=20_000)
    p.add_argument("--quick", action="store_true", help="test rapide sur un sous-échantillon")
    p.add_argument("--replot", action="store_true", help="régénère seulement la figure depuis le JSON existant")
    args = p.parse_args()
    t0 = time.time()
    args.with_ips |= args.context
    tag = output_tag(args.context, not args.no_ports, args.with_ips, args.exclude)
    if args.context:                # composant comportement : seulement avec les features de contexte
        VARIANTS["Comportement"] = (["behavior"], "max")
        VARIANTS["AE+Comp.+GBM somme"] = (["autoencoder", "behavior", "gbm"], "sum")
    if args.replot:
        plot(RESULTS / f"cross_dataset{tag}.json")
        return

    # --- Entraînement sur 2017 : toutes les familles connues, sauf --exclude
    df, feats = load_dataset(context=args.context, ports=not args.no_ports)
    X = df[feats].to_numpy(np.float32)
    lab, split = df.Label.to_numpy(), df.split.to_numpy()
    benign = lab == "BENIGN"
    b_tr, b_va = np.flatnonzero(benign & (split == "train")), np.flatnonzero(benign & (split == "val"))
    known = np.flatnonzero(~benign & (split == "train") & (df.Family.to_numpy() != args.exclude))
    known = known[balanced_attack_index(lab[known], args.cap)]
    if args.quick:
        rng = np.random.default_rng(0)
        b_tr, b_va = rng.choice(b_tr, 150_000, replace=False), rng.choice(b_va, 60_000, replace=False)
        args.max_benign = min(args.max_benign, 100_000)
    print(f"Entraînement sur CIC-IDS2017 : {len(feats)} features, contexte={'oui' if args.context else 'non'}, "
          f"ports={'non' if args.no_ports else 'oui'}, familles exclues : {args.exclude or 'aucune'}")
    model = ZeroDayAI(feats, fusion=["autoencoder", "gbm"], mode="sum")
    model.fit_unsupervised(X[b_tr], X[b_va], epochs=5 if args.quick else 60)
    model.fit_supervised(X[b_tr], X[known], epochs=1 if args.quick else 12)
    model.calibrate(X[b_va])
    del df, X

    # --- Test sur 2018
    X_train18, X_recal, X_b, X_a, meta_a = load_2018(feats, args.max_benign, with_ips=args.with_ips)
    print(f"\nCSE-CIC-IDS2018 : {len(X_b):,} bénins de test, {len(X_a):,} attaques "
          f"({len(X_recal):,} bénins pour la recalibration, {len(X_train18):,} pour l'AE adapté)")
    results = []
    for scenario in SCENARIOS:
        current = model
        if scenario == "seuil recalibré":
            model.calibrate(X_recal)
        elif scenario == "AE adapté":
            print("\nRéentraînement de l'autoencodeur sur le bénin 2018...")
            ae18 = ZeroDayAI(feats, fusion=["autoencoder"], mode="max")
            cut = int(0.8 * len(X_train18))
            ae18.fit_unsupervised(X_train18[:cut], X_train18[cut:], epochs=5 if args.quick else 60)
            ae18.calibrate(X_recal)
            current = AdaptedAE(ae18, model, model.target_fpr)
        r = evaluate(current, current.surprisals(X_b), current.surprisals(X_a), meta_a)
        r.insert(0, "scenario", scenario)
        results.append(r)
    res = pd.concat(results, ignore_index=True)

    # --- Affichage
    det, fpr = detection_table(res)
    print("\n============ DÉTECTION SUR CSE-CIC-IDS2018 (modèle entraîné sur 2017) ============")
    print(det.to_string(float_format="{:.1%}".format))
    print("\nFaux positifs sur le bénin 2018 :")
    print(fpr.to_string(float_format="{:.2%}".format))
    main_variant = list(VARIANTS)[-1]
    lab_tab = res[(res.level == "Label") & (res.variant == main_variant)].pivot_table(
        index=["attack"], columns="scenario", values="detection_rate").reindex(columns=list(SCENARIOS))
    lab_tab.insert(0, "flux", res[res.level == "Label"].groupby("attack").n.first())
    print(f"\n{main_variant}, par type d'attaque :")
    print(lab_tab.sort_values("flux", ascending=False).to_string(
        formatters={"flux": "{:,}".format, **{s: "{:.1%}".format for s in SCENARIOS}}))

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"cross_dataset{tag}"
    with open(out.with_suffix(".json"), "w") as f:
        json.dump({"ports": not args.no_ports, "context": args.context, "with_ips": args.with_ips,
                   "exclude": args.exclude, "quick": args.quick, "features": feats,
                   "n_benign_test": len(X_b), "n_attacks": len(X_a),
                   "rows": res.replace({np.nan: None}).to_dict("records")}, f, indent=2, ensure_ascii=False)

    plot(out.with_suffix(".json"))
    print(f"\n-> {out.with_suffix('.json')}, {out.with_suffix('.png')} ({(time.time() - t0) / 60:.1f} min)")


if __name__ == "__main__":
    main()
