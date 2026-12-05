"""Évaluation commune à tous les détecteurs d'anomalies.

Le seuil d'alerte est fixé UNIQUEMENT sur le bénin de validation (aucune information sur les
attaques), pour un taux de faux positifs cible : c'est la situation réelle face à un zero-day.
"""
import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score, roc_curve

from zeroday_ai.common import RESULTS


def evaluate_scores(name: str, val_scores, test_scores, test_meta: pd.DataFrame, target_fpr=0.01):
    """Scores : plus c'est élevé, plus c'est anormal."""
    RESULTS.mkdir(exist_ok=True)
    val_scores, test_scores = np.asarray(val_scores), np.asarray(test_scores)
    threshold = float(np.quantile(val_scores, 1 - target_fpr))

    is_attack = (test_meta.Label != "BENIGN").to_numpy()
    alert = test_scores > threshold
    benign_scores = test_scores[~is_attack]

    overall = {
        "threshold": threshold,
        "target_fpr": target_fpr,
        "test_fpr": float(alert[~is_attack].mean()),
        "detection_rate": float(alert[is_attack].mean()),
        "roc_auc": float(roc_auc_score(is_attack, test_scores)),
        "pr_auc": float(average_precision_score(is_attack, test_scores)),
    }

    rows = []
    for level in ("Family", "Label"):
        for lab, idx in test_meta[is_attack].groupby(level).groups.items():
            s = test_scores[idx]
            y = np.r_[np.zeros(len(benign_scores)), np.ones(len(s))]
            rows.append({
                "level": level, "attack": lab, "n": len(s),
                "detection_rate": float((s > threshold).mean()),
                "roc_auc": float(roc_auc_score(y, np.r_[benign_scores, s])),
            })
    per_attack = pd.DataFrame(rows)

    print(f"\n===== {name} =====")
    print(f"Seuil (FPR cible {target_fpr:.0%} sur val) : {threshold:.4g}")
    print(f"FPR test : {overall['test_fpr']:.2%} | Détection globale : {overall['detection_rate']:.2%} | "
          f"ROC-AUC : {overall['roc_auc']:.4f} | PR-AUC : {overall['pr_auc']:.4f}\n")
    for level in ("Family", "Label"):
        t = per_attack[per_attack.level == level].drop(columns="level").sort_values("detection_rate")
        t["detection_rate"] = t.detection_rate.map("{:.1%}".format)
        t["roc_auc"] = t.roc_auc.map("{:.4f}".format)
        print(f"Par {level} :\n{t.to_string(index=False)}\n")

    cm = confusion_matrix(is_attack, alert, labels=[False, True])
    tn, fp, fn, tp = (int(v) for v in cm.ravel())
    overall["confusion_matrix"] = {"TN": tn, "FP": fp, "FN": fn, "TP": tp}
    overall["precision"] = tp / (tp + fp) if tp + fp else 0.0
    print("Matrice de confusion (lignes = réel, colonnes = prédit) :")
    print(pd.DataFrame(cm, index=["Réel bénin", "Réel attaque"],
                       columns=["Prédit normal", "Prédit alerte"]).to_string())
    print(f"Précision des alertes : {overall['precision']:.2%}\n")
    plot_confusion(name, cm, test_meta, alert, threshold, target_fpr)

    with open(RESULTS / f"{name}_metrics.json", "w") as f:
        json.dump({"overall": overall, "per_attack": rows}, f, indent=2)

    fig, ax = plt.subplots(figsize=(7, 6))
    for lab, idx in test_meta[is_attack].groupby("Family").groups.items():
        s = test_scores[idx]
        fpr, tpr, _ = roc_curve(np.r_[np.zeros(len(benign_scores)), np.ones(len(s))], np.r_[benign_scores, s])
        ax.plot(fpr, tpr, label=lab)
    ax.axvline(target_fpr, ls="--", c="grey", lw=0.8)
    ax.set(xscale="log", xlim=(1e-4, 1), xlabel="Taux de faux positifs (log)", ylabel="Taux de détection",
           title=f"{name} — attaques jamais vues à l'entraînement")
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(RESULTS / f"{name}_roc.png", dpi=130)
    plt.close(fig)
    print(f"-> results/{name}_metrics.json, results/{name}_roc.png, results/{name}_confusion.png")
    return overall, per_attack


def plot_confusion(name, cm, test_meta, alert, threshold, target_fpr):
    """Gauche : matrice binaire bénin/attaque. Droite : même chose détaillée par type d'attaque."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 7), gridspec_kw={"width_ratios": [1, 1.1]})

    pct = cm / cm.sum(axis=1, keepdims=True)
    ax1.imshow(pct, cmap="Blues", vmin=0, vmax=1)
    for i in range(2):
        for j in range(2):
            ax1.text(j, i, f"{cm[i, j]:,}\n({pct[i, j]:.1%})", ha="center", va="center", fontsize=12,
                     color="white" if pct[i, j] > 0.5 else "black")
    ax1.set(xticks=[0, 1], yticks=[0, 1], xticklabels=["Normal", "Alerte"], yticklabels=["Bénin", "Attaque"],
            xlabel="Prédit", ylabel="Réel",
            title=f"Bénin vs attaque (seuil {threshold:.3g}, FPR cible {target_fpr:.0%})")

    order = ["BENIGN"] + sorted(set(test_meta.Label) - {"BENIGN"})
    df = pd.DataFrame({"Label": test_meta.Label, "alert": alert})
    counts = df.groupby("Label").alert.agg(["size", "sum"]).reindex(order)
    m = np.c_[counts["size"] - counts["sum"], counts["sum"]].astype(int)
    mp = m / m.sum(axis=1, keepdims=True)
    # Case correcte : Normal pour BENIGN, Alerte pour une attaque.
    # Couleur : +% (vert) sur la case correcte, -% (rouge) sur la case erronée.
    correct = np.zeros_like(mp, dtype=bool)
    correct[0, 0] = True
    correct[1:, 1] = True
    ax2.imshow(np.where(correct, mp, -mp), cmap="RdYlGn", vmin=-1, vmax=1, aspect="auto")
    for i in range(len(order)):
        for j in range(2):
            ax2.text(j, i, f"{m[i, j]:,} ({mp[i, j]:.1%})", ha="center", va="center", fontsize=9)
    ax2.set(xticks=[0, 1], xticklabels=["Normal", "Alerte"], yticks=range(len(order)),
            yticklabels=[f"{lab} (n={n:,})" for lab, n in zip(order, counts["size"], strict=True)],
            xlabel="Prédit", title="Détail par type (vert = bonnes décisions, rouge = erreurs)")

    fig.suptitle(f"{name} — matrice de confusion sur le test", fontsize=14)
    fig.tight_layout()
    fig.savefig(RESULTS / f"{name}_confusion.png", dpi=130)
    plt.close(fig)
