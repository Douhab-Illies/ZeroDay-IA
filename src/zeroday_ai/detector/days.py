"""Évaluation « un jour mis de côté » : le modèle n'a jamais vu le jour testé.

CIC-IDS2017 couvre 5 jours, et chaque famille d'attaques n'apparaît qu'un seul jour (force brute le
mardi, DoS et Heartbleed le mercredi, attaques web et infiltration le jeudi, bot, scan de ports et
DDoS le vendredi). Pour chaque jour J :
  - entraînement : trafic normal et attaques des 4 autres jours seulement ;
  - test : tout le trafic de J, normal et attaques.

C'est plus strict que le découpage aléatoire 60/20/20 de l'évaluation principale, où le trafic
normal de test vient des mêmes heures que celui d'entraînement. Ici, le seuil fixé pour 1 % de
fausses alertes doit tenir sur une journée entière jamais vue, et les attaques du jour sont toutes
de familles absentes de l'entraînement.

Erreurs d'étiquetage : une partie du trafic « BENIGN » de CIC-IDS2017 est en réalité un scan de ports
(surtout le jeudi, 15 % du bénin, et le vendredi, 8 %). Les fausses alertes sont donc aussi données
hors trafic « bénin » dont la source contacte au moins SCAN_PORTS ports différents en une minute.

Seuil adaptatif (detector/adaptive.py) : pour le modèle final, le jour testé est aussi rejoué minute
par minute avec un seuil recalculé sur les 3 heures précédentes, sans étiquette.

Usage : zeroday-ai days [--quick] [--no-context]
"""
import argparse
import json
import time

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from zeroday_ai.common import RESULTS, SEED
from zeroday_ai.detector.adaptive import AdaptiveThreshold
from zeroday_ai.detector.data import balanced_attack_index, load_dataset, variant_tag
from zeroday_ai.detector.model import ZeroDayAI

SCAN_PORTS = 100      # bénin qui ressemble à un scan : source vers >= 100 ports distincts en 1 min
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
JOURS = dict(zip(DAYS, ["lundi", "mardi", "mercredi", "jeudi", "vendredi"], strict=True))
VARIANTS = {
    "AE": (["autoencoder"], "max"),
    "Comportement": (["behavior"], "max"),
    "GBM": (["gbm"], "max"),
    "AE+GBM somme": (["autoencoder", "gbm"], "sum"),
    "AE+Comp.+GBM somme": (["autoencoder", "behavior", "gbm"], "sum"),
}


def run_day(X, feats, lab, fam, day, held, scanlike, minute=None, seed=SEED, quick=False, cap=20_000,
            save_scores=None):
    """Entraîne sans le jour `held`, teste sur ce jour. Renvoie les lignes de résultats.

    save_scores : dossier où écrire les surprises de chaque connexion testée et du bénin de référence,
    avec leur minute (pour étudier un seuil adaptatif sans réentraîner).
    """
    benign = lab == "BENIGN"
    rng = np.random.default_rng(seed)
    other = np.flatnonzero(benign & (day != held))
    other = rng.permutation(other)
    k = int(0.8 * len(other))
    b_tr, b_va = other[:k], other[k:]
    b_te = np.flatnonzero(benign & (day == held))
    known = np.flatnonzero(~benign & (day != held))
    known = known[balanced_attack_index(lab[known], cap, seed)]
    test_att = np.flatnonzero(~benign & (day == held))
    if quick:
        b_tr, b_va, b_te = (rng.choice(a, min(len(a), n), replace=False) for a, n in
                            ((b_tr, 150_000), (b_va, 60_000), (b_te, 60_000)))
    print(f"  bénin train {len(b_tr):,} / val {len(b_va):,} / test {len(b_te):,} | attaques connues "
          f"{len(known):,} ({', '.join(sorted(set(fam[known])))}) | attaques testées {len(test_att):,}")

    model = ZeroDayAI(feats, seed=seed, log=lambda *a: None)
    model.fit_unsupervised(X[b_tr], X[b_va], epochs=5 if quick else 60)
    model.fit_supervised(X[b_tr], X[known], epochs=2 if quick else 12)
    model.calibrate(X[b_va])
    S_b = model.surprisals(X[b_te])
    S_a = model.surprisals(X[test_att]) if len(test_att) else None
    if save_scores is not None and minute is not None:
        save_scores.mkdir(parents=True, exist_ok=True)
        ref = b_va[~(np.random.default_rng(SEED).random(len(b_va)) < 0.5)]    # moitié B de calibrate()
        te = np.r_[b_te, test_att]
        np.savez_compressed(
            save_scores / f"{held}.npz",
            **{f"test_{k}": np.r_[S_b[k], S_a[k]] if S_a is not None else S_b[k] for k in S_b},
            **{f"ref_{k}": v for k, v in model.val_ref.items()},
            test_minute=minute[te], test_benign=lab[te] == "BENIGN", test_family=fam[te].astype(str),
            test_scanlike=scanlike[te], ref_minute=minute[ref], ref_day=day[ref].astype(str))

    rows = []
    for name, (comps, mode) in VARIANTS.items():
        if "behavior" in comps and not model.beh_idx:
            continue
        thr = model.threshold_for(comps, mode)
        sb = model.fuse(S_b, comps, mode)
        clean = ~scanlike[b_te]
        row = {"day": held, "variant": name, "n_benign": len(b_te), "fpr": float((sb > thr).mean()),
               "fpr_hors_scans": float((sb[clean] > thr).mean()), "part_scans": float(1 - clean.mean()),
               "families": {}}
        if S_a is not None:
            sa = model.fuse(S_a, comps, mode)
            row["detection"] = float((sa > thr).mean())
            row["roc_auc"] = float(roc_auc_score(np.r_[np.zeros(len(sb)), np.ones(len(sa))], np.r_[sb, sa]))
            for f in np.unique(fam[test_att]):
                m = fam[test_att] == f
                row["families"][f] = {"n": int(m.sum()), "detection": float((sa[m] > thr).mean())}
        if name == list(VARIANTS)[-1] and minute is not None:          # modèle final seulement
            row.update(adaptive_eval(model, comps, mode, S_b, S_a, b_te, test_att, b_va, minute, day,
                                     fam, scanlike))
        rows.append(row)
    return rows


def adaptive_eval(model, comps, mode, S_b, S_a, b_te, test_att, b_va, minute, day, fam, scanlike):
    """Rejoue le jour testé avec le seuil adaptatif (référence : moitié B du bénin de validation)."""
    ref_idx = b_va[~(np.random.default_rng(SEED).random(len(b_va)) < 0.5)]     # moitié B de calibrate()
    ref_key = np.array([DAYS.index(d) for d in day[ref_idx]]) * 10_000 + minute[ref_idx]
    ada = AdaptiveThreshold(model.fuse(model.val_ref, comps, mode), ref_key, model.target_fpr)
    te = np.r_[b_te, test_att] if S_a is not None else b_te
    s = model.fuse(S_b, comps, mode)
    if S_a is not None:
        s = np.r_[s, model.fuse(S_a, comps, mode)]
    alert = s > ada.thresholds(s, minute[te])
    nb = len(b_te)
    clean = ~scanlike[b_te]
    out = {"adaptive_fpr": float(alert[:nb].mean()), "adaptive_fpr_hors_scans": float(alert[:nb][clean].mean()),
           "adaptive_families": {}}
    if S_a is not None:
        fa = fam[test_att]
        out["adaptive_detection"] = float(alert[nb:].mean())
        for f in np.unique(fa):
            out["adaptive_families"][f] = float(alert[nb:][fa == f].mean())
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true")
    p.add_argument("--no-context", action="store_true")
    p.add_argument("--ports", action="store_true", help="avec les catégories de port (défaut : sans)")
    p.add_argument("--save-scores", action="store_true",
                   help="garde les surprises par connexion dans results/days_scores/ (étude du seuil adaptatif)")
    args = p.parse_args()
    t0 = time.time()
    df, feats = load_dataset(context=not args.no_context, ports=args.ports)
    X = df[feats].to_numpy(np.float32)
    lab, fam, day = df.Label.to_numpy(), df.Family.to_numpy(), df.Day.to_numpy()
    scanlike = (df["ctx_src_dports_1m"].to_numpy() >= SCAN_PORTS if "ctx_src_dports_1m" in df
                else np.zeros(len(df), bool))

    rows = []
    for held in DAYS:
        print(f"\n== Jour mis de côté : {JOURS[held]} ==")
        r = run_day(X, feats, lab, fam, day, held, scanlike,
                    df["Minute"].to_numpy() if "Minute" in df else None, quick=args.quick,
                    save_scores=RESULTS / "days_scores" if args.save_scores else None)
        rows += r
        for x in r:
            fams = ", ".join(f"{f} {v['detection']:.1%}" for f, v in x["families"].items())
            print(f"  {x['variant']:<20} fausses alertes {x['fpr']:.2%} (hors scans {x['fpr_hors_scans']:.2%})"
                  + (f" | détection {x['detection']:.1%} ({fams})" if "detection" in x else ""))

    res = pd.DataFrame(rows)
    fpr = res.pivot(index="day", columns="variant", values="fpr").loc[DAYS]
    fpr.index = [JOURS[d] for d in fpr.index]
    clean = res.pivot(index="day", columns="variant", values="fpr_hors_scans").loc[DAYS]
    clean.index = fpr.index
    share = res.groupby("day").part_scans.first().loc[DAYS]
    print("\n======== Fausses alertes sur le jour jamais vu (cible 1 %) ========")
    print(fpr.to_string(float_format="{:.2%}".format))
    print("\n======== Idem, hors bénin qui ressemble à un scan ========")
    print(clean.assign(**{"part du bénin écartée": share.to_numpy()}).to_string(float_format="{:.2%}".format))
    ada = res.dropna(subset=["adaptive_fpr"]).set_index("day").loc[DAYS]
    print(f"\n======== {list(VARIANTS)[-1]} : seuil fixe ou adaptatif ========")
    print(pd.DataFrame({
        "fixe": ada.fpr, "adaptatif": ada.adaptive_fpr,
        "fixe, hors scans": ada.fpr_hors_scans, "adaptatif, hors scans": ada.adaptive_fpr_hors_scans,
    }).rename(index=JOURS).to_string(float_format="{:.2%}".format))
    for d, x in ada.iterrows():
        if x["adaptive_families"]:
            print(f"  {JOURS[d]:<9} détection fixe / adaptatif : " + ", ".join(
                f"{f} {x['families'][f]['detection']:.1%} / {v:.1%}" for f, v in x["adaptive_families"].items()))
    fam_rows = [{"family": f, "variant": x["variant"], "detection": v["detection"], "n": v["n"]}
                for x in rows for f, v in x["families"].items()]
    det = pd.DataFrame(fam_rows).pivot(index="family", columns="variant", values="detection")
    print("\n======== Détection des familles du jour jamais vu ========")
    print(det.to_string(float_format="{:.1%}".format))

    tag = variant_tag(not args.no_context, args.ports)
    out = RESULTS / f"zeroday_ai_days{tag}.json"
    RESULTS.mkdir(exist_ok=True)
    out.write_text(json.dumps({"quick": args.quick, "context": not args.no_context, "ports": args.ports,
                               "rows": rows}, indent=2, ensure_ascii=False))
    print(f"-> {out} ({(time.time() - t0) / 60:.1f} min)")


if __name__ == "__main__":
    main()
