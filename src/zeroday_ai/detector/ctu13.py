"""Test sur CTU-13 : de vrais botnets, sur un autre réseau, jamais vus à l'entraînement.

CTU-13 (Université technique de Prague, 2011) : 13 captures d'un réseau universitaire réel, chacune
avec une ou plusieurs machines infectées par un botnet (Neris, Rbot, Virut, DonBot, Sogou, Murlo,
NSIS.ay). Ni ces botnets ni ce réseau n'ont été vus à l'entraînement.

Étiquettes, d'après la documentation de chaque scénario (README de CTU-13) :
  - botnet : toute connexion de ou vers une machine infectée ;
  - normal : toute connexion de ou vers une machine normale vérifiée (NORMAL_HOSTS) ;
  - fond   : le reste du réseau, non étiqueté (en grande majorité du trafic normal).

Les captures complètes font plusieurs Go : l'analyse porte sur une fenêtre de temps (--hours, toute la
capture si elle est plus courte), avec TOUT le trafic du réseau dans cette fenêtre, pour que les
features de contexte soient exactes. Les fichiers .bz2 sont lus sans être décompressés sur le disque.

Trois scénarios, sans aucune étiquette d'attaque de CTU-13 pour régler le modèle :
  - « sans adaptation » : modèle et seuil de CIC-IDS2017 ;
  - « seuil recalibré » : seuil réglé sur un échantillon du trafic local hors botnet ;
  - « AE adapté »       : autoencodeurs réentraînés sur un autre échantillon de ce trafic.
Le trafic local hors botnet (machines normales et fond) est découpé en trois lots disjoints :
adaptation des autoencodeurs, recalibration, test. Il contient les serveurs du réseau (DNS…), comme
le trafic qu'on enregistrerait sur un vrai réseau. Les fausses alertes sont mesurées sur le lot de
test : machines normales vérifiées, et fond.

Usage : zeroday-ai ctu13 --scenario 13 [--hours 3] [--models ZeroDay-AI ...]
        zeroday-ai ctu13 --scenario all      (les 13 scénarios, puis un tableau récapitulatif)
        zeroday-ai ctu13 capture.pcap --infected 147.32.84.165
"""
import argparse
import copy
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import roc_auc_score

from zeroday_ai.common import MODELS, RESULTS, ROOT, SEED
from zeroday_ai.demo.examples import trim_pcap
from zeroday_ai.detector.adaptive import AdaptiveThreshold
from zeroday_ai.detector.cross_dataset import AdaptedAE
from zeroday_ai.detector.model import ZeroDayAI
from zeroday_ai.detector.predict import prepare
from zeroday_ai.pcap.flows import pcap_to_flows

_TEN = ("147.32.84.165", "147.32.84.191", "147.32.84.192", "147.32.84.193", "147.32.84.204",
        "147.32.84.205", "147.32.84.206", "147.32.84.207", "147.32.84.208", "147.32.84.209")
# scénario -> (capture complète, botnet, machines infectées), d'après les README de CTU-13
CTU13 = {
    1: ("capture20110810", "Neris", _TEN[:1]),
    2: ("capture20110811", "Neris", _TEN[:1]),
    3: ("capture20110812", "Rbot", _TEN[:1]),
    4: ("capture20110815", "Rbot", _TEN[:1]),
    5: ("capture20110815-2", "Virut", _TEN[:1]),
    6: ("capture20110816", "DonBot", _TEN[:1]),
    7: ("capture20110816-2", "Sogou", _TEN[:1]),
    8: ("capture20110816-3", "Murlo", _TEN[:1]),
    9: ("capture20110817", "Neris", _TEN),
    10: ("capture20110818", "Rbot", _TEN),
    11: ("capture20110818-2", "Rbot", _TEN[:3]),
    12: ("capture20110819", "NSIS.ay", _TEN[:3]),
    13: ("capture20110815-3", "Virut", _TEN[:1]),
}
INFECTED_SC13 = CTU13[13][2]
LOCAL_PREFIX = "147.32."      # réseau de l'université
MIN_HOST_FLOWS = 100          # machines classées : au moins 100 connexions émises dans le lot de test
NORMAL_HOSTS = ("147.32.84.170", "147.32.84.134", "147.32.84.164", "147.32.87.36", "147.32.80.9", "147.32.87.11")
VARIANTS = {
    "AE": (["autoencoder"], "max"),
    "Comportement": (["behavior"], "max"),
    "GBM": (["gbm"], "max"),
    "AE+GBM somme": (["autoencoder", "gbm"], "sum"),
    "AE+Comp.+GBM somme": (["autoencoder", "behavior", "gbm"], "sum"),
}
SCENARIOS = ("sans adaptation", "seuil recalibré", "AE adapté", "seuil adaptatif", "AE adapté + seuil adaptatif")
ADAPTIVE = {"seuil adaptatif": "sans adaptation", "AE adapté + seuil adaptatif": "AE adapté"}   # -> modèle de base
SERVICES = {25: "SMTP (spam)", 587: "SMTP (spam)", 443: "443 (commande)", 65500: "65500 (commande)",
            6667: "IRC", 53: "DNS", 80: "HTTP", 137: "NetBIOS", 139: "NetBIOS", 445: "SMB"}


def window(pcap: Path, hours: float, start: float | None, out_dir: Path) -> Path:
    """Extrait [start, start + hours] (début de la capture par défaut) dans un pcap à part, gardé en cache.

    La capture peut être un pcap ou un pcapng, compressé en .bz2 ou non.
    """
    import bz2

    import dpkt

    def open_capture():
        return bz2.open(pcap, "rb") if pcap.suffix == ".bz2" else open(pcap, "rb")

    with open_capture() as f:
        first = next(iter(dpkt.pcap.UniversalReader(f)))[0]
    start = first if start is None else start
    out = out_dir / f"{pcap.name.split('.')[0]}_{int(start)}_{hours:g}h.pcap"
    if not out.exists() and not out.with_suffix(".flows.parquet").exists():
        out_dir.mkdir(parents=True, exist_ok=True)
        tmp = out.with_suffix(".part")
        with open_capture() as src, open(tmp, "wb") as dst:
            n = trim_pcap(src, dst, start, start + 3600 * hours)
        tmp.rename(out)
        print(f"  fenêtre de {hours:g} h : {n:,} paquets -> {out}")
    return out


def cached_flows(pcap: Path, hours: float, start: float | None, out_dir: Path) -> pd.DataFrame:
    """Connexions de la fenêtre, gardées en parquet ; le pcap de la fenêtre (plusieurs Go) est effacé."""
    win = window(pcap, hours, start, out_dir)
    cache = win.with_suffix(".flows.parquet")
    if cache.exists():
        return pd.read_parquet(cache)
    flows = pcap_to_flows(win)
    flows.to_parquet(cache, index=False)
    win.unlink()
    return flows


def label_flows(flows: pd.DataFrame, infected, normal) -> np.ndarray:
    src, dst = flows["Source IP"], flows["Destination IP"]
    bot = (src.isin(infected) | dst.isin(infected)).to_numpy()
    norm = (src.isin(normal) | dst.isin(normal)).to_numpy() & ~bot
    return np.where(bot, "botnet", np.where(norm, "normal", "fond"))


def host_ranking(alert, src, infected):
    """Classement des machines locales par part de leurs connexions émises en alerte.

    C'est la question d'un analyste : quelle machine regarder en premier ? Renvoie le rang de la
    meilleure machine infectée (1 = en tête), le nombre de machines classées et le haut du classement.
    """
    d = pd.DataFrame({"src": src, "alert": alert})
    d = d[d.src.str.startswith(LOCAL_PREFIX)]
    g = d.groupby("src").alert.agg(["size", "mean"])
    g = g[g["size"] >= MIN_HOST_FLOWS].sort_values("mean", ascending=False)
    ranks = sorted(int(np.flatnonzero(g.index == h)[0]) + 1 for h in infected if h in g.index)
    return {"rank": ranks[0] if ranks else None, "ranks": ranks, "n_hosts": len(g),
            "infected_in_top": sum(r <= len(ranks) for r in ranks),   # machines infectées aux premiers rangs
            "top": [(h, round(float(v), 4)) for h, v in g["mean"].head(5).items()]}


def evaluate(model, S, lab, variants, hosts=None, src=None, infected=(), flow_thr=None, settled=None):
    """flow_thr : {variante: seuil par connexion} (seuil adaptatif) ; sinon le seuil fixe du modèle.

    settled : connexions après la mise en route du seuil adaptatif ; détection et fausses alertes y sont
    aussi mesurées (pendant la mise en route, c'est le seuil d'origine qui s'applique).
    """
    rows = []
    for name, (comps, mode) in variants.items():
        s = model.fuse(S, comps, mode)
        thr = flow_thr[name] if flow_thr is not None else model.threshold_for(comps, mode)
        alert = s > thr                                   # seuil fixe ou un seuil par connexion
        b, n = s[lab == "botnet"], s[lab == "normal"]
        rows.append({"variant": name, "detection": float(alert[lab == "botnet"].mean()),
                     "fpr_normal": float(alert[lab == "normal"].mean()),
                     "alert_fond": float(alert[lab == "fond"].mean()),
                     "roc_auc": float(roc_auc_score(np.r_[np.zeros(len(n)), np.ones(len(b))], np.r_[n, b])),
                     "_alert_botnet": alert[lab == "botnet"],
                     "hosts": host_ranking(alert, src, infected) if src is not None else None,
                     "fpr_by_host": ({h: float(alert[hosts == h].mean()) for h in np.unique(hosts[lab == "normal"])}
                                     if hosts is not None else None)})
        if settled is not None:
            for key, label in (("detection_settled", "botnet"), ("fpr_normal_settled", "normal")):
                sel = settled & (lab == label)
                rows[-1][key] = float(alert[sel].mean()) if sel.any() else None
    return rows


def run_model(path: Path, X_all: dict, lab, fond_split, dports, hosts, src, infected, minutes, quick=False):
    model = ZeroDayAI.load(path, device=torch.device("cpu"))
    X = X_all[tuple(model.features)]
    available = set(model.surprisals(X[:2]))
    variants = {k: v for k, v in VARIANTS.items() if set(v[0]) <= available}
    train_f, recal_f = fond_split
    mask = np.ones(len(lab), dtype=bool)
    mask[np.r_[train_f, recal_f]] = False             # le trafic servant à l'adaptation n'est pas compté
    out, built, S_full = [], {}, {}
    for scenario in SCENARIOS:
        base = ADAPTIVE.get(scenario, scenario)
        if base not in built:
            current = model
            if base != "sans adaptation":
                current = copy.copy(model)
                current.calibrate(X[recal_f])
            if base == "AE adapté":
                ae = ZeroDayAI(model.features, fusion=["autoencoder"], mode="max", device=model.device,
                               log=lambda *_: None)
                cut = int(0.8 * len(train_f))
                ae.fit_unsupervised(X[train_f[:cut]], X[train_f[cut:]], epochs=5 if quick else 60)
                ae.calibrate(X[recal_f])
                current = AdaptedAE(ae, current, model.target_fpr)
            built[base], S_full[base] = current, current.surprisals(X)
        current, S_all = built[base], S_full[base]
        S = {k: v[mask] for k, v in S_all.items()}
        flow_thr, var = None, variants
        if scenario in ADAPTIVE:
            # seuil recalculé chaque minute sur tout le trafic du réseau (non étiqueté), modèle final seulement ;
            # référence : celle du modèle (bénin de 2017 sans adaptation, lot de recalibration local sinon)
            var = dict(list(variants.items())[-1:])
            (name, (comps, mode)), = var.items()
            if base == "sans adaptation":
                ref_order = np.arange(len(current.val_ref[comps[0]]))
            else:                                             # moitié B du lot de recalibration (calibrate())
                ref_order = minutes[recal_f][~(np.random.default_rng(SEED).random(len(recal_f)) < 0.5)]
            ada = AdaptiveThreshold(current.fuse(current.val_ref, comps, mode), ref_order, model.target_fpr)
            flow_thr = {name: ada.thresholds(current.fuse(S_all, comps, mode), minutes)[mask]}
        settled = (minutes[mask] >= minutes.min() + AdaptiveThreshold.MIN_MINUTES) if scenario in ADAPTIVE else None
        for r in evaluate(current, S, lab[mask], var, hosts[mask], src[mask], infected, flow_thr, settled):
            alerts = r.pop("_alert_botnet")
            if r["variant"] == list(variants)[-1]:
                svc = pd.Series(dports[mask][lab[mask] == "botnet"]).map(SERVICES).fillna("autre")
                r["by_service"] = pd.Series(alerts).groupby(svc.to_numpy()).agg(["size", "mean"]).to_dict("index")
            out.append({"scenario": scenario, **r})
    return out


def run_capture(pcap: Path, infected, args) -> dict:
    """Évalue tous les modèles demandés sur une fenêtre d'une capture ; affiche et renvoie les résultats."""
    flows = cached_flows(pcap, args.hours, args.start, ROOT / "data" / "ctu13")
    lab = label_flows(flows, infected, NORMAL_HOSTS)
    counts = pd.Series(lab).value_counts()
    print(f"{len(flows):,} flux | " + " | ".join(f"{k} {v:,}" for k, v in counts.items()))
    if counts.get("botnet", 0) < 50:
        print("  trop peu de connexions du botnet dans cette fenêtre : scénario ignoré")
        return {"counts": counts.to_dict(), "results": {}}

    rng = np.random.default_rng(SEED)
    pool = np.arange(len(lab)) if args.contaminated else np.flatnonzero(lab != "botnet")
    local = rng.permutation(pool)                                # trafic local, non étiqueté
    n = min(args.max_fond, len(local) // 3)
    fond_split = (local[:n], local[n:2 * n])                # adaptation des AE, recalibration ; le reste : test
    dports = flows["Destination Port"].to_numpy()
    t = pd.to_datetime(flows["Timestamp"], format="%d/%m/%Y %H:%M:%S")
    minutes = ((t - t.min()).dt.total_seconds() // 60).to_numpy().astype(np.int64)
    # machine normale concernée par chaque flux (source si elle est dans la liste, sinon destination)
    hosts = np.where(flows["Source IP"].isin(NORMAL_HOSTS), flows["Source IP"], flows["Destination IP"])

    results, X_all = {}, {}
    for name in args.models:
        path = Path(name) if Path(name).exists() else MODELS / name
        feats = tuple(ZeroDayAI.load(path, device=torch.device("cpu")).features)
        if feats not in X_all:
            X_all[feats] = prepare(flows.copy(), list(feats), hour_fix=False)
        print(f"\n== {path.name} ==")
        rows = run_model(path, X_all, lab, fond_split, dports, hosts, flows["Source IP"].to_numpy(),
                         infected, minutes, args.quick)
        results[path.name] = rows
        tab = pd.DataFrame(rows).pivot_table(index="variant", columns="scenario",
                                             values=["detection", "fpr_normal", "alert_fond", "roc_auc"],
                                             sort=False).reindex(columns=list(SCENARIOS), level=1)
        print(tab.to_string(float_format="{:.1%}".format))
        best = [r for r in rows if r["scenario"] == "AE adapté" and "by_service" in r][0]
        for r in rows:
            if r["variant"] == best["variant"]:
                h = r["hosts"]
                print(f"  {r['scenario']:<16} machines infectées classées {h['ranks']} sur {h['n_hosts']} | "
                      f"en tête : {h['top'][:3]}")
        print(f"\n{best['variant']}, AE adapté, fausses alertes par machine normale :",
              ", ".join(f"{h} {v:.1%}" for h, v in best["fpr_by_host"].items()))
        print(f"\n{best['variant']}, AE adapté, détection par service :")
        for svc, d in sorted(best["by_service"].items(), key=lambda kv: -kv[1]["size"]):
            print(f"  {svc:<18} {int(d['size']):>7,} flux  {d['mean']:.1%}")
    return {"pcap": pcap.name, "window_hours": args.hours, "start": args.start, "contaminated": args.contaminated,
            "infected": list(infected), "normal_hosts": NORMAL_HOSTS, "counts": counts.to_dict(),
            "results": results}


def summary_table(all_res: dict, model: str, scenario: str = "AE adapté") -> pd.DataFrame:
    """Une ligne par scénario de CTU-13 : variante finale, dans le scénario d'adaptation donné."""
    rows = []
    for sc, res in all_res.items():
        r = [x for x in res["results"].get(model, []) if x["scenario"] == scenario and "by_service" in x]
        if not r:
            continue
        r, h = r[0], r[0]["hosts"]
        rows.append({"scénario": sc, "botnet": CTU13[sc][1], "infectées": len(CTU13[sc][2]),
                     "flux botnet": res["counts"].get("botnet", 0), "détection": r["detection"],
                     "fausses alertes": r["fpr_normal"], "ROC-AUC": r["roc_auc"],
                     "meilleur rang": h["rank"], "infectées en tête": h["infected_in_top"],
                     "machines": h["n_hosts"],
                     "détection après mise en route": r.get("detection_settled"),
                     "FP après mise en route": r.get("fpr_normal_settled")})
    return pd.DataFrame(rows).set_index("scénario")


def main():
    p = argparse.ArgumentParser(description="Teste ZeroDay-AI sur les botnets de CTU-13.")
    p.add_argument("pcap", type=Path, nargs="?", help="une capture quelconque (avec --infected)")
    p.add_argument("--scenario", help="numéro de scénario de CTU-13 (1 à 13) ou « all » ; captures lues dans CSV/")
    p.add_argument("--hours", type=float, default=3.0, help="durée de la fenêtre analysée")
    p.add_argument("--start", type=float, help="début de la fenêtre (horodatage Unix ; défaut : début du fichier)")
    p.add_argument("--infected", nargs="+", help="machines infectées (défaut : celles du scénario)")
    p.add_argument("--models", nargs="+", default=["ZeroDay-AI", "ZeroDay-AI-sans-Bot"],
                   help="dossiers dans models/ (ou chemins)")
    p.add_argument("--max-fond", type=int, default=300_000,
                   help="flux locaux hors botnet pour l'adaptation des AE, et autant pour la recalibration")
    p.add_argument("--contaminated", action="store_true",
                   help="le trafic d'adaptation contient aussi le botnet (machine déjà infectée à l'enregistrement)")
    p.add_argument("--quick", action="store_true")
    args = p.parse_args()
    t0 = time.time()
    if (args.pcap is None) == (args.scenario is None):
        p.error("donner soit une capture, soit --scenario")
    suffix = "_contamine" if args.contaminated else ""
    RESULTS.mkdir(exist_ok=True)

    if args.pcap is not None:
        res = run_capture(args.pcap, args.infected or INFECTED_SC13, args)
        out = RESULTS / f"ctu13_{args.pcap.name.split('.')[0]}{suffix}.json"
        out.write_text(json.dumps(res, indent=2, ensure_ascii=False))
        print(f"\n-> {out} ({(time.time() - t0) / 60:.1f} min)")
        return

    numbers = list(CTU13) if args.scenario == "all" else [int(args.scenario)]
    all_res = {}
    for sc in numbers:
        stem, botnet, infected = CTU13[sc]
        files = sorted((ROOT / "CSV").glob(f"{stem}.truncated.pcap*"))
        if not files:
            print(f"\n#### Scénario {sc} ({botnet}) : capture {stem}.truncated.pcap.bz2 absente de CSV/, ignoré")
            continue
        print(f"\n#################### Scénario {sc} : {botnet}, {len(infected)} machine(s) infectée(s) "
              f"####################")
        try:
            all_res[sc] = run_capture(files[0], args.infected or infected, args)
        except Exception as e:                    # un scénario illisible ne doit pas arrêter les autres
            print(f"  échec du scénario {sc} : {type(e).__name__}: {e}")
            continue
        out = RESULTS / f"ctu13_sc{sc}{suffix}.json"
        out.write_text(json.dumps({"scenario": sc, "botnet": botnet, **all_res[sc]}, indent=2, ensure_ascii=False))

    if len(numbers) > 1:
        summary = {}
        for model in args.models:
            name = Path(model).name
            tab = summary_table(all_res, name)
            if tab.empty:
                continue
            summary[name] = tab.reset_index().to_dict("records")
            print(f"\n======== {name} : autoencodeurs adaptés, variante finale ========")
            print(tab.to_string(formatters={c: "{:.1%}".format for c in ("détection", "fausses alertes")}
                                | {"ROC-AUC": "{:.3f}".format}))
            # comparaison des adaptations : détection / fausses alertes (machines normales) par scénario
            comp = {}
            for scen in ("seuil recalibré", "AE adapté", "seuil adaptatif", "AE adapté + seuil adaptatif"):
                t = summary_table(all_res, name, scen)
                if not t.empty:
                    comp[(scen, "détection")] = t["détection"]
                    comp[(scen, "FP")] = t["fausses alertes"]
                    if scen in ADAPTIVE:
                        comp[(scen, "dét. après 30 min")] = t["détection après mise en route"]
                        comp[(scen, "FP après 30 min")] = t["FP après mise en route"]
            comp = pd.DataFrame(comp)
            comp.loc["médiane"] = comp.median()
            summary[f"{name} | adaptations"] = {f"{a} | {b}": v.to_dict() for (a, b), v in comp.items()}
            print(f"\n======== {name} : comparaison des adaptations (variante finale) ========")
            print(comp.to_string(float_format="{:.1%}".format))
        out = RESULTS / f"ctu13_all{suffix}.json"
        out.write_text(json.dumps({"hours": args.hours, "contaminated": args.contaminated, "summary": summary},
                                  indent=2, ensure_ascii=False))
    print(f"\n-> results/ctu13_*{suffix}.json ({(time.time() - t0) / 60:.1f} min)")


if __name__ == "__main__":
    main()
