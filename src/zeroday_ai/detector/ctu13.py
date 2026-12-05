"""Test sur CTU-13 : un vrai botnet, sur un autre réseau, jamais vu à l'entraînement.

CTU-13 (Université technique de Prague, 2011) : 13 captures d'un réseau universitaire réel, chacune
avec une ou plusieurs machines infectées par un botnet. Le scénario 13 (capture20110815-3) contient
le botnet Virut : une machine infectée qui contacte ses serveurs de commande, envoie du spam et
balaye le réseau. Ni ce botnet ni ce réseau n'ont été vus à l'entraînement.

Étiquettes, d'après la documentation de CTU-13 :
  - botnet : toute connexion de ou vers une machine infectée (--infected) ;
  - normal : toute connexion de ou vers une machine normale vérifiée (NORMAL_HOSTS) ;
  - fond   : le reste du réseau, non étiqueté (en grande majorité du trafic normal).

Le fichier complet fait plusieurs Go : l'analyse porte sur une fenêtre de temps (--hours), avec
TOUT le trafic du réseau dans cette fenêtre, pour que les features de contexte soient exactes.

Trois scénarios, sans aucune étiquette d'attaque de CTU-13 pour régler le modèle :
  - « sans adaptation » : modèle et seuil de CIC-IDS2017 ;
  - « seuil recalibré » : seuil réglé sur un échantillon du trafic local hors botnet ;
  - « AE adapté »       : autoencodeurs réentraînés sur un autre échantillon de ce trafic.
Le trafic local hors botnet (machines normales et fond) est découpé en trois lots disjoints :
adaptation des autoencodeurs, recalibration, test. Il contient les serveurs du réseau (DNS…), comme
le trafic qu'on enregistrerait sur un vrai réseau. Les fausses alertes sont mesurées sur le lot de
test : machines normales vérifiées, et fond.

Usage : zeroday-ai ctu13 capture20110815-3.truncated.pcap [--hours 3] [--models ZeroDay-AI ...]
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
from zeroday_ai.detector.cross_dataset import AdaptedAE
from zeroday_ai.detector.model import ZeroDayAI
from zeroday_ai.detector.predict import prepare
from zeroday_ai.pcap.flows import pcap_to_flows

INFECTED_SC13 = ("147.32.84.165",)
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
SCENARIOS = ("sans adaptation", "seuil recalibré", "AE adapté")
SERVICES = {25: "SMTP (spam)", 587: "SMTP (spam)", 443: "443 (commande)", 65500: "65500 (commande)",
            6667: "IRC", 53: "DNS", 80: "HTTP", 137: "NetBIOS", 139: "NetBIOS", 445: "SMB"}


def window(pcap: Path, hours: float, start: float | None, out_dir: Path) -> Path:
    """Extrait [start, start + hours] (début de la capture par défaut) dans un pcap à part, gardé en cache."""
    import dpkt

    with open(pcap, "rb") as f:
        first = next(iter(dpkt.pcap.UniversalReader(f)))[0]
    start = first if start is None else start
    out = out_dir / f"{pcap.stem}_{int(start)}_{hours:g}h.pcap"
    if not out.exists():
        out_dir.mkdir(parents=True, exist_ok=True)
        tmp = out.with_suffix(".part")
        with open(pcap, "rb") as src, open(tmp, "wb") as dst:
            n = trim_pcap(src, dst, start, start + 3600 * hours)
        tmp.rename(out)
        print(f"  fenêtre de {hours:g} h : {n:,} paquets -> {out}")
    return out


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
    ranks = [int(np.flatnonzero(g.index == h)[0]) + 1 for h in infected if h in g.index]
    return {"rank": min(ranks) if ranks else None, "n_hosts": len(g),
            "top": [(h, round(float(v), 4)) for h, v in g["mean"].head(5).items()]}


def evaluate(model, S, lab, variants, hosts=None, src=None, infected=()):
    rows = []
    for name, (comps, mode) in variants.items():
        thr = model.threshold_for(comps, mode)
        s = model.fuse(S, comps, mode)
        b, n, f = s[lab == "botnet"], s[lab == "normal"], s[lab == "fond"]
        rows.append({"variant": name, "detection": float((b > thr).mean()), "fpr_normal": float((n > thr).mean()),
                     "alert_fond": float((f > thr).mean()),
                     "roc_auc": float(roc_auc_score(np.r_[np.zeros(len(n)), np.ones(len(b))], np.r_[n, b])),
                     "_alert_botnet": b > thr,
                     "hosts": host_ranking(s > thr, src, infected) if src is not None else None,
                     "fpr_by_host": ({h: float((s[hosts == h] > thr).mean()) for h in np.unique(hosts[lab == "normal"])}
                                     if hosts is not None else None)})
    return rows


def run_model(path: Path, X_all: dict, lab, fond_split, dports, hosts, src, infected, quick=False):
    model = ZeroDayAI.load(path, device=torch.device("cpu"))
    X = X_all[tuple(model.features)]
    available = set(model.surprisals(X[:2]))
    variants = {k: v for k, v in VARIANTS.items() if set(v[0]) <= available}
    train_f, recal_f = fond_split
    out = []
    for scenario in SCENARIOS:
        current = model
        if scenario != "sans adaptation":
            current = copy.copy(model)
            current.calibrate(X[recal_f])
        if scenario == "AE adapté":
            ae = ZeroDayAI(model.features, fusion=["autoencoder"], mode="max", device=model.device,
                           log=lambda *_: None)
            cut = int(0.8 * len(train_f))
            ae.fit_unsupervised(X[train_f[:cut]], X[train_f[cut:]], epochs=5 if quick else 60)
            ae.calibrate(X[recal_f])
            current = AdaptedAE(ae, current, model.target_fpr)
        mask = np.ones(len(lab), dtype=bool)
        mask[np.r_[train_f, recal_f]] = False         # le fond servant à l'adaptation n'est pas compté
        S = {k: v[mask] for k, v in current.surprisals(X).items()}
        for r in evaluate(current, S, lab[mask], variants, hosts[mask], src[mask], infected):
            alerts = r.pop("_alert_botnet")
            if r["variant"] == list(variants)[-1]:
                svc = pd.Series(dports[mask][lab[mask] == "botnet"]).map(SERVICES).fillna("autre")
                r["by_service"] = pd.Series(alerts).groupby(svc.to_numpy()).agg(["size", "mean"]).to_dict("index")
            out.append({"scenario": scenario, **r})
    return out


def main():
    p = argparse.ArgumentParser(description="Teste ZeroDay-AI sur le botnet du scénario 13 de CTU-13.")
    p.add_argument("pcap", type=Path)
    p.add_argument("--hours", type=float, default=3.0, help="durée de la fenêtre analysée")
    p.add_argument("--start", type=float, help="début de la fenêtre (horodatage Unix ; défaut : début du fichier)")
    p.add_argument("--infected", nargs="+", default=list(INFECTED_SC13))
    p.add_argument("--models", nargs="+", default=["ZeroDay-AI", "ZeroDay-AI-sans-Bot"],
                   help="dossiers dans models/ (ou chemins)")
    p.add_argument("--max-fond", type=int, default=300_000,
                   help="flux locaux hors botnet pour l'adaptation des AE, et autant pour la recalibration")
    p.add_argument("--contaminated", action="store_true",
                   help="le trafic d'adaptation contient aussi le botnet (machine déjà infectée à l'enregistrement)")
    p.add_argument("--quick", action="store_true")
    args = p.parse_args()
    t0 = time.time()

    pcap = window(args.pcap, args.hours, args.start, ROOT / "data" / "ctu13")
    flows = pcap_to_flows(pcap)
    lab = label_flows(flows, args.infected, NORMAL_HOSTS)
    counts = pd.Series(lab).value_counts()
    print(f"{len(flows):,} flux | " + " | ".join(f"{k} {v:,}" for k, v in counts.items()))

    rng = np.random.default_rng(SEED)
    pool = np.arange(len(lab)) if args.contaminated else np.flatnonzero(lab != "botnet")
    local = rng.permutation(pool)                                # trafic local, non étiqueté
    n = min(args.max_fond, len(local) // 3)
    fond_split = (local[:n], local[n:2 * n])                # adaptation des AE, recalibration ; le reste : test
    dports = flows["Destination Port"].to_numpy()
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
                         args.infected, args.quick)
        results[path.name] = rows
        tab = pd.DataFrame(rows).pivot_table(index="variant", columns="scenario",
                                             values=["detection", "fpr_normal", "alert_fond", "roc_auc"],
                                             sort=False).reindex(columns=list(SCENARIOS), level=1)
        print(tab.to_string(float_format="{:.1%}".format))
        best = [r for r in rows if r["scenario"] == "AE adapté" and "by_service" in r][0]
        for r in rows:
            if r["variant"] == best["variant"]:
                h = r["hosts"]
                print(f"  {r['scenario']:<16} machine infectée classée {h['rank']} sur {h['n_hosts']} | "
                      f"en tête : {h['top'][:3]}")
        print(f"\n{best['variant']}, AE adapté, fausses alertes par machine normale :",
              ", ".join(f"{h} {v:.1%}" for h, v in best["fpr_by_host"].items()))
        print(f"\n{best['variant']}, AE adapté, détection par service :")
        for svc, d in sorted(best["by_service"].items(), key=lambda kv: -kv[1]["size"]):
            print(f"  {svc:<18} {int(d['size']):>7,} flux  {d['mean']:.1%}")

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"ctu13_sc13{'_contamine' if args.contaminated else ''}.json"
    out.write_text(json.dumps({"pcap": args.pcap.name, "window_hours": args.hours, "start": args.start,
                               "contaminated": args.contaminated,
                               "infected": args.infected, "normal_hosts": NORMAL_HOSTS,
                               "counts": counts.to_dict(), "results": results}, indent=2, ensure_ascii=False))
    print(f"\n-> {out} ({(time.time() - t0) / 60:.1f} min)")


if __name__ == "__main__":
    main()
