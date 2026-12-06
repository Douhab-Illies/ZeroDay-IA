"""Test on CTU-13: real botnets, on another network, never seen in training.

CTU-13 (Czech Technical University in Prague, 2011): 13 captures of a real university network, each
with one or more hosts infected by a botnet (Neris, Rbot, Virut, DonBot, Sogou, Murlo, NSIS.ay).
Neither these botnets nor this network were seen in training.

Labels, from the documentation of each scenario (CTU-13 README):
  - botnet    : any connection from or to an infected host;
  - normal    : any connection from or to a verified normal host (NORMAL_HOSTS);
  - background: the rest of the network, unlabeled (mostly normal traffic).

The full captures are several GB: the analysis covers a time window (--hours, the whole capture if
it is shorter), with ALL the network traffic in that window, so that the context features are
exact. The .bz2 files are read without being decompressed on disk.

Scenarios, without any CTU-13 attack label to tune the model:
  - "no adaptation": CIC-IDS2017 model and threshold;
  - "recalibrated threshold": threshold set on a sample of the local non-botnet traffic;
  - "adapted AE": autoencoders retrained on another sample of that traffic;
  - "adaptive threshold" and "adapted AE + adaptive threshold": the same, with the threshold
    recomputed every minute (detector/adaptive.py).
The local non-botnet traffic (normal hosts and background) is split into three disjoint batches:
autoencoder adaptation, recalibration, test. It includes the network's servers (DNS...), like the
traffic one would record on a real network. False alerts are measured on the test batch: verified
normal hosts, and background.

Usage: zeroday-ai ctu13 --scenario 13 [--hours 3] [--models ZeroDay-AI ...]
       zeroday-ai ctu13 --scenario all      (the 13 scenarios, then a summary table)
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
# scenario -> (full capture, botnet, infected hosts), from the CTU-13 READMEs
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
LOCAL_PREFIX = "147.32."      # university network
MIN_HOST_FLOWS = 100          # ranked hosts: at least 100 connections sent in the test batch
NORMAL_HOSTS = ("147.32.84.170", "147.32.84.134", "147.32.84.164", "147.32.87.36", "147.32.80.9", "147.32.87.11")
VARIANTS = {
    "AE": (["autoencoder"], "max"),
    "Behavior": (["behavior"], "max"),
    "GBM": (["gbm"], "max"),
    "AE+GBM sum": (["autoencoder", "gbm"], "sum"),
    "AE+Beh.+GBM sum": (["autoencoder", "behavior", "gbm"], "sum"),
}
SCENARIOS = ("no adaptation", "recalibrated threshold", "adapted AE", "adaptive threshold",
             "adapted AE + adaptive threshold")
ADAPTIVE = {"adaptive threshold": "no adaptation", "adapted AE + adaptive threshold": "adapted AE"}   # -> base model
SERVICES = {25: "SMTP (spam)", 587: "SMTP (spam)", 443: "443 (command)", 65500: "65500 (command)",
            6667: "IRC", 53: "DNS", 80: "HTTP", 137: "NetBIOS", 139: "NetBIOS", 445: "SMB"}


def window(pcap: Path, hours: float, start: float | None, out_dir: Path) -> Path:
    """Extracts [start, start + hours] (start of the capture by default) into a separate, cached pcap.

    The capture may be a pcap or a pcapng, compressed as .bz2 or not.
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
        print(f"  {hours:g} h window: {n:,} packets -> {out}")
    return out


def cached_flows(pcap: Path, hours: float, start: float | None, out_dir: Path) -> pd.DataFrame:
    """Connections of the window, kept as parquet; the window pcap (several GB) is deleted."""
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
    return np.where(bot, "botnet", np.where(norm, "normal", "background"))


def host_ranking(alert, src, infected):
    """Ranking of the local hosts by share of their sent connections in alert.

    This is an analyst's question: which host should be looked at first? Returns the rank of the
    best infected host (1 = top), the number of ranked hosts and the top of the ranking.
    """
    d = pd.DataFrame({"src": src, "alert": alert})
    d = d[d.src.str.startswith(LOCAL_PREFIX)]
    g = d.groupby("src").alert.agg(["size", "mean"])
    g = g[g["size"] >= MIN_HOST_FLOWS].sort_values("mean", ascending=False)
    ranks = sorted(int(np.flatnonzero(g.index == h)[0]) + 1 for h in infected if h in g.index)
    return {"rank": ranks[0] if ranks else None, "ranks": ranks, "n_hosts": len(g),
            "infected_in_top": sum(r <= len(ranks) for r in ranks),   # infected hosts in the top ranks
            "top": [(h, round(float(v), 4)) for h, v in g["mean"].head(5).items()]}


def evaluate(model, S, lab, variants, hosts=None, src=None, infected=(), flow_thr=None, settled=None):
    """flow_thr: {variant: threshold per connection} (adaptive threshold); otherwise the model's fixed threshold.

    settled: connections after the warm-up of the adaptive threshold; detection and false alerts are
    also measured there (during warm-up, the original threshold applies).
    """
    rows = []
    for name, (comps, mode) in variants.items():
        s = model.fuse(S, comps, mode)
        thr = flow_thr[name] if flow_thr is not None else model.threshold_for(comps, mode)
        alert = s > thr                                   # fixed threshold or one threshold per connection
        b, n = s[lab == "botnet"], s[lab == "normal"]
        rows.append({"variant": name, "detection": float(alert[lab == "botnet"].mean()),
                     "fpr_normal": float(alert[lab == "normal"].mean()),
                     "alert_background": float(alert[lab == "background"].mean()),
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


def run_model(path: Path, X_all: dict, lab, local_split, dports, hosts, src, infected, minutes, quick=False):
    model = ZeroDayAI.load(path, device=torch.device("cpu"))
    X = X_all[tuple(model.features)]
    available = set(model.surprisals(X[:2]))
    variants = {k: v for k, v in VARIANTS.items() if set(v[0]) <= available}
    train_f, recal_f = local_split
    mask = np.ones(len(lab), dtype=bool)
    mask[np.r_[train_f, recal_f]] = False             # the traffic used for adaptation is not counted
    out, built, S_full = [], {}, {}
    for scenario in SCENARIOS:
        base = ADAPTIVE.get(scenario, scenario)
        if base not in built:
            current = model
            if base != "no adaptation":
                current = copy.copy(model)
                current.calibrate(X[recal_f])
            if base == "adapted AE":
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
            # threshold recomputed every minute on all the network traffic (unlabeled), final model only;
            # reference: the model's (2017 benign without adaptation, local recalibration batch otherwise)
            var = dict(list(variants.items())[-1:])
            (name, (comps, mode)), = var.items()
            if base == "no adaptation":
                ref_order = np.arange(len(current.val_ref[comps[0]]))
            else:                                             # half B of the recalibration batch (calibrate())
                ref_order = minutes[recal_f][~(np.random.default_rng(SEED).random(len(recal_f)) < 0.5)]
            ada = AdaptiveThreshold(current.fuse(current.val_ref, comps, mode), ref_order, model.target_fpr)
            flow_thr = {name: ada.thresholds(current.fuse(S_all, comps, mode), minutes)[mask]}
        settled = (minutes[mask] >= minutes.min() + AdaptiveThreshold.MIN_MINUTES) if scenario in ADAPTIVE else None
        for r in evaluate(current, S, lab[mask], var, hosts[mask], src[mask], infected, flow_thr, settled):
            alerts = r.pop("_alert_botnet")
            if r["variant"] == list(variants)[-1]:
                svc = pd.Series(dports[mask][lab[mask] == "botnet"]).map(SERVICES).fillna("other")
                r["by_service"] = pd.Series(alerts).groupby(svc.to_numpy()).agg(["size", "mean"]).to_dict("index")
            out.append({"scenario": scenario, **r})
    return out


def run_capture(pcap: Path, infected, args) -> dict:
    """Evaluates all the requested models on a window of a capture; prints and returns the results."""
    flows = cached_flows(pcap, args.hours, args.start, ROOT / "data" / "ctu13")
    lab = label_flows(flows, infected, NORMAL_HOSTS)
    counts = pd.Series(lab).value_counts()
    print(f"{len(flows):,} flows | " + " | ".join(f"{k} {v:,}" for k, v in counts.items()))
    if counts.get("botnet", 0) < 50:
        print("  too few botnet connections in this window: scenario skipped")
        return {"counts": counts.to_dict(), "results": {}}

    rng = np.random.default_rng(SEED)
    pool = np.arange(len(lab)) if args.contaminated else np.flatnonzero(lab != "botnet")
    local = rng.permutation(pool)                                # local traffic, unlabeled
    n = min(args.max_local, len(local) // 3)
    local_split = (local[:n], local[n:2 * n])               # AE adaptation, recalibration; the rest: test
    dports = flows["Destination Port"].to_numpy()
    t = pd.to_datetime(flows["Timestamp"], format="%d/%m/%Y %H:%M:%S")
    minutes = ((t - t.min()).dt.total_seconds() // 60).to_numpy().astype(np.int64)
    # normal host involved in each flow (source if it is in the list, otherwise destination)
    hosts = np.where(flows["Source IP"].isin(NORMAL_HOSTS), flows["Source IP"], flows["Destination IP"])

    results, X_all = {}, {}
    for name in args.models:
        path = Path(name) if Path(name).exists() else MODELS / name
        feats = tuple(ZeroDayAI.load(path, device=torch.device("cpu")).features)
        if feats not in X_all:
            X_all[feats] = prepare(flows.copy(), list(feats), hour_fix=False)
        print(f"\n== {path.name} ==")
        rows = run_model(path, X_all, lab, local_split, dports, hosts, flows["Source IP"].to_numpy(),
                         infected, minutes, args.quick)
        results[path.name] = rows
        tab = pd.DataFrame(rows).pivot_table(index="variant", columns="scenario",
                                             values=["detection", "fpr_normal", "alert_background", "roc_auc"],
                                             sort=False).reindex(columns=list(SCENARIOS), level=1)
        print(tab.to_string(float_format="{:.1%}".format))
        best = [r for r in rows if r["scenario"] == "adapted AE" and "by_service" in r][0]
        for r in rows:
            if r["variant"] == best["variant"]:
                h = r["hosts"]
                print(f"  {r['scenario']:<16} infected hosts ranked {h['ranks']} out of {h['n_hosts']} | "
                      f"top: {h['top'][:3]}")
        print(f"\n{best['variant']}, adapted AE, false alerts per normal host:",
              ", ".join(f"{h} {v:.1%}" for h, v in best["fpr_by_host"].items()))
        print(f"\n{best['variant']}, adapted AE, detection per service:")
        for svc, d in sorted(best["by_service"].items(), key=lambda kv: -kv[1]["size"]):
            print(f"  {svc:<18} {int(d['size']):>7,} flows  {d['mean']:.1%}")
    return {"pcap": pcap.name, "window_hours": args.hours, "start": args.start, "contaminated": args.contaminated,
            "infected": list(infected), "normal_hosts": NORMAL_HOSTS, "counts": counts.to_dict(),
            "results": results}


def summary_table(all_res: dict, model: str, scenario: str = "adapted AE") -> pd.DataFrame:
    """One row per CTU-13 scenario: final variant, in the given adaptation scenario."""
    rows = []
    for sc, res in all_res.items():
        r = [x for x in res["results"].get(model, []) if x["scenario"] == scenario and "by_service" in x]
        if not r:
            continue
        r, h = r[0], r[0]["hosts"]
        rows.append({"scenario": sc, "botnet": CTU13[sc][1], "infected": len(CTU13[sc][2]),
                     "botnet flows": res["counts"].get("botnet", 0), "detection": r["detection"],
                     "false alerts": r["fpr_normal"], "ROC-AUC": r["roc_auc"],
                     "best rank": h["rank"], "infected at top": h["infected_in_top"],
                     "hosts": h["n_hosts"],
                     "detection after warm-up": r.get("detection_settled"),
                     "FP after warm-up": r.get("fpr_normal_settled")})
    return pd.DataFrame(rows).set_index("scenario")


def main():
    p = argparse.ArgumentParser(description="Tests ZeroDay-AI on the CTU-13 botnets.")
    p.add_argument("pcap", type=Path, nargs="?", help="any capture (with --infected)")
    p.add_argument("--scenario", help="CTU-13 scenario number (1 to 13) or \"all\"; captures read from CSV/")
    p.add_argument("--hours", type=float, default=3.0, help="length of the analyzed window")
    p.add_argument("--start", type=float, help="start of the window (Unix timestamp; default: start of the file)")
    p.add_argument("--infected", nargs="+", help="infected hosts (default: those of the scenario)")
    p.add_argument("--models", nargs="+", default=["ZeroDay-AI", "ZeroDay-AI-no-Bot"],
                   help="folders in models/ (or paths)")
    p.add_argument("--max-local", type=int, default=300_000,
                   help="local non-botnet flows for the AE adaptation, and as many for recalibration")
    p.add_argument("--contaminated", action="store_true",
                   help="the adaptation traffic also contains the botnet (host already infected when recording)")
    p.add_argument("--quick", action="store_true")
    args = p.parse_args()
    t0 = time.time()
    if (args.pcap is None) == (args.scenario is None):
        p.error("give either a capture or --scenario")
    suffix = "_contaminated" if args.contaminated else ""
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
            print(f"\n#### Scenario {sc} ({botnet}): capture {stem}.truncated.pcap.bz2 missing from CSV/, skipped")
            continue
        print(f"\n#################### Scenario {sc}: {botnet}, {len(infected)} infected host(s) "
              f"####################")
        try:
            all_res[sc] = run_capture(files[0], args.infected or infected, args)
        except Exception as e:                    # an unreadable scenario must not stop the others
            print(f"  scenario {sc} failed: {type(e).__name__}: {e}")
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
            print(f"\n======== {name}: adapted autoencoders, final variant ========")
            print(tab.to_string(formatters={c: "{:.1%}".format for c in ("detection", "false alerts")}
                                | {"ROC-AUC": "{:.3f}".format}))
            # comparison of the adaptations: detection / false alerts (normal hosts) per scenario
            comp = {}
            for scen in SCENARIOS[1:]:
                t = summary_table(all_res, name, scen)
                if not t.empty:
                    comp[(scen, "detection")] = t["detection"]
                    comp[(scen, "FP")] = t["false alerts"]
                    if scen in ADAPTIVE:
                        comp[(scen, "det. after 30 min")] = t["detection after warm-up"]
                        comp[(scen, "FP after 30 min")] = t["FP after warm-up"]
            comp = pd.DataFrame(comp)
            comp.loc["median"] = comp.median()
            summary[f"{name} | adaptations"] = {f"{a} | {b}": v.to_dict() for (a, b), v in comp.items()}
            print(f"\n======== {name}: comparison of the adaptations (final variant) ========")
            print(comp.to_string(float_format="{:.1%}".format))
        out = RESULTS / f"ctu13_all{suffix}.json"
        out.write_text(json.dumps({"hours": args.hours, "contaminated": args.contaminated, "summary": summary},
                                  indent=2, ensure_ascii=False))
    print(f"\n-> results/ctu13_*{suffix}.json ({(time.time() - t0) / 60:.1f} min)")


if __name__ == "__main__":
    main()
