"""Baseline 2 : autoencodeur entraîné sur le trafic bénin seul (features par flux, sans contexte).

Toutes les attaques sont absentes de l'entraînement : chacune est évaluée comme un zero-day.

Usage : zeroday-ai baseline-ae [--epochs 30] [--batch-size 1024] [--lr 1e-3] [--target-fpr 0.01]
"""
import argparse
import time

import joblib
import torch

from zeroday_ai.common import MODELS, SEED, get_splits, load_processed, make_transformer, pick_device
from zeroday_ai.evaluate import evaluate_scores
from zeroday_ai.models.autoencoder import AutoEncoder


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--epochs", type=int, default=30)
    p.add_argument("--batch-size", type=int, default=1024)
    p.add_argument("--lr", type=float, default=1e-3)
    p.add_argument("--patience", type=int, default=4)
    p.add_argument("--target-fpr", type=float, default=0.01)
    args = p.parse_args()

    torch.manual_seed(SEED)
    device = pick_device()
    print(f"Device : {device}")

    X_tr, X_va, X_te, meta = get_splits(load_processed())
    tf = make_transformer().fit(X_tr)

    def to_t(a):
        return torch.from_numpy(tf.transform(a)).to(device)

    X_tr, X_va, X_te = to_t(X_tr), to_t(X_va), to_t(X_te)
    print(f"train {len(X_tr):,} | val {len(X_va):,} (bénin) | test {len(X_te):,}")

    model = AutoEncoder(X_tr.shape[1]).to(device)
    opt = torch.optim.Adam(model.parameters(), lr=args.lr)
    sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, factor=0.5, patience=2)

    best, best_state, bad = float("inf"), None, 0
    for epoch in range(1, args.epochs + 1):
        t0 = time.time()
        model.train()
        perm = torch.randperm(len(X_tr), device=device)
        total = 0.0
        for idx in perm.split(args.batch_size):
            if len(idx) < 2:  # BatchNorm plante sur un batch d'un seul élément
                continue
            b = X_tr[idx]
            loss = ((model(b) - b) ** 2).mean()
            opt.zero_grad()
            loss.backward()
            opt.step()
            total += loss.item() * len(idx)
        val = model.anomaly_score(X_va).mean().item()
        sched.step(val)
        print(f"epoch {epoch:2d} | train {total / len(X_tr):.5f} | val {val:.5f} | {time.time() - t0:.1f}s")
        if val < best - 1e-5:
            best, bad = val, 0
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
        else:
            bad += 1
            if bad >= args.patience:
                print("Early stopping")
                break

    model.load_state_dict(best_state)
    out = MODELS / "baselines"
    out.mkdir(parents=True, exist_ok=True)
    torch.save(model.state_dict(), out / "autoencoder.pt")
    joblib.dump(tf, out / "autoencoder_transformer.joblib")

    evaluate_scores(
        "autoencoder",
        model.anomaly_score(X_va).cpu().numpy(),
        model.anomaly_score(X_te).cpu().numpy(),
        meta,
        target_fpr=args.target_fpr,
    )


if __name__ == "__main__":
    main()
