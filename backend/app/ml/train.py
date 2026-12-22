"""Reproducible, leakage-free mini-batch trainer for all four OT anomaly models.

Improvements over legacy full-batch training:
  - In-memory RealisticTelemetryGenerator (zero train/serve skew, ~20x faster data prep).
  - Mini-batch DataLoader (batch_size=64) with AdamW, CosineAnnealingLR, gradient clipping,
    and validation-loss early stopping with patience.
  - Chronological train/val/test split with window-sized gap; Preprocessor fit on train only.
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from app.collectors.realistic_feeder import RealisticTelemetryGenerator
from app.ml.architectures import GDN, LSTMAE, AnomalyTransformer, TranAD, symmetric_kl
from app.ml.constants import (
    ALLOWED_MODELS,
    DEFAULT_DEVICE_IDS,
    FEATURES_PER_DEVICE,
    build_channel_names,
)
from app.ml.preprocessing import Preprocessor

DEFAULT_CFG: dict[str, dict[str, Any]] = {
    "gdn": {"win": 15, "emb": 48, "topk": 15, "lr": 2e-3, "epochs": 35, "batch_size": 64, "patience": 8},
    "tranad": {"win": 10, "lr": 1e-3, "epochs": 35, "batch_size": 64, "patience": 8},
    "lstmae": {"win": 15, "hid": 128, "lr": 2e-3, "epochs": 35, "batch_size": 64, "patience": 8},
    "anomtrans": {"win": 30, "d": 128, "k": 1.0, "lr": 1e-3, "epochs": 30, "batch_size": 64, "patience": 8},
}


def temporal_split(
    n: int, train_frac: float, val_frac: float, gap: int
) -> tuple[tuple[int, int], tuple[int, int], tuple[int, int]]:
    n_train = int(n * train_frac)
    n_val = int(n * val_frac)
    tr = (0, n_train)
    va = (n_train + gap, n_train + gap + n_val)
    te = (va[1] + gap, n)
    return tr, va, te


def make_windows(xn: np.ndarray, win: int, stride: int = 1) -> np.ndarray:
    out = [xn[i - win : i] for i in range(win, len(xn) + 1, stride)]
    return np.stack(out).astype(np.float32) if out else np.empty((0, win, xn.shape[1]), dtype=np.float32)


def _train_minibatch(
    model: nn.Module,
    train_loader: DataLoader,
    val_loader: DataLoader,
    step_loss_fn,
    cfg: dict[str, Any],
) -> tuple[nn.Module, dict[str, Any]]:
    epochs = int(cfg["epochs"])
    patience = int(cfg.get("patience", 8))
    opt = torch.optim.AdamW(model.parameters(), lr=float(cfg["lr"]), weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(epochs, 1))

    best_val = float("inf")
    best_state: dict[str, torch.Tensor] | None = None
    no_improve = 0
    history: list[dict[str, float | int]] = []

    for ep in range(1, epochs + 1):
        model.train()
        tr_sum, tr_n = 0.0, 0
        for batch in train_loader:
            opt.zero_grad()
            loss = step_loss_fn(model, batch, ep)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            bs = int(batch[0].size(0))
            tr_sum += float(loss.item()) * bs
            tr_n += bs
        sched.step()

        model.eval()
        va_sum, va_n = 0.0, 0
        with torch.no_grad():
            for batch in val_loader:
                vloss = step_loss_fn(model, batch, ep)
                bs = int(batch[0].size(0))
                va_sum += float(vloss.item()) * bs
                va_n += bs

        tr_loss = tr_sum / max(tr_n, 1)
        va_loss = va_sum / max(va_n, 1)
        history.append({"epoch": ep, "train": tr_loss, "val": va_loss})

        if va_loss < best_val - 1e-6:
            best_val = va_loss
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
            no_improve = 0
        else:
            no_improve += 1
            if no_improve >= patience:
                break

    if best_state is not None:
        model.load_state_dict(best_state)
    return model, {"best_val": best_val, "epochs_ran": len(history), "history": history}


def _make_loaders(
    tr_tensors: tuple[torch.Tensor, ...],
    va_tensors: tuple[torch.Tensor, ...],
    batch_size: int,
    seed: int,
) -> tuple[DataLoader, DataLoader]:
    g = torch.Generator()
    g.manual_seed(seed)
    tr_loader = DataLoader(
        TensorDataset(*tr_tensors), batch_size=batch_size, shuffle=True, generator=g
    )
    va_loader = DataLoader(TensorDataset(*va_tensors), batch_size=batch_size, shuffle=False)
    return tr_loader, va_loader


def train_single_model(
    name: str,
    x_tr: np.ndarray,
    x_va: np.ndarray,
    cfg: dict[str, Any],
    seed: int,
) -> tuple[nn.Module, dict[str, Any]]:
    torch.manual_seed(seed)
    win = int(cfg["win"])
    n_ch = int(x_tr.shape[1])
    bs = int(cfg.get("batch_size", 64))
    mse = nn.MSELoss()

    if name == "gdn":
        w_tr = make_windows(x_tr, win + 1)
        w_va = make_windows(x_va, win + 1)
        tr_l, va_l = _make_loaders(
            (torch.from_numpy(w_tr[:, :-1]), torch.from_numpy(w_tr[:, -1])),
            (torch.from_numpy(w_va[:, :-1]), torch.from_numpy(w_va[:, -1])),
            bs,
            seed,
        )
        model: nn.Module = GDN(n_ch, win, int(cfg["emb"]), int(cfg["topk"]))
        return _train_minibatch(model, tr_l, va_l, lambda m, b, _ep: mse(m(b[0]), b[1]), cfg)

    w_tr = make_windows(x_tr, win)
    w_va = make_windows(x_va, win)
    tr_l, va_l = _make_loaders((torch.from_numpy(w_tr),), (torch.from_numpy(w_va),), bs, seed)

    if name == "lstmae":
        model = LSTMAE(n_ch, int(cfg.get("hid", 128)))
        return _train_minibatch(model, tr_l, va_l, lambda m, b, _ep: mse(m(b[0]), b[0]), cfg)

    if name == "tranad":
        model = TranAD(n_ch, win)

        def tranad_loss(m: nn.Module, b: tuple[torch.Tensor, ...], ep: int) -> torch.Tensor:
            o1, o2 = m(b[0])
            w1 = 1.0 / ep
            return w1 * mse(o1, b[0]) + (1.0 - w1) * mse(o2, b[0])

        return _train_minibatch(model, tr_l, va_l, tranad_loss, cfg)

    if name == "anomtrans":
        model = AnomalyTransformer(n_ch, win, int(cfg.get("d", 128)))
        k_weight = float(cfg.get("k", 1.0))

        def at_loss(m: nn.Module, b: tuple[torch.Tensor, ...], _ep: int) -> torch.Tensor:
            out, s_mat, p_mat = m(b[0])
            rec = mse(out, b[0])
            disc = symmetric_kl(p_mat, s_mat).mean()
            return rec + k_weight * disc

        return _train_minibatch(model, tr_l, va_l, at_loss, cfg)

    raise ValueError(f"Unknown model: {name}")


@torch.no_grad()
def compute_gdn_norm(model: nn.Module, x_va: np.ndarray, win: int) -> tuple[np.ndarray, np.ndarray]:
    """Compute validation-slice median/IQR error scale for GDN."""
    model.eval()
    w_va = make_windows(x_va, win + 1)
    if len(w_va) == 0:
        n_ch = x_va.shape[1]
        return np.zeros(n_ch, dtype=np.float32), np.ones(n_ch, dtype=np.float32)
    preds = model(torch.from_numpy(w_va[:, :-1])).cpu().numpy()
    errs = np.abs(preds - w_va[:, -1])
    med = np.median(errs, axis=0)
    iqr = np.percentile(errs, 75, axis=0) - np.percentile(errs, 25, axis=0)
    std = np.std(errs, axis=0)
    # Prevent sparse channels (where q75 == q25 == 0) from exploding by 1e6x on routine events
    scale = np.maximum(iqr, np.maximum(std, 0.05))
    return med.astype(np.float32), scale.astype(np.float32)


def run_training(
    out_dir: str | Path,
    minutes: int = 3600,
    seed: int = 42,
    models: list[str] | None = None,
    epochs_override: int | None = None,
) -> dict[str, Any]:
    """Train requested models on RealisticTelemetryGenerator and write artifacts to ``out_dir``."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    target_models = list(models or ALLOWED_MODELS)

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)

    gen = RealisticTelemetryGenerator(device_ids=DEFAULT_DEVICE_IDS, seed=seed)
    _, x_raw = gen.generate_matrix(minutes=minutes)

    gap = max(int(DEFAULT_CFG[m]["win"]) for m in target_models)
    (a, b), (c, d), (e, f) = temporal_split(len(x_raw), train_frac=0.6, val_frac=0.2, gap=gap)

    pre = Preprocessor().fit(x_raw[a:b])
    health = pre.health(x_raw[a:b])
    xn = pre.transform_matrix(x_raw)
    x_tr, x_va = xn[a:b], xn[c:d]

    results: dict[str, Any] = {}
    for name in target_models:
        cfg = dict(DEFAULT_CFG[name])
        if epochs_override is not None:
            cfg["epochs"] = int(epochs_override)
        t0 = time.time()
        model, info = train_single_model(name, x_tr, x_va, cfg, seed)
        elapsed = time.time() - t0

        torch.save(model.state_dict(), out / f"{name}.pt")
        save_cfg = {k: v for k, v in cfg.items() if k not in ("lr", "epochs", "batch_size", "patience")}
        (out / f"{name}_cfg.json").write_text(json.dumps(save_cfg, indent=2), encoding="utf-8")

        if name == "gdn":
            med, iqr = compute_gdn_norm(model, x_va, int(cfg["win"]))
            np.savez(out / "gdn_norm.npz", med=med, iqr=iqr)

        results[name] = {
            "cfg": cfg,
            "best_val": float(info["best_val"]),
            "epochs_ran": int(info["epochs_ran"]),
            "initial_val": float(info["history"][0]["val"]) if info["history"] else None,
            "seconds": round(elapsed, 2),
        }

    pre.save(out / "norm_stats.npz")
    channels = build_channel_names(DEFAULT_DEVICE_IDS)
    feature_meta = {
        "channels": channels,
        "device_ids": list(DEFAULT_DEVICE_IDS),
        "features_per_device": list(FEATURES_PER_DEVICE),
        "n_channels": len(channels),
    }
    (out / "feature_meta.json").write_text(json.dumps(feature_meta, indent=2), encoding="utf-8")

    summary = {
        "seed": seed,
        "generator": "realistic",
        "minutes": minutes,
        "split": {"train": [a, b], "val": [c, d], "test": [e, f], "gap": gap},
        "normalization": {
            "transform": pre.transform,
            "q_low": pre.q_low,
            "q_high": pre.q_high,
            "fitted_on": "train slice only",
            "channel_health": health,
        },
        "models": results,
    }
    (out / "train_config.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description="Train OT-SIEM anomaly detection models (mini-batch)")
    ap.add_argument("--out-dir", default=str(Path(__file__).resolve().parents[2] / "models"))
    ap.add_argument("--minutes", type=int, default=3600)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--models", default=",".join(ALLOWED_MODELS))
    ap.add_argument("--epochs", type=int, default=None)
    args = ap.parse_args()

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    summary = run_training(
        out_dir=args.out_dir,
        minutes=args.minutes,
        seed=args.seed,
        models=models,
        epochs_override=args.epochs,
    )
    print(json.dumps(summary["models"], indent=2))


if __name__ == "__main__":
    main()
