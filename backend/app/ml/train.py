"""Reproducible, leakage-free mini-batch trainer delegating to registered DetectorStrategies.

Improvements over legacy full-batch training:
  - In-memory RealisticTelemetryGenerator (zero train/serve skew, ~20x faster data prep).
  - Mini-batch DataLoader (batch_size=64) with AdamW, CosineAnnealingLR, gradient clipping,
    and validation-loss early stopping with patience.
  - Chronological train/val/test split with window-sized gap; Preprocessor fit on train only.
  - Open/Closed Strategy Pattern: new models train without editing this file.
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
from app.ml.constants import (
    ALLOWED_MODELS,
    DEFAULT_DEVICE_IDS,
    FEATURES_PER_DEVICE,
    build_channel_names,
)
from app.ml.preprocessing import Preprocessor
from app.ml.strategies import (
    DETECTOR_STRATEGIES,
    compute_gdn_norm,
    get_detector_strategy,
    make_windows,
)

DEFAULT_CFG: dict[str, dict[str, Any]] = {
    name: dict(strategy.default_train_config) for name, strategy in DETECTOR_STRATEGIES.items()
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
    strategy = get_detector_strategy(name)
    win = int(cfg["win"])
    n_ch = int(x_tr.shape[1])
    bs = int(cfg.get("batch_size", 64))

    tr_tensors, va_tensors = strategy.make_training_tensors(x_tr, x_va, win)
    tr_l, va_l = _make_loaders(tr_tensors, va_tensors, bs, seed)
    model = strategy.build_model(n_ch, cfg)
    return _train_minibatch(
        model,
        tr_l,
        va_l,
        lambda m, b, ep: strategy.compute_loss(m, b, ep, cfg),
        cfg,
    )


def run_training(
    out_dir: str | Path,
    minutes: int = 3600,
    seed: int = 42,
    models: list[str] | None = None,
    epochs_override: int | None = None,
) -> dict[str, Any]:
    """Train requested registered models on RealisticTelemetryGenerator and write artifacts."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    target_models = list(models or ALLOWED_MODELS)
    strategies = {m: get_detector_strategy(m) for m in target_models}

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)

    gen = RealisticTelemetryGenerator(device_ids=DEFAULT_DEVICE_IDS, seed=seed)
    _, x_raw = gen.generate_matrix(minutes=minutes)

    gap = max(int(strategies[m].default_train_config["win"]) for m in target_models)
    (a, b), (c, d), (e, f) = temporal_split(len(x_raw), train_frac=0.6, val_frac=0.2, gap=gap)

    pre = Preprocessor().fit(x_raw[a:b])
    health = pre.health(x_raw[a:b])
    xn = pre.transform_matrix(x_raw)
    x_tr, x_va = xn[a:b], xn[c:d]

    results: dict[str, Any] = {}
    for name in target_models:
        strategy = strategies[name]
        cfg = dict(strategy.default_train_config)
        if epochs_override is not None:
            cfg["epochs"] = int(epochs_override)
        t0 = time.time()
        model, info = train_single_model(name, x_tr, x_va, cfg, seed)
        elapsed = time.time() - t0

        torch.save(model.state_dict(), out / f"{name}.pt")
        save_cfg = {
            k: v for k, v in cfg.items() if k not in ("lr", "epochs", "batch_size", "patience")
        }
        (out / f"{name}_cfg.json").write_text(json.dumps(save_cfg, indent=2), encoding="utf-8")
        strategy.save_extras(model, x_va, cfg, out)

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


__all__ = [
    "DEFAULT_CFG",
    "compute_gdn_norm",
    "make_windows",
    "run_training",
    "temporal_split",
    "train_single_model",
]

if __name__ == "__main__":
    main()
