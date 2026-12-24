"""Open/Closed Strategy Pattern for deep OT anomaly detection models.

Each detector encapsulates its own architecture construction, artifact extras loading/saving,
training window & loss formulation, and single-pass inference + XAI attribution.
Adding a new model requires only implementing ``DetectorStrategy`` and calling
``register_detector(...)`` — zero edits to ``ModelRegistry`` or ``train.py``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn

from app.ml.architectures import (
    GDN,
    LSTMAE,
    AnomalyTransformer,
    TranAD,
    symmetric_kl,
    topk_feature_mean,
)


@dataclass(frozen=True)
class InferenceOutput:
    """Result of a single forward pass: scalar score + full per-channel attribution."""

    model: str
    score: float
    per_feature_error: np.ndarray  # shape: [C]
    expected_norm: np.ndarray  # shape: [C], normalized [0, 1]
    observed_norm: np.ndarray  # shape: [C], normalized [0, 1]
    extra: dict[str, Any]


def safe_float(val: float) -> float:
    f = float(val)
    if np.isnan(f) or np.isinf(f):
        return 0.0
    return f


def make_windows(xn: np.ndarray, win: int, stride: int = 1) -> np.ndarray:
    """Slice [T, C] normalized telemetry into sliding windows [N, win, C]."""
    out = [xn[i - win : i] for i in range(win, len(xn) + 1, stride)]
    return (
        np.stack(out).astype(np.float32)
        if out
        else np.empty((0, win, xn.shape[1]), dtype=np.float32)
    )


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
    scale = np.maximum(iqr, np.maximum(std, 0.05))
    return med.astype(np.float32), scale.astype(np.float32)


class DetectorStrategy(ABC):
    """Strategy interface encapsulating one anomaly detection model family."""

    name: str
    default_train_config: dict[str, Any]

    @abstractmethod
    def build_model(self, n_channels: int, cfg: dict[str, Any]) -> nn.Module:
        """Instantiate the PyTorch architecture from channel count and config."""

    def load_extras(self, models_dir: Path, cfg: dict[str, Any]) -> dict[str, Any]:
        """Load optional model-specific calibration/normalization artifacts."""
        return {}

    def save_extras(
        self, model: nn.Module, x_va: np.ndarray, cfg: dict[str, Any], out_dir: Path
    ) -> None:
        """Persist optional model-specific artifacts after training."""
        return None

    def make_training_tensors(
        self, x_tr: np.ndarray, x_va: np.ndarray, win: int
    ) -> tuple[tuple[torch.Tensor, ...], tuple[torch.Tensor, ...]]:
        """Default reconstruction tensors: sliding window ``[N, win, C]``."""
        w_tr = make_windows(x_tr, win)
        w_va = make_windows(x_va, win)
        return (torch.from_numpy(w_tr),), (torch.from_numpy(w_va),)

    @abstractmethod
    def compute_loss(
        self,
        model: nn.Module,
        batch: tuple[torch.Tensor, ...],
        epoch: int,
        cfg: dict[str, Any],
    ) -> torch.Tensor:
        """Compute mini-batch training/validation loss."""

    @abstractmethod
    def score_window(
        self,
        model: nn.Module,
        arr: np.ndarray,
        win: int,
        extras: dict[str, Any],
    ) -> InferenceOutput:
        """Run a single forward pass on normalized ``arr`` [T, C] and return score + XAI data."""


class GdnStrategy(DetectorStrategy):
    name = "gdn"
    default_train_config = {
        "win": 15,
        "emb": 48,
        "topk": 15,
        "lr": 2e-3,
        "epochs": 35,
        "batch_size": 64,
        "patience": 8,
    }

    def build_model(self, n_channels: int, cfg: dict[str, Any]) -> nn.Module:
        return GDN(n_channels, int(cfg["win"]), int(cfg["emb"]), int(cfg["topk"]))

    def load_extras(self, models_dir: Path, cfg: dict[str, Any]) -> dict[str, Any]:
        gn_path = models_dir / "gdn_norm.npz"
        if not gn_path.exists():
            return {}
        gn = np.load(gn_path, allow_pickle=False)
        return {
            "gdn_med": gn["med"].astype(np.float32),
            "gdn_iqr": np.maximum(gn["iqr"].astype(np.float32), 1e-6),
        }

    def save_extras(
        self, model: nn.Module, x_va: np.ndarray, cfg: dict[str, Any], out_dir: Path
    ) -> None:
        med, iqr = compute_gdn_norm(model, x_va, int(cfg["win"]))
        np.savez(out_dir / "gdn_norm.npz", med=med, iqr=iqr)

    def make_training_tensors(
        self, x_tr: np.ndarray, x_va: np.ndarray, win: int
    ) -> tuple[tuple[torch.Tensor, ...], tuple[torch.Tensor, ...]]:
        w_tr = make_windows(x_tr, win + 1)
        w_va = make_windows(x_va, win + 1)
        return (
            (torch.from_numpy(w_tr[:, :-1]), torch.from_numpy(w_tr[:, -1])),
            (torch.from_numpy(w_va[:, :-1]), torch.from_numpy(w_va[:, -1])),
        )

    def compute_loss(
        self,
        model: nn.Module,
        batch: tuple[torch.Tensor, ...],
        epoch: int,
        cfg: dict[str, Any],
    ) -> torch.Tensor:
        return nn.functional.mse_loss(model(batch[0]), batch[1])

    def score_window(
        self, model: nn.Module, arr: np.ndarray, win: int, extras: dict[str, Any]
    ) -> InferenceOutput:
        xw = arr[-win - 1 : -1][None, :, :] if len(arr) > win else arr[-win:][None, :, :]
        pred = model(torch.from_numpy(xw)).detach().cpu().numpy()[0]
        true = arr[-1]
        err = np.abs(pred - true)
        med = extras.get("gdn_med")
        iqr = extras.get("gdn_iqr")
        norm = (err - med) / iqr if (med is not None and iqr is not None) else err
        per_feat = np.maximum(norm, 0.0).astype(np.float64)
        score = safe_float(float(topk_feature_mean(per_feat, k=5)))
        top_node = int(np.argmax(per_feat))
        assert isinstance(model, GDN)
        return InferenceOutput(
            model=self.name,
            score=score,
            per_feature_error=np.nan_to_num(per_feat, nan=0.0, posinf=0.0, neginf=0.0),
            expected_norm=np.clip(pred, 0.0, 1.0).astype(np.float32),
            observed_norm=true.astype(np.float32),
            extra={
                "gdn_top_node": top_node,
                "gdn_neighbors": model.top_neighbors(top_node, k=5),
            },
        )


class TranAdStrategy(DetectorStrategy):
    name = "tranad"
    default_train_config = {
        "win": 10,
        "lr": 1e-3,
        "epochs": 35,
        "batch_size": 64,
        "patience": 8,
    }

    def build_model(self, n_channels: int, cfg: dict[str, Any]) -> nn.Module:
        return TranAD(n_channels, int(cfg["win"]))

    def compute_loss(
        self,
        model: nn.Module,
        batch: tuple[torch.Tensor, ...],
        epoch: int,
        cfg: dict[str, Any],
    ) -> torch.Tensor:
        o1, o2 = model(batch[0])
        w1 = 1.0 / max(epoch, 1)
        return w1 * nn.functional.mse_loss(o1, batch[0]) + (1.0 - w1) * nn.functional.mse_loss(
            o2, batch[0]
        )

    def score_window(
        self, model: nn.Module, arr: np.ndarray, win: int, extras: dict[str, Any]
    ) -> InferenceOutput:
        w_in = arr[-win:][None, :, :]
        o1, o2 = model(torch.from_numpy(w_in))
        o_hat = (0.5 * (o1 + o2)).detach().cpu().numpy()[0, -1]
        true = arr[-1]
        per_feat = ((o_hat - true) ** 2).astype(np.float64)
        score = safe_float(float(topk_feature_mean(per_feat, k=10)))
        return InferenceOutput(
            model=self.name,
            score=score,
            per_feature_error=np.nan_to_num(per_feat, nan=0.0, posinf=0.0, neginf=0.0),
            expected_norm=o_hat.astype(np.float32),
            observed_norm=true.astype(np.float32),
            extra={},
        )


class LstmAeStrategy(DetectorStrategy):
    name = "lstmae"
    default_train_config = {
        "win": 15,
        "hid": 128,
        "lr": 2e-3,
        "epochs": 35,
        "batch_size": 64,
        "patience": 8,
    }

    def build_model(self, n_channels: int, cfg: dict[str, Any]) -> nn.Module:
        return LSTMAE(n_channels, int(cfg.get("hid", 128)))

    def compute_loss(
        self,
        model: nn.Module,
        batch: tuple[torch.Tensor, ...],
        epoch: int,
        cfg: dict[str, Any],
    ) -> torch.Tensor:
        return nn.functional.mse_loss(model(batch[0]), batch[0])

    def score_window(
        self, model: nn.Module, arr: np.ndarray, win: int, extras: dict[str, Any]
    ) -> InferenceOutput:
        w_in = arr[-win:][None, :, :]
        out = model(torch.from_numpy(w_in)).detach().cpu().numpy()[0, -1]
        true = arr[-1]
        per_feat = ((out - true) ** 2).astype(np.float64)
        score = safe_float(float(topk_feature_mean(per_feat, k=10)))
        return InferenceOutput(
            model=self.name,
            score=score,
            per_feature_error=np.nan_to_num(per_feat, nan=0.0, posinf=0.0, neginf=0.0),
            expected_norm=out.astype(np.float32),
            observed_norm=true.astype(np.float32),
            extra={},
        )


class AnomalyTransformerStrategy(DetectorStrategy):
    name = "anomtrans"
    default_train_config = {
        "win": 30,
        "d": 128,
        "k": 1.0,
        "lr": 1e-3,
        "epochs": 30,
        "batch_size": 64,
        "patience": 8,
    }

    def build_model(self, n_channels: int, cfg: dict[str, Any]) -> nn.Module:
        return AnomalyTransformer(n_channels, int(cfg["win"]), int(cfg.get("d", 128)))

    def compute_loss(
        self,
        model: nn.Module,
        batch: tuple[torch.Tensor, ...],
        epoch: int,
        cfg: dict[str, Any],
    ) -> torch.Tensor:
        k_weight = float(cfg.get("k", 1.0))
        out, s_mat, p_mat = model(batch[0])
        rec = nn.functional.mse_loss(out, batch[0])
        disc = symmetric_kl(p_mat, s_mat).mean()
        return rec + k_weight * disc

    def score_window(
        self, model: nn.Module, arr: np.ndarray, win: int, extras: dict[str, Any]
    ) -> InferenceOutput:
        w_in = arr[-win:][None, :, :]
        out_t, s_mat, p_mat = model(torch.from_numpy(w_in))
        assdis = symmetric_kl(p_mat, s_mat)
        weights = torch.softmax(-assdis, dim=-1).detach().cpu().numpy()[0]
        out_np = out_t.detach().cpu().numpy()[0]
        rec_all = (out_np - arr[-win:]) ** 2
        per_pos = topk_feature_mean(rec_all, k=10)
        weighted_last = float(weights[-1] * win * per_pos[-1])
        score = safe_float(weighted_last)
        per_feat = rec_all[-1].astype(np.float64)
        return InferenceOutput(
            model=self.name,
            score=score,
            per_feature_error=np.nan_to_num(per_feat, nan=0.0, posinf=0.0, neginf=0.0),
            expected_norm=out_np[-1].astype(np.float32),
            observed_norm=arr[-1].astype(np.float32),
            extra={
                "association_discrepancy": safe_float(float(assdis[0, -1].item())),
                "attention_weight_last": safe_float(float(weights[-1])),
            },
        )


DETECTOR_STRATEGIES: dict[str, DetectorStrategy] = {}


def register_detector(strategy: DetectorStrategy) -> DetectorStrategy:
    """Register a detector strategy by lowercase name (supports runtime extension)."""
    DETECTOR_STRATEGIES[strategy.name.strip().lower()] = strategy
    return strategy


def unregister_detector(name: str) -> None:
    """Remove a registered detector strategy (useful in isolated tests)."""
    DETECTOR_STRATEGIES.pop(name.strip().lower(), None)


def get_detector_strategy(name: str) -> DetectorStrategy:
    key = name.strip().lower()
    if key not in DETECTOR_STRATEGIES:
        raise ValueError(f"Unsupported model: {name}. Registered: {sorted(DETECTOR_STRATEGIES)}")
    return DETECTOR_STRATEGIES[key]


def registered_detector_names() -> tuple[str, ...]:
    return tuple(DETECTOR_STRATEGIES.keys())


# Register built-in OT anomaly detectors
for _builtin in (GdnStrategy(), TranAdStrategy(), LstmAeStrategy(), AnomalyTransformerStrategy()):
    register_detector(_builtin)
