"""Thread-safe, stateless ModelRegistry powered by the Open/Closed DetectorStrategy registry.

Fixes three P0 issues from the legacy implementation:
  1. GDN XAI previously called ``.mean(axis=0)`` on a 1D (224,) error vector, collapsing it
     to a scalar so ``top_features`` always returned channel 0 only.
  2. Anomaly Transformer previously computed association discrepancy weights ``w`` and
     discarded them, then averaged reconstruction error across the entire 30-step window.
  3. Inference previously ran two identical PyTorch forward passes per step and mutated a
     shared singleton ``self.m`` / ``self.win`` without synchronization.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn

# Prevent PyTorch 2.x CPU oneDNN/mkldnn LSTM primitive crashes in ARM64 Linux containers
if hasattr(torch.backends, "mkldnn"):
    torch.backends.mkldnn.enabled = False

from app.ml.constants import (
    DEFAULT_DEVICE_IDS,
    ENSEMBLE_MEMBERS,
    build_channel_names,
)
from app.ml.preprocessing import Preprocessor
from app.ml.strategies import (
    DetectorStrategy,
    InferenceOutput,
    get_detector_strategy,
    registered_detector_names,
    safe_float,
)


@dataclass(frozen=True)
class LoadedModel:
    name: str
    model: nn.Module
    win: int
    config: dict[str, Any]
    strategy: DetectorStrategy
    extras: dict[str, Any] = field(default_factory=dict)


class ModelRegistry:
    """Loads all registered detector artifacts into memory once and serves thread-safe inference."""

    def __init__(self, models_dir: str | Path) -> None:
        self.models_dir = Path(models_dir)
        self._lock = threading.RLock()
        self._models: dict[str, LoadedModel] = {}

        meta_path = self.models_dir / "feature_meta.json"
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.device_ids: list[int] = list(meta["device_ids"])
            self.n_channels: int = int(meta["n_channels"])
            self.channel_names: list[str] = list(
                meta.get("channels") or build_channel_names(self.device_ids)
            )
        else:
            self.device_ids = list(DEFAULT_DEVICE_IDS)
            self.channel_names = build_channel_names(self.device_ids)
            self.n_channels = len(self.channel_names)

        norm_path = self.models_dir / "norm_stats.npz"
        self.preprocessor: Preprocessor = Preprocessor.load(norm_path)
        self._load_all()

    def _load_all(self) -> None:
        for name in registered_detector_names():
            pt_path = self.models_dir / f"{name}.pt"
            cfg_path = self.models_dir / f"{name}_cfg.json"
            if not (pt_path.exists() and cfg_path.exists()):
                continue
            self._models[name] = self._load_one(name, pt_path, cfg_path)

    def _load_one(self, name: str, pt_path: Path, cfg_path: Path) -> LoadedModel:
        strategy = get_detector_strategy(name)
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        win = int(cfg["win"])
        model = strategy.build_model(self.n_channels, cfg)
        extras = strategy.load_extras(self.models_dir, cfg)

        state = torch.load(pt_path, map_location="cpu", weights_only=True)
        model.load_state_dict(state)
        model.eval()
        return LoadedModel(
            name=strategy.name,
            model=model,
            win=win,
            config=cfg,
            strategy=strategy,
            extras=extras,
        )

    def reload(self) -> None:
        """Hot-reload weights and preprocessor after retraining."""
        with self._lock:
            self.preprocessor = Preprocessor.load(self.models_dir / "norm_stats.npz")
            new_models: dict[str, LoadedModel] = {}
            for name in registered_detector_names():
                pt_path = self.models_dir / f"{name}.pt"
                cfg_path = self.models_dir / f"{name}_cfg.json"
                if pt_path.exists() and cfg_path.exists():
                    new_models[name] = self._load_one(name, pt_path, cfg_path)
            self._models = new_models

    def available_models(self) -> list[str]:
        with self._lock:
            names = list(self._models.keys())
            if all(m in self._models for m in ENSEMBLE_MEMBERS):
                names.append("ensemble")
            return names

    def required_window(self, name: str) -> int:
        key = name.strip().lower()
        if key == "ensemble":
            return max(self.get(m).win for m in ENSEMBLE_MEMBERS)
        return self.get(key).win

    @torch.no_grad()
    def score_ensemble(
        self,
        xn: np.ndarray,
        member_thresholds: dict[str, float | None] | None = None,
    ) -> InferenceOutput | None:
        """Run 2-of-3 consensus ensemble across LSTM-AE, TranAD, and GDN (<2.5 ms total).

        If member thresholds are provided, each member votes when ``score_i > threshold_i``
        and the ensemble score is the median normalized ratio (so >1.0 equals >=2-of-3 consensus).
        Without member thresholds (during calibration), returns a smooth normalized composite.
        """
        req_win = self.required_window("ensemble")
        if len(xn) < req_win:
            return None

        outputs: dict[str, InferenceOutput] = {}
        for m in ENSEMBLE_MEMBERS:
            out = self.score_and_explain(m, xn)
            if out is None:
                return None
            outputs[m] = out

        thresholds = member_thresholds or {}
        ratios: dict[str, float] = {}
        votes: dict[str, bool] = {}
        has_all_thr = all((thresholds.get(m) or 0.0) > 0.0 for m in ENSEMBLE_MEMBERS)

        for m, out in outputs.items():
            thr = thresholds.get(m)
            if thr is not None and thr > 0:
                ratio = out.score / thr
                ratios[m] = round(float(ratio), 4)
                votes[m] = bool(ratio > 1.0)
            else:
                scale = 10.0 if m == "gdn" else 1.0
                ratios[m] = round(float(out.score / scale), 4)
                votes[m] = False

        sorted_ratios = sorted(ratios.values())
        consensus_score = float(sorted_ratios[1])
        vote_count = sum(1 for v in votes.values() if v)
        severe_override = has_all_thr and max(ratios.values()) >= 2.5

        combined_err = np.zeros(self.n_channels, dtype=np.float64)
        for out in outputs.values():
            e = np.maximum(out.per_feature_error, 0.0)
            denom = float(np.max(e)) or 1.0
            combined_err += e / denom
        combined_err /= len(outputs)

        expected_norm = np.mean([o.expected_norm for o in outputs.values()], axis=0).astype(
            np.float32
        )
        gdn_extra = outputs["gdn"].extra

        return InferenceOutput(
            model="ensemble",
            score=safe_float(consensus_score),
            per_feature_error=combined_err,
            expected_norm=expected_norm,
            observed_norm=outputs["lstmae"].observed_norm,
            extra={
                "ensemble_members": list(ENSEMBLE_MEMBERS),
                "ensemble_ratios": ratios,
                "ensemble_votes": votes,
                "ensemble_vote_count": vote_count,
                "ensemble_consensus": bool(vote_count >= 2 or severe_override),
                "ensemble_has_member_thresholds": has_all_thr,
                "gdn_neighbors": gdn_extra.get("gdn_neighbors", []),
            },
        )

    def get(self, name: str) -> LoadedModel:
        key = name.strip().lower()
        with self._lock:
            if key not in self._models:
                raise KeyError(f"Model '{key}' is not loaded. Available: {list(self._models)}")
            return self._models[key]

    @torch.no_grad()
    def score_and_explain(self, model_name: str, xn: np.ndarray) -> InferenceOutput | None:
        """Run a SINGLE forward pass on normalized matrix ``xn`` [T, C] and return score + XAI data."""
        entry = self.get(model_name)
        arr = np.asarray(xn, dtype=np.float32)
        if arr.ndim != 2 or arr.shape[1] != self.n_channels:
            raise ValueError(f"Expected [T, {self.n_channels}], got {arr.shape}")

        if len(arr) < entry.win:
            return None

        return entry.strategy.score_window(entry.model, arr, entry.win, entry.extras)


__all__ = ["InferenceOutput", "LoadedModel", "ModelRegistry"]
