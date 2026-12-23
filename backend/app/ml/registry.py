"""Thread-safe, stateless ModelRegistry with single-pass scoring and feature attribution.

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
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn

# Prevent PyTorch 2.x CPU oneDNN/mkldnn LSTM primitive crashes in ARM64 Linux containers
if hasattr(torch.backends, "mkldnn"):
    torch.backends.mkldnn.enabled = False

from app.ml.architectures import (
    GDN,
    LSTMAE,
    AnomalyTransformer,
    TranAD,
    symmetric_kl,
    topk_feature_mean,
)
from app.ml.constants import (
    ALLOWED_MODELS,
    DEFAULT_DEVICE_IDS,
    ENSEMBLE_MEMBERS,
    build_channel_names,
)
from app.ml.preprocessing import Preprocessor


@dataclass(frozen=True)
class LoadedModel:
    name: str
    model: nn.Module
    win: int
    config: dict[str, Any]
    gdn_med: np.ndarray | None = None
    gdn_iqr: np.ndarray | None = None


@dataclass(frozen=True)
class InferenceOutput:
    """Result of a single forward pass: scalar score + full 224-channel attribution."""

    model: str
    score: float
    per_feature_error: np.ndarray  # shape: [C]
    expected_norm: np.ndarray  # shape: [C], normalized [0, 1]
    observed_norm: np.ndarray  # shape: [C], normalized [0, 1]
    extra: dict[str, Any]


def _safe_float(val: float) -> float:
    f = float(val)
    if np.isnan(f) or np.isinf(f):
        return 0.0
    return f


class ModelRegistry:
    """Loads all available models into memory once and serves thread-safe inference."""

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
        for name in ALLOWED_MODELS:
            pt_path = self.models_dir / f"{name}.pt"
            cfg_path = self.models_dir / f"{name}_cfg.json"
            if not (pt_path.exists() and cfg_path.exists()):
                continue
            self._models[name] = self._load_one(name, pt_path, cfg_path)

    def _load_one(self, name: str, pt_path: Path, cfg_path: Path) -> LoadedModel:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        win = int(cfg["win"])
        gdn_med = None
        gdn_iqr = None

        if name == "gdn":
            model: nn.Module = GDN(self.n_channels, win, int(cfg["emb"]), int(cfg["topk"]))
            gn_path = self.models_dir / "gdn_norm.npz"
            if gn_path.exists():
                gn = np.load(gn_path, allow_pickle=False)
                gdn_med = gn["med"].astype(np.float32)
                gdn_iqr = np.maximum(gn["iqr"].astype(np.float32), 1e-6)
        elif name == "tranad":
            model = TranAD(self.n_channels, win)
        elif name == "lstmae":
            model = LSTMAE(self.n_channels, int(cfg.get("hid", 128)))
        elif name == "anomtrans":
            model = AnomalyTransformer(self.n_channels, win, int(cfg.get("d", 128)))
        else:
            raise ValueError(f"Unsupported model: {name}")

        state = torch.load(pt_path, map_location="cpu", weights_only=True)
        model.load_state_dict(state)
        model.eval()
        return LoadedModel(
            name=name,
            model=model,
            win=win,
            config=cfg,
            gdn_med=gdn_med,
            gdn_iqr=gdn_iqr,
        )

    def reload(self) -> None:
        """Hot-reload weights and preprocessor after retraining."""
        with self._lock:
            self.preprocessor = Preprocessor.load(self.models_dir / "norm_stats.npz")
            new_models: dict[str, LoadedModel] = {}
            for name in ALLOWED_MODELS:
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
                # Calibration-phase scale normalization (GDN scale is ~10x larger than MSE models)
                scale = 10.0 if m == "gdn" else 1.0
                ratios[m] = round(float(out.score / scale), 4)
                votes[m] = False

        sorted_ratios = sorted(ratios.values())
        # Median of 3 ratios is > 1.0 if and only if at least 2 of 3 models exceed their threshold!
        consensus_score = float(sorted_ratios[1])
        vote_count = sum(1 for v in votes.values() if v)
        severe_override = has_all_thr and max(ratios.values()) >= 2.5

        # Combine normalized per-feature attribution across all 3 members
        combined_err = np.zeros(self.n_channels, dtype=np.float64)
        for out in outputs.values():
            e = np.maximum(out.per_feature_error, 0.0)
            denom = float(np.max(e)) or 1.0
            combined_err += e / denom
        combined_err /= len(outputs)

        # Average expected normalized vector across members
        expected_norm = np.mean([o.expected_norm for o in outputs.values()], axis=0).astype(np.float32)
        gdn_extra = outputs["gdn"].extra

        return InferenceOutput(
            model="ensemble",
            score=_safe_float(consensus_score),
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
        """Run a SINGLE forward pass on normalized matrix ``xn`` [T, C] and return score + XAI data.

        Returns ``None`` if ``len(xn)`` is smaller than the model's required window.
        """
        entry = self.get(model_name)
        arr = np.asarray(xn, dtype=np.float32)
        if arr.ndim != 2 or arr.shape[1] != self.n_channels:
            raise ValueError(f"Expected [T, {self.n_channels}], got {arr.shape}")

        win = entry.win
        if len(arr) < win:
            return None

        extra: dict[str, Any] = {}
        if entry.name == "gdn":
            # GDN forecasts step t from [t-win, ..., t-1]
            if len(arr) > win:
                xw = arr[-win - 1 : -1][None, :, :]
            else:
                xw = arr[-win:][None, :, :]
            pred = entry.model(torch.from_numpy(xw)).detach().cpu().numpy()[0]  # [C]
            true = arr[-1]  # [C]
            err = np.abs(pred - true)
            if entry.gdn_med is not None and entry.gdn_iqr is not None:
                norm = (err - entry.gdn_med) / entry.gdn_iqr
            else:
                norm = err
            # FIX P0: keep 1D [C] attribution vector (never collapse with .mean(axis=0))
            per_feat = np.maximum(norm, 0.0).astype(np.float64)
            # Top-5 mean is resilient to a single routine sparse event while preserving sensitivity
            score = _safe_float(float(topk_feature_mean(per_feat, k=5)))
            top_node = int(np.argmax(per_feat))
            assert isinstance(entry.model, GDN)
            extra["gdn_top_node"] = top_node
            extra["gdn_neighbors"] = entry.model.top_neighbors(top_node, k=5)
            expected_norm = np.clip(pred, 0.0, 1.0)
            observed_norm = true

        elif entry.name == "tranad":
            w_in = arr[-win:][None, :, :]
            o1, o2 = entry.model(torch.from_numpy(w_in))
            o_hat = (0.5 * (o1 + o2)).detach().cpu().numpy()[0, -1]  # [C]
            true = arr[-1]
            per_feat = ((o_hat - true) ** 2).astype(np.float64)
            score = _safe_float(float(topk_feature_mean(per_feat, k=10)))
            expected_norm = o_hat
            observed_norm = true

        elif entry.name == "lstmae":
            w_in = arr[-win:][None, :, :]
            out = entry.model(torch.from_numpy(w_in)).detach().cpu().numpy()[0, -1]  # [C]
            true = arr[-1]
            per_feat = ((out - true) ** 2).astype(np.float64)
            score = _safe_float(float(topk_feature_mean(per_feat, k=10)))
            expected_norm = out
            observed_norm = true

        elif entry.name == "anomtrans":
            w_in = arr[-win:][None, :, :]
            out_t, s_mat, p_mat = entry.model(torch.from_numpy(w_in))
            # FIX P0: incorporate association discrepancy weights & score the last timestep
            assdis = symmetric_kl(p_mat, s_mat)  # [1, win]
            weights = torch.softmax(-assdis, dim=-1).detach().cpu().numpy()[0]  # [win]
            out_np = out_t.detach().cpu().numpy()[0]  # [win, C]
            rec_all = (out_np - arr[-win:]) ** 2  # [win, C]
            per_pos = topk_feature_mean(rec_all, k=10)  # [win]
            # Scale by win so magnitude stays invariant to window length
            weighted_last = float(weights[-1] * win * per_pos[-1])
            score = _safe_float(weighted_last)
            per_feat = rec_all[-1].astype(np.float64)
            expected_norm = out_np[-1]
            observed_norm = arr[-1]
            extra["association_discrepancy"] = _safe_float(float(assdis[0, -1].item()))
            extra["attention_weight_last"] = _safe_float(float(weights[-1]))

        else:
            raise ValueError(f"Unsupported model: {entry.name}")

        per_feat = np.nan_to_num(per_feat, nan=0.0, posinf=0.0, neginf=0.0)
        return InferenceOutput(
            model=entry.name,
            score=score,
            per_feature_error=per_feat,
            expected_norm=expected_norm.astype(np.float32),
            observed_norm=observed_norm.astype(np.float32),
            extra=extra,
        )
