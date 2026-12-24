"""Targeted tests for ML core: preprocessing, P0 bug regressions, XAI, and thread-safety."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn

from app.collectors.realistic_feeder import RealisticTelemetryGenerator
from app.ml.constants import ALLOWED_MODELS
from app.ml.data_quality import summarize_matrix_quality
from app.ml.preprocessing import Preprocessor
from app.ml.registry import ModelRegistry
from app.ml.strategies import (
    DetectorStrategy,
    InferenceOutput,
    register_detector,
    unregister_detector,
)
from app.ml.train import run_training

MODELS_DIR = Path(__file__).resolve().parents[1] / "models"


def test_preprocessor_roundtrip_and_sparse_channel_preservation(tmp_path: Path) -> None:
    rng = np.random.RandomState(7)
    x_train = np.zeros((300, 4), dtype=np.float32)
    x_train[:, 0] = rng.uniform(40, 120, size=300)  # dense counter
    x_train[:, 1] = 1.0  # constant channel
    x_train[5, 2] = 1.0  # sparse channel (99% zero, max=5)
    x_train[10, 2] = 5.0
    x_train[:, 3] = rng.uniform(0.9, 1.0, size=300)

    pre = Preprocessor().fit(x_train)
    xn = pre.transform_matrix(x_train)

    assert xn.min() >= 0.0 and xn.max() <= 1.0
    # Sparse channel must distinguish 1 event from 5 events (not collapse both to 1.0)
    assert 0.0 < xn[5, 2] < xn[10, 2] <= 1.0
    # Constant channel stays finite 0.0
    assert np.all(xn[:, 1] == 0.0)

    # Save/load preserves exact statistics
    npz_path = tmp_path / "norm_stats.npz"
    pre.save(npz_path)
    loaded = Preprocessor.load(npz_path)
    np.testing.assert_allclose(loaded.transform_matrix(x_train), xn, atol=1e-6)

    # Inverse transform approximates dense channel back to raw units
    inv = loaded.inverse_transform(xn[:, :])
    assert np.median(np.abs(inv[:, 0] - x_train[:, 0])) < 3.0


def test_realistic_generator_produces_temporal_and_cross_device_structure() -> None:
    gen = RealisticTelemetryGenerator(seed=42)
    _, x_raw = gen.generate_matrix(minutes=400)
    pre = Preprocessor().fit(x_raw[:250])
    xn = pre.transform_matrix(x_raw[250:])
    q = summarize_matrix_quality(xn, x_raw=x_raw[250:])

    assert q["n_channels"] == 224
    assert q["lost_in_normalization"] == 0
    # Continuous SNMP traffic channels (every 8th channel: snmp_inpkts) carry strong AR(1) continuity
    inpkts_q = summarize_matrix_quality(xn[:, 0::8])
    assert inpkts_q["autocorrelation"][1] > 0.7
    assert q["autocorrelation"][1] > 0.15
    assert q["mean_abs_cross_correlation"] > 0.05  # cross-device correlation exists for GDN


def test_registry_single_pass_and_p0_bug_regressions() -> None:
    reg = ModelRegistry(MODELS_DIR)
    assert set(ALLOWED_MODELS).issubset(set(reg.available_models()))

    gen = RealisticTelemetryGenerator(seed=11)
    _, x_raw = gen.generate_matrix(minutes=45)
    xn = reg.preprocessor.transform_matrix(x_raw)

    # Warm-up window guard returns None when insufficient steps
    assert reg.score_and_explain("gdn", xn[:5]) is None

    for model_name in ALLOWED_MODELS:
        out = reg.score_and_explain(model_name, xn)
        assert out is not None
        assert np.isfinite(out.score)
        assert out.per_feature_error.shape == (reg.n_channels,)
        assert out.expected_norm.shape == (reg.n_channels,)
        assert out.observed_norm.shape == (reg.n_channels,)

    # P0 REGRESSION 1 (GDN XAI): injecting a spike into channel 100 (device 13 snmp_badcomm)
    # must attribute top error to channel 100 — NOT collapse to channel 0!
    xn_attack = xn.copy()
    target_ch = 12 * 8 + 4  # d13_snmp_badcomm (index 100)
    xn_attack[-1, target_ch] = 1.0
    gdn_out = reg.score_and_explain("gdn", xn_attack)
    assert gdn_out is not None
    top5 = list(np.argsort(-gdn_out.per_feature_error)[:5])
    assert len(set(top5)) == 5
    assert target_ch in top5
    assert "gdn_neighbors" in gdn_out.extra and len(gdn_out.extra["gdn_neighbors"]) == 5

    # P0 REGRESSION 2 (Anomaly Transformer): association discrepancy must be computed & included
    at_out = reg.score_and_explain("anomtrans", xn_attack)
    assert at_out is not None
    assert "association_discrepancy" in at_out.extra
    assert "attention_weight_last" in at_out.extra
    assert 0.0 < at_out.extra["attention_weight_last"] <= 1.0


def test_registry_is_thread_safe_across_concurrent_model_calls() -> None:
    reg = ModelRegistry(MODELS_DIR)
    gen = RealisticTelemetryGenerator(seed=3)
    _, x_raw = gen.generate_matrix(minutes=40)
    xn = reg.preprocessor.transform_matrix(x_raw)

    def run(model_name: str) -> tuple[str, float]:
        res = reg.score_and_explain(model_name, xn)
        assert res is not None
        return res.model, res.score

    tasks = list(ALLOWED_MODELS) * 4
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(run, tasks))

    # Same model called concurrently must always return the exact same deterministic score
    by_model: dict[str, set[float]] = {}
    for m, s in results:
        by_model.setdefault(m, set()).add(round(s, 6))
    for m in ALLOWED_MODELS:
        assert len(by_model[m]) == 1


def test_custom_detector_strategy_plugs_into_train_and_registry(tmp_path: Path) -> None:
    """OCP verification: a brand-new DetectorStrategy trains and scores with zero core edits."""

    class _MiniLinearAE(nn.Module):
        def __init__(self, n_ch: int) -> None:
            super().__init__()
            self.net = nn.Sequential(nn.Linear(n_ch, 16), nn.ReLU(), nn.Linear(16, n_ch), nn.Sigmoid())

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            return self.net(x)

    class _MiniStrategy(DetectorStrategy):
        name = "mini_ae"
        default_train_config = {"win": 8, "lr": 1e-2, "epochs": 2, "batch_size": 32, "patience": 2}

        def build_model(self, n_channels: int, cfg: dict) -> nn.Module:
            return _MiniLinearAE(n_channels)

        def compute_loss(self, model: nn.Module, batch: tuple[torch.Tensor, ...], epoch: int, cfg: dict) -> torch.Tensor:
            return nn.functional.mse_loss(model(batch[0]), batch[0])

        def score_window(self, model: nn.Module, arr: np.ndarray, win: int, extras: dict) -> InferenceOutput:
            out = model(torch.from_numpy(arr[-win:][None, :, :])).detach().cpu().numpy()[0, -1]
            err = ((out - arr[-1]) ** 2).astype(np.float64)
            return InferenceOutput(
                model=self.name,
                score=float(err.mean()),
                per_feature_error=err,
                expected_norm=out.astype(np.float32),
                observed_norm=arr[-1].astype(np.float32),
                extra={"custom": True},
            )

    register_detector(_MiniStrategy())
    try:
        run_training(out_dir=tmp_path, minutes=160, seed=9, models=["mini_ae"], epochs_override=2)
        reg = ModelRegistry(tmp_path)
        assert "mini_ae" in reg.available_models()
        gen = RealisticTelemetryGenerator(seed=9)
        _, x_raw = gen.generate_matrix(minutes=20)
        xn = reg.preprocessor.transform_matrix(x_raw)
        inf = reg.score_and_explain("mini_ae", xn)
        assert inf is not None
        assert inf.model == "mini_ae"
        assert inf.extra["custom"] is True
        assert inf.per_feature_error.shape == (reg.n_channels,)
    finally:
        unregister_detector("mini_ae")
