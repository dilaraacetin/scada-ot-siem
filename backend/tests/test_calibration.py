"""Targeted tests for calibration, POT/percentile thresholds, hysteresis filter, and mini-batch training."""

from __future__ import annotations

from pathlib import Path

import numpy as np

from app.ml.calibration import HysteresisAlertFilter, calculate_threshold
from app.ml.registry import ModelRegistry
from app.ml.train import run_training


def test_calibration_excludes_anomalous_scores_and_supports_pot() -> None:
    rng = np.random.RandomState(42)
    normal = rng.gamma(shape=2.0, scale=0.2, size=220)
    contaminated = np.concatenate([normal, np.array([50.0, 80.0, 120.0])])
    mask = np.array([True] * len(normal) + [False] * 3)

    clean_res = calculate_threshold(contaminated, pct=99.5, is_normal_mask=mask)
    dirty_res = calculate_threshold(contaminated, pct=99.5, is_normal_mask=None)
    assert clean_res is not None and dirty_res is not None
    # Filtering out attack scores must prevent threshold inflation
    assert clean_res["suggested_threshold"] < dirty_res["suggested_threshold"] * 0.5

    pot_res = calculate_threshold(normal, pct=99.5, method="pot")
    assert pot_res is not None
    assert pot_res["pot_threshold"] is not None
    assert pot_res["suggested_threshold"] > float(np.median(normal))


def test_hysteresis_filter_suppresses_single_glitch_and_catches_real_attacks() -> None:
    flt = HysteresisAlertFilter(window=3, min_hits=2, immediate_multiplier=2.0)
    thr = 1.0

    # Isolated mild false positive is suppressed
    d1 = flt.update(1.2, thr)
    assert d1.raw_exceeded and not d1.alert_triggered

    # Two normal steps clear the 3-step sliding window
    assert not flt.update(0.5, thr).alert_triggered
    assert not flt.update(0.5, thr).alert_triggered

    # Sustained 2-of-3 triggers alert on the second hit
    d3 = flt.update(1.3, thr)
    assert not d3.alert_triggered
    d4 = flt.update(1.4, thr)
    assert d4.alert_triggered and "sustained" in d4.reason

    # Severe spike triggers immediately with zero delay
    flt.reset()
    d5 = flt.update(2.5, thr)
    assert d5.alert_triggered and d5.reason == "severe_spike_immediate"


def test_minibatch_training_produces_loadable_artifacts(tmp_path: Path) -> None:
    summary = run_training(
        out_dir=tmp_path,
        minutes=220,
        seed=7,
        models=["gdn", "tranad"],
        epochs_override=3,
    )
    assert summary["models"]["gdn"]["best_val"] < summary["models"]["gdn"]["initial_val"]
    assert (tmp_path / "norm_stats.npz").exists()
    assert (tmp_path / "gdn_norm.npz").exists()
    assert (tmp_path / "train_config.json").exists()

    reg = ModelRegistry(tmp_path)
    assert set(reg.available_models()) == {"gdn", "tranad"}
