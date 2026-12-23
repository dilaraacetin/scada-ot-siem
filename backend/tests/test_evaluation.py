"""Targeted verification tests for the pure-NumPy evaluation core."""

from __future__ import annotations

import numpy as np
import pytest

from app.ml import evaluation as ev


def test_segments_and_point_adjust() -> None:
    y = np.array([0] * 5 + [1] * 3 + [0] * 7 + [1] * 3 + [0] * 10, dtype=bool)
    assert ev.segments(y) == [(5, 7), (15, 17)]
    assert ev.segments(np.zeros(8, dtype=bool)) == []

    p = np.zeros(len(y), dtype=bool)
    p[6] = True  # inside first segment
    p[0] = True  # false positive outside segment
    adj = ev.point_adjust(y, p)
    assert adj[5:8].all()
    assert not adj[15:18].any()
    assert adj[0]


def test_tolerance_preserves_segments_and_masks_tail_fp() -> None:
    y = np.array([0] * 5 + [1] * 3 + [0] * 7 + [1] * 3 + [0] * 10, dtype=bool)
    p = y.copy()
    p[8:12] = True  # 4-step post-attack tail FP

    r0 = ev.evaluate(y, p, np.zeros(len(y)), tolerance=0)
    r4 = ev.evaluate(y, p, np.zeros(len(y)), tolerance=4)

    assert r0["n_segments"] == 2
    assert r4["n_segments"] == 2  # masking must NOT merge segments
    assert r0["confusion"]["fp"] == 4
    assert r4["confusion"]["fp"] == 0
    assert r4["confusion"]["tp"] == 6
    assert r4["excluded_steps"] > 0


def test_tolerance_applies_to_threshold_free_aucs() -> None:
    y = np.array([0] * 10 + [1] * 3 + [0] * 20, dtype=bool)
    s = np.zeros(33)
    s[10:13] = 0.9
    s[13:20] = 0.95  # tail scores higher than attack scores
    p = s > 0.5

    r0 = ev.evaluate(y, p, s, tolerance=0)
    r7 = ev.evaluate(y, p, s, tolerance=7)

    assert r0["roc_auc"] is not None and r0["roc_auc"] < 1.0
    assert r7["roc_auc"] == 1.0
    assert r7["pr_auc"] is not None and r0["pr_auc"] is not None
    assert r7["pr_auc"] > r0["pr_auc"]


def test_detection_delay_and_undefined_metrics() -> None:
    y = np.array([0, 0, 1, 1, 1, 0, 0, 1, 1, 0], dtype=bool)
    p = np.zeros(10, dtype=bool)
    p[4] = True
    delays, missed = ev.detection_delays(y, p)
    assert delays == [2]
    assert missed == 1

    all_zero = np.zeros(10, dtype=bool)
    assert ev.prf(ev.confusion(all_zero, all_zero))["precision"] is None
    assert ev.roc_auc(all_zero, np.arange(10, dtype=float)) is None
    assert ev.pr_auc(all_zero, np.arange(10, dtype=float)) is None


def test_auc_matches_sklearn_reference() -> None:
    sklearn_metrics = pytest.importorskip("sklearn.metrics")
    rs = np.random.RandomState(1)
    for _ in range(4):
        y = rs.rand(250) > 0.85
        s = rs.rand(250) + y * 0.8
        assert abs((ev.roc_auc(y, s) or 0.0) - sklearn_metrics.roc_auc_score(y, s)) < 1e-9
        assert abs((ev.pr_auc(y, s) or 0.0) - sklearn_metrics.average_precision_score(y, s)) < 1e-9

    # Tied scores must yield 0.5
    assert ev.roc_auc(np.array([0, 0, 1, 1]), np.full(4, 0.5)) == 0.5

    # VUS-PR and event_recall clearly separate real detections from random noise
    y_seg = np.array([0] * 20 + [1] * 4 + [0] * 25 + [1] * 4 + [0] * 20, dtype=bool)
    s_good = np.where(y_seg, 0.95, 0.05)
    s_rand = rs.rand(len(y_seg))
    r_good = ev.evaluate(y_seg, s_good > 0.5, s_good, tolerance=0)
    r_rand = ev.evaluate(y_seg, s_rand > 0.95, s_rand, tolerance=0)
    assert r_good["vus_pr"] is not None and r_rand["vus_pr"] is not None
    assert r_good["vus_pr"] > r_rand["vus_pr"] + 0.30
    assert r_good["event_recall"] == 1.0
