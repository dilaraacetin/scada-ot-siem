"""Pure-NumPy evaluation core for time-series anomaly detection.

Contract:
  - ``y_true``: true injected ground-truth labels (boolean array)
  - ``y_pred``: pure model decisions ``score > threshold`` (never OR'd with labels)
  - ``score`` : continuous anomaly score (for threshold-free ROC-AUC / PR-AUC)
"""

from __future__ import annotations

from typing import Any

import numpy as np


def confusion(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, int]:
    yt = np.asarray(y_true, dtype=bool)
    yp = np.asarray(y_pred, dtype=bool)
    return {
        "tp": int(np.sum(yt & yp)),
        "tn": int(np.sum(~yt & ~yp)),
        "fp": int(np.sum(~yt & yp)),
        "fn": int(np.sum(yt & ~yp)),
    }


def prf(cm: dict[str, int]) -> dict[str, float | None]:
    tp, tn, fp, fn = cm["tp"], cm["tn"], cm["fp"], cm["fn"]
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1: float | None = 2 * precision * recall / (precision + recall)
    else:
        f1 = None
    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total else None
    return {"precision": precision, "recall": recall, "f1": f1, "accuracy": accuracy}


def segments(y_true: np.ndarray) -> list[tuple[int, int]]:
    """Return contiguous ground-truth=1 blocks as ``[(start, end_inclusive), ...]``."""
    y = np.asarray(y_true, dtype=bool)
    out: list[tuple[int, int]] = []
    start: int | None = None
    for i, v in enumerate(y):
        if v and start is None:
            start = i
        elif not v and start is not None:
            out.append((start, i - 1))
            start = None
    if start is not None:
        out.append((start, len(y) - 1))
    return out


def point_adjust(y_true: np.ndarray, y_pred: np.ndarray) -> np.ndarray:
    """Point-adjust protocol (Xu et al., 2018). Always report alongside point-wise F1."""
    yt = np.asarray(y_true, dtype=bool)
    adjusted = np.asarray(y_pred, dtype=bool).copy()
    for start, end in segments(yt):
        if adjusted[start : end + 1].any():
            adjusted[start : end + 1] = True
    return adjusted


def detection_delays(y_true: np.ndarray, y_pred: np.ndarray) -> tuple[list[int], int]:
    """Return ``(delays_per_detected_segment, missed_segment_count)``."""
    yp = np.asarray(y_pred, dtype=bool)
    delays: list[int] = []
    missed = 0
    for start, end in segments(y_true):
        hit = np.nonzero(yp[start : end + 1])[0]
        if hit.size:
            delays.append(int(hit[0]))
        else:
            missed += 1
    return delays, missed


def roc_auc(y_true: np.ndarray, score: np.ndarray) -> float | None:
    """Exact ROC-AUC via Mann-Whitney U with average tie ranks."""
    y = np.asarray(y_true, dtype=bool)
    s = np.asarray(score, dtype=float)
    n_pos, n_neg = int(y.sum()), int((~y).sum())
    if n_pos == 0 or n_neg == 0:
        return None
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s), dtype=float)
    ranks[order] = np.arange(1, len(s) + 1, dtype=float)
    s_sorted = s[order]
    i = 0
    while i < len(s_sorted):
        j = i
        while j + 1 < len(s_sorted) and s_sorted[j + 1] == s_sorted[i]:
            j += 1
        if j > i:
            ranks[order[i : j + 1]] = (i + j + 2) / 2.0
        i = j + 1
    return float((ranks[y].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def pr_auc(y_true: np.ndarray, score: np.ndarray) -> float | None:
    """Average Precision (area under Precision-Recall curve, step interpolation)."""
    y = np.asarray(y_true, dtype=bool)
    s = np.asarray(score, dtype=float)
    n_pos = int(y.sum())
    if n_pos == 0:
        return None
    order = np.argsort(-s, kind="mergesort")
    y_sorted = y[order]
    tp = np.cumsum(y_sorted)
    fp = np.cumsum(~y_sorted)
    precision = tp / np.maximum(tp + fp, 1)
    recall = tp / n_pos
    prev_recall = 0.0
    ap = 0.0
    for p, r in zip(precision, recall, strict=False):
        if r > prev_recall:
            ap += float(p) * float(r - prev_recall)
            prev_recall = float(r)
    return float(ap)


def vus_pr(y_true: np.ndarray, score: np.ndarray, max_buffer: int = 5) -> float | None:
    """Range-buffered Volume Under Surface - PR (TSB-AD / Paparrizos et al. primary metric).

    Integrates Precision-Recall area across boundary tolerance buffers ``l = 0..max_buffer``
    so near-boundary detections receive graded credit without point-adjustment inflation.
    """
    y = np.asarray(y_true, dtype=bool)
    s = np.asarray(score, dtype=float)
    n = len(y)
    if int(y.sum()) == 0 or n == 0:
        return None
    segs = segments(y)
    if not segs:
        return None

    order = np.argsort(-s, kind="mergesort")
    areas: list[float] = []
    for buf in range(0, max(0, int(max_buffer)) + 1):
        # Soft boundary weights: 1.0 inside ground-truth segment, linear ramp within `buf` steps
        soft = np.zeros(n, dtype=float)
        for st, en in segs:
            soft[st : en + 1] = 1.0
            if buf > 0:
                for d in range(1, buf + 1):
                    w = 1.0 - (d / (buf + 1.0))
                    if st - d >= 0 and soft[st - d] < w:
                        soft[st - d] = w
                    if en + d < n and soft[en + d] < w:
                        soft[en + d] = w
        total_pos_weight = float(soft.sum())
        if total_pos_weight <= 0.0:
            continue
        soft_sorted = soft[order]
        tp_w = np.cumsum(soft_sorted)
        fp_w = np.cumsum(1.0 - soft_sorted)
        prec = tp_w / np.maximum(tp_w + fp_w, 1e-9)
        rec = tp_w / total_pos_weight
        # Trapezoidal integration over recall
        rec_ext = np.concatenate(([0.0], rec))
        prec_ext = np.concatenate(([prec[0] if len(prec) else 0.0], prec))
        areas.append(float(np.trapezoid(prec_ext, rec_ext)))
    return float(np.mean(areas)) if areas else None


def best_f1_threshold(y_true: np.ndarray, score: np.ndarray) -> tuple[float | None, float | None]:
    """Oracle upper-bound F1 and threshold (not achievable operationally)."""
    y = np.asarray(y_true, dtype=bool)
    s = np.asarray(score, dtype=float)
    if y.sum() == 0 or (~y).sum() == 0:
        return None, None
    best_f1 = 0.0
    best_thr: float | None = None
    for thr in np.unique(s):
        f1 = prf(confusion(y, s > thr))["f1"]
        if f1 is not None and f1 > best_f1:
            best_f1, best_thr = f1, float(thr)
    return (best_f1 if best_thr is not None else None), best_thr


def tolerance_mask(y_true: np.ndarray, window: int) -> np.ndarray:
    """Mask ``window`` post-attack tail steps as don't-care without shortening the series."""
    y = np.asarray(y_true, dtype=bool)
    keep = np.ones(len(y), dtype=bool)
    if window <= 0:
        return keep
    for _, end in segments(y):
        lo = end + 1
        hi = min(len(y), end + 1 + window)
        keep[lo:hi] = keep[lo:hi] & y[lo:hi]
    return keep


def evaluate(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    score: np.ndarray,
    tolerance: int = 0,
) -> dict[str, Any]:
    """Compute point-wise, point-adjusted, threshold-free, and operational metrics."""
    yt = np.asarray(y_true, dtype=bool)
    yp = np.asarray(y_pred, dtype=bool)
    sc = np.asarray(score, dtype=float)

    keep = tolerance_mask(yt, tolerance) if tolerance > 0 else np.ones(len(yt), dtype=bool)
    excluded = int((~keep).sum())

    segs = segments(yt)
    pa_pred_full = point_adjust(yt, yp)
    delays, missed = detection_delays(yt, yp)

    cm = confusion(yt[keep], yp[keep])
    point = prf(cm)
    pa_cm = confusion(yt[keep], pa_pred_full[keep])
    pa = prf(pa_cm)
    oracle_f1, oracle_thr = best_f1_threshold(yt[keep], sc[keep])

    n = int(keep.sum())
    n_pos = int(yt[keep].sum())
    n_segs = len(segs)
    event_recall = ((n_segs - missed) / n_segs) if n_segs > 0 else None
    return {
        "n_steps": n,
        "n_positive": n_pos,
        "positive_rate": (n_pos / n) if n else None,
        "excluded_steps": excluded,
        "n_segments": n_segs,
        "event_recall": event_recall,
        "confusion": cm,
        "point": point,
        "point_adjusted": {"confusion": pa_cm, **pa},
        "roc_auc": roc_auc(yt[keep], sc[keep]),
        "pr_auc": pr_auc(yt[keep], sc[keep]),
        "vus_pr": vus_pr(yt[keep], sc[keep], max_buffer=5),
        "oracle_best_f1": oracle_f1,
        "oracle_threshold": oracle_thr,
        "detection_delay_steps": {
            "values": delays,
            "mean": (float(np.mean(delays)) if delays else None),
            "max": (int(np.max(delays)) if delays else None),
            "missed_segments": missed,
        },
        "false_alarm_rate_per_hour": (
            (cm["fp"] / max(cm["fp"] + cm["tn"], 1)) * 60.0 if (cm["fp"] + cm["tn"]) else None
        ),
    }
