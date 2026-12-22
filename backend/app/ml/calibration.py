"""Threshold calibration (normal-only, percentile + POT) and K-of-N hysteresis alert filter."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

import numpy as np


def _pot_threshold(scores: np.ndarray, target_fpr: float = 0.005, init_q: float = 0.90) -> float | None:
    """Peaks-Over-Threshold (Grimshaw/Moments GPD approximation) for heavy-tailed score calibration."""
    if scores.size < 40:
        return None
    t = float(np.quantile(scores, init_q))
    excess = scores[scores > t] - t
    if excess.size < 8:
        return None
    mean_e = float(np.mean(excess))
    var_e = float(np.var(excess))
    if mean_e <= 1e-12:
        return t
    # Method-of-moments GPD estimators (bounded shape xi for numerical stability)
    if var_e <= 1e-12:
        xi, beta = 0.0, mean_e
    else:
        xi = float(np.clip(0.5 * (1.0 - (mean_e**2) / var_e), -0.35, 0.35))
        beta = max(0.5 * mean_e * (1.0 + (mean_e**2) / var_e), 1e-6)
    p_tail = max(float(excess.size) / float(scores.size), 1e-6)
    ratio = p_tail / max(target_fpr, 1e-6)
    if abs(xi) < 1e-4:
        return float(t + beta * np.log(max(ratio, 1.0)))
    return float(t + (beta / xi) * (max(ratio, 1.0) ** xi - 1.0))


def calculate_threshold(
    scores: list[float] | np.ndarray,
    pct: float = 99.5,
    method: str = "robust_percentile",
    safety_margin: float = 1.15,
    is_normal_mask: list[bool] | np.ndarray | None = None,
) -> dict[str, Any] | None:
    """Compute a calibrated threshold strictly from normal baseline scores.

    If ``is_normal_mask`` is provided, only normal entries are retained before percentile/POT
    estimation so injected attacks never inflate the threshold.
    """
    arr = np.asarray(scores, dtype=np.float64)
    if is_normal_mask is not None:
        mask = np.asarray(is_normal_mask, dtype=bool)
        if mask.shape == arr.shape and mask.any():
            arr = arr[mask]

    arr = arr[np.isfinite(arr)]
    if arr.size == 0:
        return None

    total_count = int(arr.size)
    if total_count >= 25:
        arr = arr[int(total_count * 0.2) :]

    pct_thr = float(np.percentile(arr, pct))
    mean_std_thr = float(np.mean(arr) + 3.0 * np.std(arr))
    pot_thr = _pot_threshold(arr, target_fpr=max(1.0 - pct / 100.0, 1e-4))

    if method == "pot" and pot_thr is not None:
        suggested = max(pot_thr, pct_thr)
    else:
        suggested = max(pct_thr, mean_std_thr) * float(safety_margin)

    result: dict[str, Any] = {
        "suggested_threshold": float(suggested),
        "method": method,
        "count": int(arr.size),
        "total_count": total_count,
        "pct": float(pct),
        "expected_false_alarm_pct": round(100.0 - float(pct), 4),
        "percentile_threshold": pct_thr,
        "mean_std_threshold": mean_std_thr,
        "pot_threshold": pot_thr,
    }
    if total_count < 100:
        result["warning"] = (
            f"Only {total_count} baseline scores available; collect at least 100-200 normal "
            f"scores for a stable threshold."
        )
    return result


@dataclass
class AlertDecision:
    raw_exceeded: bool
    alert_triggered: bool
    reason: str
    recent_hits: int
    window_size: int


class HysteresisAlertFilter:
    """K-of-N alert filter to reduce single-step false positives without delaying severe attacks.

    Triggers when either:
      - ``score >= threshold * immediate_multiplier`` (severe/critical spike), OR
      - at least ``min_hits`` out of the last ``window`` steps exceeded ``threshold``.
    """

    def __init__(
        self,
        window: int = 3,
        min_hits: int = 2,
        immediate_multiplier: float = 2.0,
    ) -> None:
        self.window = max(1, int(window))
        self.min_hits = max(1, min(int(min_hits), self.window))
        self.immediate_multiplier = float(immediate_multiplier)
        self._history: deque[bool] = deque(maxlen=self.window)

    def reset(self) -> None:
        self._history.clear()

    def update(self, score: float | None, threshold: float | None) -> AlertDecision:
        if score is None or threshold is None or threshold <= 0:
            self._history.append(False)
            return AlertDecision(False, False, "uncalibrated", sum(self._history), self.window)

        exceeded = bool(score > threshold)
        self._history.append(exceeded)
        hits = sum(self._history)

        if score >= threshold * self.immediate_multiplier:
            return AlertDecision(True, True, "severe_spike_immediate", hits, self.window)
        if exceeded and hits >= self.min_hits:
            return AlertDecision(True, True, f"sustained_{hits}_of_{self.window}", hits, self.window)
        if exceeded:
            return AlertDecision(True, False, f"suppressed_single_hit_{hits}_of_{self.window}", hits, self.window)
        return AlertDecision(False, False, "below_threshold", hits, self.window)
