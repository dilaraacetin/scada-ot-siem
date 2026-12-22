"""Telemetry matrix quality diagnostics (channel variance, autocorrelation, cross-correlation)."""

from __future__ import annotations

from typing import Any

import numpy as np


def summarize_matrix_quality(xn: np.ndarray, x_raw: np.ndarray | None = None) -> dict[str, Any]:
    """Return structured quality diagnostics for a normalized [T, C] feature matrix."""
    arr = np.asarray(xn, dtype=np.float64)
    n_steps, n_ch = arr.shape
    std = arr.std(axis=0)
    med = np.median(arr, axis=0)
    mad = np.median(np.abs(arr - med), axis=0)
    const_mask = std == 0

    autocorr: dict[int, float] = {}
    active = ~const_mask
    if active.any():
        xa = arr[:, active]
        xc = xa - xa.mean(axis=0)
        denom = (xc**2).sum(axis=0)
        denom[denom == 0] = 1.0
        for lag in (1, 5, 15, 60):
            if n_steps > lag + 1:
                ac = (xc[:-lag] * xc[lag:]).sum(axis=0) / denom
                autocorr[lag] = float(ac.mean())

    mean_abs_corr = 0.0
    high_corr_ratio = 0.0
    if active.sum() > 1:
        c_mat = np.corrcoef(arr[:, active].T)
        offdiag = c_mat[~np.eye(c_mat.shape[0], dtype=bool)]
        offdiag = offdiag[np.isfinite(offdiag)]
        if offdiag.size:
            mean_abs_corr = float(np.abs(offdiag).mean())
            high_corr_ratio = float((np.abs(offdiag) > 0.5).mean())

    clipped = ((arr <= 0.0) | (arr >= 1.0)).mean(axis=0)
    saturated = int((clipped > 0.95).sum())
    lost_in_norm = 0
    if x_raw is not None:
        raw_std = np.asarray(x_raw, dtype=np.float64).std(axis=0)
        lost_in_norm = int((const_mask & (raw_std > 0)).sum())

    return {
        "n_steps": int(n_steps),
        "n_channels": int(n_ch),
        "constant_channels": int(const_mask.sum()),
        "zero_mad_channels": int((mad == 0).sum()),
        "saturated_channels": saturated,
        "lost_in_normalization": lost_in_norm,
        "autocorrelation": autocorr,
        "mean_abs_cross_correlation": mean_abs_corr,
        "high_corr_pair_ratio": high_corr_ratio,
    }
