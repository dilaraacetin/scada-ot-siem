"""Leakage-free channel preprocessing — single definition shared by training and inference.

Supports both forward transform (raw -> [0, 1]) and inverse transform ([0, 1] -> raw)
so XAI can express model expectations in human-readable domain units.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np

TRANSFORM_LOG1P_ROBUST = "log1p_robust_minmax"
TRANSFORM_LEGACY = "legacy_minmax"


class Preprocessor:
    """Per-channel scaler. ``fit`` must only be called on the chronological training slice."""

    def __init__(
        self,
        transform: str = TRANSFORM_LOG1P_ROBUST,
        q_low: float = 1.0,
        q_high: float = 99.0,
    ) -> None:
        self.transform = transform
        self.q_low = float(q_low)
        self.q_high = float(q_high)
        self.mn: np.ndarray | None = None
        self.rng: np.ndarray | None = None

    def _pre(self, x: np.ndarray) -> np.ndarray:
        if self.transform == TRANSFORM_LOG1P_ROBUST:
            return np.log1p(np.clip(x, 0.0, None))
        return x

    def _inv_pre(self, z: np.ndarray) -> np.ndarray:
        if self.transform == TRANSFORM_LOG1P_ROBUST:
            return np.expm1(np.clip(z, 0.0, 20.0))
        return z

    def fit(self, x: np.ndarray) -> Preprocessor:
        """Fit scaling statistics strictly on the training slice ``x`` of shape [T, C]."""
        arr = np.asarray(x, dtype=np.float64)
        if arr.ndim != 2 or arr.shape[0] == 0:
            raise ValueError(f"Expected non-empty 2D array [T, C], got shape {arr.shape}")

        z = self._pre(arr)
        lo = np.percentile(z, self.q_low, axis=0)
        hi = np.percentile(z, self.q_high, axis=0)
        span = hi - lo

        # Sparse counter channels (e.g., setreq/badcomm/syslog_warn) often have q_low == q_high == 0.
        # Fall back to the full observed training range to preserve magnitude distinctions.
        degenerate = span <= 0
        if degenerate.any():
            full = z.max(axis=0) - z.min(axis=0)
            span = np.where(degenerate, full, span)

        span[span <= 0] = 1.0
        self.mn = lo.astype(np.float32)
        self.rng = span.astype(np.float32)
        return self

    def transform_matrix(self, x: np.ndarray) -> np.ndarray:
        """Transform raw feature matrix [..., C] into [0, 1] float32."""
        if self.mn is None or self.rng is None:
            raise RuntimeError("Preprocessor must be fitted or loaded before transform_matrix().")
        arr = np.asarray(x, dtype=np.float64)
        z = self._pre(arr).astype(np.float32)
        return np.clip((z - self.mn) / self.rng, 0.0, 1.0).astype(np.float32)

    def inverse_transform(self, xn: np.ndarray) -> np.ndarray:
        """Approximate inverse mapping from normalized [0, 1] values back to raw units."""
        if self.mn is None or self.rng is None:
            raise RuntimeError("Preprocessor must be fitted or loaded before inverse_transform().")
        arr = np.asarray(xn, dtype=np.float64)
        z = arr * self.rng.astype(np.float64) + self.mn.astype(np.float64)
        return self._inv_pre(z).astype(np.float32)

    def __call__(self, x: np.ndarray) -> np.ndarray:
        return self.transform_matrix(x)

    def save(self, path: str | Path) -> None:
        if self.mn is None or self.rng is None:
            raise RuntimeError("Cannot save an unfitted Preprocessor.")
        np.savez(
            path,
            mn=self.mn,
            rng=self.rng,
            transform=np.array(self.transform),
            q_low=np.array(self.q_low),
            q_high=np.array(self.q_high),
            version=np.array("2"),
        )

    @classmethod
    def load(cls, path: str | Path) -> Preprocessor:
        data = np.load(path, allow_pickle=False)
        keys = set(data.files)
        if "transform" not in keys:
            obj = cls(transform=TRANSFORM_LEGACY)
        else:
            obj = cls(
                transform=str(data["transform"]),
                q_low=float(data["q_low"]) if "q_low" in keys else 1.0,
                q_high=float(data["q_high"]) if "q_high" in keys else 99.0,
            )
        obj.mn = data["mn"].astype(np.float32)
        obj.rng = data["rng"].astype(np.float32)
        return obj

    def health(self, x: np.ndarray) -> dict[str, int]:
        """Measure post-transform channel health (dead, saturated, binary counts)."""
        xn = self.transform_matrix(x)
        std = xn.std(axis=0)
        dead = int((std == 0).sum())
        clipped = ((xn <= 0.0) | (xn >= 1.0)).mean(axis=0)
        saturated = int((clipped > 0.95).sum())
        binary = 0
        for i in range(xn.shape[1]):
            u = np.unique(xn[:, i])
            if u.size <= 2 and set(np.round(u, 6)).issubset({0.0, 1.0}):
                binary += 1
        return {
            "n_channels": int(xn.shape[1]),
            "dead": dead,
            "saturated": saturated,
            "binary": binary,
        }
