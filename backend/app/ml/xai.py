"""Explainable AI (XAI) builder turning model attribution into actionable OT/SIEM context.

Computes domain-unit Expected vs Observed values via ``Preprocessor.inverse_transform``,
maps channels to IEC 62443 Devices/Zones, and surfaces GDN graph neighbors or Anomaly
Transformer attention discrepancy when applicable.
"""

from __future__ import annotations

from typing import Any

import numpy as np

from app.ml.preprocessing import Preprocessor
from app.ml.registry import InferenceOutput
from app.repositories.models import Device


def compute_risk_level(score: float | None, threshold: float | None) -> str:
    """Map score/threshold ratio to ISA-18.2-aligned severity bands (reduces HIGH alert inflation)."""
    if score is None or threshold is None:
        return "LOW"
    if threshold <= 0:
        return "CRITICAL" if score > 0 else "LOW"
    ratio = score / threshold
    if ratio <= 1.35:
        return "LOW"
    if ratio <= 2.25:
        return "MEDIUM"
    if ratio <= 3.50:
        return "HIGH"
    return "CRITICAL"


def parse_channel_name(channel: str) -> tuple[int | None, str]:
    """Parse ``d12_snmp_badcomm`` into ``(12, 'snmp_badcomm')``."""
    if channel.startswith("d") and "_" in channel:
        prefix, feat = channel.split("_", 1)
        if prefix[1:].isdigit():
            return int(prefix[1:]), feat
    return None, channel


def build_xai_explanation(
    inference: InferenceOutput,
    preprocessor: Preprocessor,
    channel_names: list[str],
    devices_by_id: dict[int, Device],
    threshold: float | None,
    raw_observed_row: np.ndarray | None = None,
    top_k: int = 5,
) -> dict[str, Any]:
    """Build structured, domain-readable XAI payload from a single inference pass."""
    per_err = np.asarray(inference.per_feature_error, dtype=np.float64)
    total_err = float(np.sum(np.maximum(per_err, 0.0))) or 1e-9

    expected_raw = preprocessor.inverse_transform(inference.expected_norm)
    observed_raw = (
        np.asarray(raw_observed_row, dtype=np.float32)
        if raw_observed_row is not None
        else preprocessor.inverse_transform(inference.observed_norm)
    )

    top_indices = [int(i) for i in np.argsort(-per_err)[:top_k]]
    top_features: list[dict[str, Any]] = []
    for idx in top_indices:
        ch_name = channel_names[idx] if idx < len(channel_names) else f"ch_{idx}"
        did, feat = parse_channel_name(ch_name)
        dev = devices_by_id.get(did) if did is not None else None
        obs = float(observed_raw[idx])
        exp = float(expected_raw[idx])
        err_val = float(per_err[idx])
        top_features.append(
            {
                "channel": ch_name,
                "device_id": did,
                "device_name": dev.name if dev else (f"Device {did}" if did else "Unknown"),
                "zone": dev.zone if dev else "Unknown",
                "feature": feat,
                "observed": round(obs, 3),
                "expected": round(exp, 3),
                "delta": round(obs - exp, 3),
                "error_score": round(err_val, 5),
                "contribution_pct": round(100.0 * max(err_val, 0.0) / total_err, 2),
            }
        )

    primary = top_features[0] if top_features else None
    risk_level = compute_risk_level(inference.score, threshold)

    # Model-specific structural explainability
    model_context: dict[str, Any] = {}
    if inference.model in ("gdn", "ensemble") and inference.extra.get("gdn_neighbors"):
        neighbors = []
        for n_idx, sim in inference.extra["gdn_neighbors"]:
            n_ch = channel_names[n_idx] if n_idx < len(channel_names) else f"ch_{n_idx}"
            n_did, n_feat = parse_channel_name(n_ch)
            n_dev = devices_by_id.get(n_did) if n_did is not None else None
            neighbors.append(
                {
                    "channel": n_ch,
                    "device_name": n_dev.name if n_dev else f"Device {n_did}",
                    "feature": n_feat,
                    "similarity": round(float(sim), 4),
                }
            )
        model_context["gdn_correlated_neighbors"] = neighbors
    if inference.model == "ensemble":
        model_context["ensemble_votes"] = inference.extra.get("ensemble_votes", {})
        model_context["ensemble_ratios"] = inference.extra.get("ensemble_ratios", {})
        model_context["ensemble_vote_count"] = int(inference.extra.get("ensemble_vote_count", 0))
        model_context["ensemble_members"] = inference.extra.get("ensemble_members", [])
    elif inference.model == "anomtrans":
        model_context["association_discrepancy"] = round(
            float(inference.extra.get("association_discrepancy", 0.0)), 5
        )
        model_context["attention_weight_last"] = round(
            float(inference.extra.get("attention_weight_last", 0.0)), 5
        )

    if primary is not None:
        summary = (
            f"Primary deviation on {primary['device_name']} ({primary['zone']}): "
            f"{primary['feature']} observed={primary['observed']} vs expected={primary['expected']} "
            f"({primary['contribution_pct']}% of total error)."
        )
    else:
        summary = "No feature attribution available."

    return {
        "method": "reconstruction_and_forecast_error_attribution",
        "model": inference.model,
        "risk_level": risk_level,
        "primary_device_id": primary["device_id"] if primary else None,
        "primary_device_name": primary["device_name"] if primary else "",
        "primary_zone": primary["zone"] if primary else "",
        "top_features": top_features,
        "model_context": model_context,
        "summary": summary,
    }
