"""Deterministic severity sweep comparing all 4 deep models against classical baselines."""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np

from app.collectors.attack_scenarios import (
    ATTACK_SCENARIOS,
    AttackScenario,
    inject_attacks_on_matrix,
)
from app.collectors.realistic_feeder import RealisticTelemetryGenerator
from app.ml.baselines import all_baselines
from app.ml.calibration import calculate_threshold
from app.ml.constants import ALLOWED_MODELS, DEFAULT_DEVICE_IDS, ENSEMBLE_MEMBERS
from app.ml.evaluation import evaluate
from app.ml.registry import ModelRegistry


def build_attack_schedule(
    test_minutes: int,
    cal_minutes: int,
    n_attacks: int = 10,
    duration: int = 3,
) -> list[tuple[int, int, AttackScenario]]:
    margin = max(35, duration * 2)
    usable = test_minutes - 2 * margin
    if usable <= 0 or n_attacks <= 0:
        return []
    step = usable / n_attacks
    schedule: list[tuple[int, int, AttackScenario]] = []
    for i in range(n_attacks):
        start_idx = cal_minutes + int(margin + i * step)
        scenario = ATTACK_SCENARIOS[i % len(ATTACK_SCENARIOS)]
        schedule.append((start_idx, duration, scenario))
    return schedule


def _score_series(reg: ModelRegistry, model: str, xn: np.ndarray, start: int, end: int) -> list[float | None]:
    win = reg.get(model).win
    scores: list[float | None] = []
    for i in range(start, end):
        lo = i - win
        if lo < 0:
            scores.append(None)
            continue
        out = reg.score_and_explain(model, xn[lo : i + 1])
        scores.append(out.score if out is not None else None)
    return scores


def run_benchmark_sweep(
    models_dir: str | Path,
    out_json: str | Path | None = None,
    severities: list[float] | None = None,
    cal_minutes: int = 300,
    test_minutes: int = 600,
    n_attacks: int = 10,
    duration: int = 3,
    pct: float = 99.5,
    seed: int = 99,
) -> dict[str, Any]:
    """Compare all deep models and classical baselines across attack severities."""
    sevs = severities or [0.05, 0.15, 0.35, 0.65, 1.0]
    reg = ModelRegistry(models_dir)
    models = [m for m in ALLOWED_MODELS if m in reg.available_models()]

    # Use a distinct timestamp & seed from training (no overlap)
    gen = RealisticTelemetryGenerator(device_ids=DEFAULT_DEVICE_IDS, seed=seed)
    grid, x_base = gen.generate_matrix(
        minutes=cal_minutes + test_minutes,
        start=datetime(2025, 2, 1, 0, 0, 0),
    )
    schedule = build_attack_schedule(test_minutes, cal_minutes, n_attacks=n_attacks, duration=duration)

    by_severity: dict[str, dict[str, Any]] = {}
    for sev in sevs:
        x_raw, y_full = inject_attacks_on_matrix(
            x_base, grid, list(DEFAULT_DEVICE_IDS), schedule, severity=sev
        )
        xn = reg.preprocessor.transform_matrix(x_raw)
        y_test = y_full[cal_minutes:]
        row: dict[str, Any] = {}

        member_thrs: dict[str, float | None] = {}
        for m in models:
            t0 = time.perf_counter()
            cal_s = [s for s in _score_series(reg, m, xn, 0, cal_minutes) if s is not None]
            thr_info = calculate_threshold(cal_s, pct=pct)
            thr = thr_info["suggested_threshold"] if thr_info else None
            member_thrs[m] = thr
            test_s = _score_series(reg, m, xn, cal_minutes, len(grid))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0 / max(len(test_s), 1)

            valid_idx = [i for i, s in enumerate(test_s) if s is not None]
            yt = y_test[valid_idx]
            ys = np.array([test_s[i] for i in valid_idx], dtype=float)
            yp = ys > thr if thr is not None else np.zeros(len(ys), dtype=bool)
            win = reg.get(m).win
            ev_res = evaluate(yt, yp, ys, tolerance=win)
            row[m] = {
                "kind": "deep",
                "pr_auc": ev_res["pr_auc"],
                "roc_auc": ev_res["roc_auc"],
                "f1": ev_res["point"]["f1"],
                "precision": ev_res["point"]["precision"],
                "recall": ev_res["point"]["recall"],
                "pa_f1": ev_res["point_adjusted"]["f1"],
                "false_alarm_rate_per_hour": ev_res["false_alarm_rate_per_hour"],
                "mean_delay_steps": ev_res["detection_delay_steps"]["mean"],
                "threshold": thr,
                "ms_per_step": round(elapsed_ms, 2),
            }

        # Evaluate 2-of-3 Ensemble Voting (LSTM-AE + TranAD + GDN)
        if all(m in models for m in ENSEMBLE_MEMBERS):
            t0 = time.perf_counter()
            ens_win = reg.required_window("ensemble")
            ens_scores: list[float | None] = []
            for i in range(cal_minutes, len(grid)):
                lo = i - ens_win
                if lo < 0:
                    ens_scores.append(None)
                    continue
                out = reg.score_ensemble(xn[lo : i + 1], member_thresholds=member_thrs)
                ens_scores.append(out.score if out is not None else None)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0 / max(len(ens_scores), 1)
            valid_idx = [i for i, s in enumerate(ens_scores) if s is not None]
            yt = y_test[valid_idx]
            ys = np.array([ens_scores[i] for i in valid_idx], dtype=float)
            yp = ys > 1.0
            ev_res = evaluate(yt, yp, ys, tolerance=ens_win)
            row["ensemble"] = {
                "kind": "deep",
                "display_name": "Ensemble (2-of-3)",
                "pr_auc": ev_res["pr_auc"],
                "roc_auc": ev_res["roc_auc"],
                "f1": ev_res["point"]["f1"],
                "precision": ev_res["point"]["precision"],
                "recall": ev_res["point"]["recall"],
                "pa_f1": ev_res["point_adjusted"]["f1"],
                "false_alarm_rate_per_hour": ev_res["false_alarm_rate_per_hour"],
                "mean_delay_steps": ev_res["detection_delay_steps"]["mean"],
                "threshold": 1.0,
                "ms_per_step": round(elapsed_ms, 2),
            }

        tol = max((reg.get(m).win for m in models), default=15)
        for bl in all_baselines(seed=seed):
            t0 = time.perf_counter()
            bl.fit(xn[:cal_minutes])
            cal_s_bl = bl.score(xn[:cal_minutes])
            thr_info = calculate_threshold(cal_s_bl, pct=pct)
            thr = thr_info["suggested_threshold"] if thr_info else None
            ys = bl.score(xn[cal_minutes:])
            elapsed_ms = (time.perf_counter() - t0) * 1000.0 / max(len(ys), 1)
            yp = ys > thr if thr is not None else np.zeros(len(ys), dtype=bool)
            ev_res = evaluate(y_test, yp, ys, tolerance=tol)
            row[bl.name] = {
                "kind": "baseline",
                "display_name": bl.display_name,
                "pr_auc": ev_res["pr_auc"],
                "roc_auc": ev_res["roc_auc"],
                "f1": ev_res["point"]["f1"],
                "precision": ev_res["point"]["precision"],
                "recall": ev_res["point"]["recall"],
                "pa_f1": ev_res["point_adjusted"]["f1"],
                "false_alarm_rate_per_hour": ev_res["false_alarm_rate_per_hour"],
                "mean_delay_steps": ev_res["detection_delay_steps"]["mean"],
                "threshold": thr,
                "ms_per_step": round(elapsed_ms, 2),
            }

        by_severity[f"{sev:.2f}"] = row

    summary: dict[str, Any] = {
        "generated_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "seed": seed,
        "generator": "realistic",
        "cal_minutes": cal_minutes,
        "test_minutes": test_minutes,
        "n_attacks": n_attacks,
        "attack_duration": duration,
        "calibration_pct": pct,
        "severities": [f"{s:.2f}" for s in sevs],
        "results": by_severity,
    }
    if out_json is not None:
        out_path = Path(out_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description="Run deep vs baseline severity benchmark sweep")
    ap.add_argument("--models-dir", default=str(Path(__file__).resolve().parents[2] / "models"))
    ap.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parents[2] / "artifacts" / "benchmark_summary.json"),
    )
    ap.add_argument("--seed", type=int, default=99)
    args = ap.parse_args()

    res = run_benchmark_sweep(args.models_dir, out_json=args.out, seed=args.seed)
    print(f"Benchmark written to {args.out}")
    for sev, row in res["results"].items():
        line = f"sev={sev}: " + ", ".join(
            f"{k}=PR:{(v['pr_auc'] or 0):.3f}/F1:{(v['f1'] or 0):.3f}" for k, v in row.items()
        )
        print(" ", line)


if __name__ == "__main__":
    main()
