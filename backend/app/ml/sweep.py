"""Multi-seed severity sweep with 95% CIs, VUS-PR, Random Control, Ensemble Ablation, and Benign FP test."""

from __future__ import annotations

import argparse
import json
import math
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
from app.core.time import utc_now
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


def _score_series(reg: ModelRegistry, model: str, xn: np.ndarray, start: int, end: int) -> np.ndarray:
    win = reg.get(model).win
    scores = np.full(end - start, np.nan, dtype=float)
    for idx, i in enumerate(range(start, end)):
        lo = i - win
        if lo < 0:
            continue
        out = reg.score_and_explain(model, xn[lo : i + 1])
        if out is not None:
            scores[idx] = out.score
    return scores


def _mean_ci95(values: list[float | None]) -> tuple[float | None, float | None]:
    clean = [float(v) for v in values if v is not None and not math.isnan(float(v))]
    if not clean:
        return None, None
    mean = float(np.mean(clean))
    if len(clean) < 2:
        return round(mean, 4), 0.0
    std = float(np.std(clean, ddof=1))
    ci95 = 1.96 * std / math.sqrt(len(clean))
    return round(mean, 4), round(ci95, 4)


def _aggregate_runs(runs: list[dict[str, Any]], *, kind: str, display_name: str | None = None) -> dict[str, Any]:
    metrics = (
        "vus_pr",
        "pr_auc",
        "roc_auc",
        "f1",
        "precision",
        "recall",
        "event_recall",
        "pa_f1",
        "false_alarm_rate_per_hour",
        "mean_delay_steps",
    )
    agg: dict[str, Any] = {"kind": kind}
    if display_name:
        agg["display_name"] = display_name
    for k in metrics:
        m, ci = _mean_ci95([r.get(k) for r in runs])
        agg[k] = m
        agg[f"{k}_ci95"] = ci
    ms_mean, _ = _mean_ci95([r.get("ms_per_step") for r in runs])
    agg["ms_per_step"] = round(ms_mean or 0.0, 2)
    return agg


def _pack_eval(ev: dict[str, Any], ms_per_step: float) -> dict[str, Any]:
    return {
        "vus_pr": ev["vus_pr"],
        "pr_auc": ev["pr_auc"],
        "roc_auc": ev["roc_auc"],
        "f1": ev["point"]["f1"],
        "precision": ev["point"]["precision"],
        "recall": ev["point"]["recall"],
        "event_recall": ev["event_recall"],
        "pa_f1": ev["point_adjusted"]["f1"],
        "false_alarm_rate_per_hour": ev["false_alarm_rate_per_hour"],
        "mean_delay_steps": ev["detection_delay_steps"]["mean"],
        "ms_per_step": ms_per_step,
    }


def _combine_ensemble_scores(
    member_scores: dict[str, np.ndarray],
    member_thrs: dict[str, float | None],
    members: tuple[str, ...],
) -> np.ndarray:
    """Compute normalized consensus score across chosen members without duplicate forward passes."""
    ratios = []
    for m in members:
        thr = member_thrs.get(m)
        scale = float(thr) if (thr is not None and thr > 0) else 1.0
        ratios.append(member_scores[m] / scale)
    stacked = np.vstack(ratios)  # [M, T]
    if len(members) == 3:
        # Exact 2-of-3 consensus: median > 1.0 iff >= 2 members exceed threshold (plus 2.5x severe override)
        med = np.median(stacked, axis=0)
        severe = np.max(stacked, axis=0) >= 2.5
        return np.where(severe, np.maximum(med, np.max(stacked, axis=0) / 2.5), med)
    # 2-member ablation: require both to agree (min > 1.0) or severe 2.5x override
    lo = np.min(stacked, axis=0)
    hi = np.max(stacked, axis=0)
    return np.where(hi >= 2.5, np.maximum(lo, hi / 2.5), lo)


def _inject_benign_operational_events(x_base: np.ndarray, cal_minutes: int, seed: int) -> np.ndarray:
    """Inject harmless OT operational events (routine poll refresh, single switch flap, minor latency jitter)."""
    rng = np.random.default_rng(seed + 777)
    x = x_base.copy()
    n_total = len(x)
    # Inject 6 harmless 1-minute single-device maintenance/reboot blips in the test window
    for offset in range(6):
        idx = cal_minutes + 40 + offset * 85
        if idx >= n_total:
            break
        dev_slot = int(rng.integers(0, len(DEFAULT_DEVICE_IDS)))
        base = dev_slot * 8
        if offset % 3 == 0:
            # Brief SNMP MIB refresh on 1 device
            x[idx, base + 0] *= 1.8
            x[idx, base + 1] *= 2.0
        elif offset % 3 == 1:
            # Single-step minor packet loss blip (e.g. cable/switch STP reconvergence)
            x[idx, base + 5] = max(x[idx, base + 5], 12.0)
        else:
            # Single routine warning syslog notice during operator login
            x[idx, base + 7] += 1.0
    return x


def run_benchmark_sweep(
    models_dir: str | Path,
    out_json: str | Path | None = None,
    severities: list[float] | None = None,
    cal_minutes: int = 300,
    test_minutes: int = 600,
    n_attacks: int = 10,
    duration: int = 3,
    pct: float = 99.5,
    seed: int = 101,
    n_seeds: int = 10,
) -> dict[str, Any]:
    """Run multi-seed benchmark sweep with 95% CIs, VUS-PR, Random Control, Ablation, and Benign FP test."""
    sevs = severities or [0.05, 0.15, 0.35, 0.65, 1.0]
    seeds = [seed + i for i in range(max(1, int(n_seeds)))]
    reg = ModelRegistry(models_dir)
    models = [m for m in ALLOWED_MODELS if m in reg.available_models()]
    has_ensemble = all(m in models for m in ENSEMBLE_MEMBERS)

    # Collect per-seed results
    raw_by_sev: dict[str, dict[str, list[dict[str, Any]]]] = {f"{s:.2f}": {} for s in sevs}
    ablation_runs: dict[str, list[dict[str, Any]]] = {
        "full_3": [],
        "no_gdn": [],
        "no_tranad": [],
        "no_lstmae": [],
    }
    benign_fp_runs: dict[str, list[dict[str, float]]] = {}

    schedule = build_attack_schedule(test_minutes, cal_minutes, n_attacks=n_attacks, duration=duration)
    tol = max((reg.get(m).win for m in models), default=15)

    for s_idx, cur_seed in enumerate(seeds):
        gen = RealisticTelemetryGenerator(device_ids=DEFAULT_DEVICE_IDS, seed=cur_seed)
        grid, x_base = gen.generate_matrix(
            minutes=cal_minutes + test_minutes,
            start=datetime(2025, 2, 1 + (s_idx % 20), 0, 0, 0),
        )
        xn_base = reg.preprocessor.transform_matrix(x_base)

        # Calibrate every deep model ONCE per seed on clean calibration window (0..cal_minutes)
        member_thrs: dict[str, float | None] = {}
        for m in models:
            cal_s = _score_series(reg, m, xn_base, 0, cal_minutes)
            cal_clean = cal_s[~np.isnan(cal_s)].tolist()
            thr_info = calculate_threshold(cal_clean, pct=pct)
            member_thrs[m] = thr_info["suggested_threshold"] if thr_info else None

        # Fit baselines ONCE per seed on clean calibration window
        bl_fitted = []
        for bl in all_baselines(seed=cur_seed):
            bl.fit(xn_base[:cal_minutes])
            cal_s_bl = bl.score(xn_base[:cal_minutes])
            thr_info = calculate_threshold(cal_s_bl, pct=pct)
            bl_thr = thr_info["suggested_threshold"] if thr_info else None
            bl_fitted.append((bl, bl_thr))

        # 1) Severity sweep
        for sev in sevs:
            sev_key = f"{sev:.2f}"
            atk_rng = np.random.default_rng(cur_seed * 31 + int(sev * 100))
            x_raw, y_full = inject_attacks_on_matrix(
                x_base, grid, list(DEFAULT_DEVICE_IDS), schedule, severity=sev, rng=atk_rng
            )
            xn = reg.preprocessor.transform_matrix(x_raw)
            y_test = y_full[cal_minutes:]

            member_test_scores: dict[str, np.ndarray] = {}
            member_ms: dict[str, float] = {}

            for m in models:
                t0 = time.perf_counter()
                ts = _score_series(reg, m, xn, cal_minutes, len(grid))
                ms = (time.perf_counter() - t0) * 1000.0 / max(len(ts), 1)
                member_test_scores[m] = ts
                member_ms[m] = ms

                valid = ~np.isnan(ts)
                yt = y_test[valid]
                ys = ts[valid]
                thr = member_thrs[m]
                yp = ys > thr if thr is not None else np.zeros(len(ys), dtype=bool)
                ev = evaluate(yt, yp, ys, tolerance=reg.get(m).win)
                raw_by_sev[sev_key].setdefault(m, []).append(_pack_eval(ev, ms))

            if has_ensemble:
                ens_ms = sum(member_ms[m] for m in ENSEMBLE_MEMBERS)
                ens_s = _combine_ensemble_scores(member_test_scores, member_thrs, ENSEMBLE_MEMBERS)
                valid = ~np.isnan(ens_s)
                ev = evaluate(y_test[valid], ens_s[valid] > 1.0, ens_s[valid], tolerance=reg.required_window("ensemble"))
                raw_by_sev[sev_key].setdefault("ensemble", []).append(_pack_eval(ev, ens_ms))

                # Ablation study at full severity (1.00)
                if math.isclose(sev, sevs[-1]):
                    ablation_runs["full_3"].append(_pack_eval(ev, ens_ms))
                    for ab_key, subset in (
                        ("no_gdn", ("lstmae", "tranad")),
                        ("no_tranad", ("lstmae", "gdn")),
                        ("no_lstmae", ("tranad", "gdn")),
                    ):
                        ab_s = _combine_ensemble_scores(member_test_scores, member_thrs, subset)
                        ab_valid = ~np.isnan(ab_s)
                        ab_ev = evaluate(y_test[ab_valid], ab_s[ab_valid] > 1.0, ab_s[ab_valid], tolerance=tol)
                        ablation_runs[ab_key].append(_pack_eval(ab_ev, sum(member_ms[m] for m in subset)))

            for bl, bl_thr in bl_fitted:
                t0 = time.perf_counter()
                ys = bl.score(xn[cal_minutes:])
                ms = (time.perf_counter() - t0) * 1000.0 / max(len(ys), 1)
                yp = ys > bl_thr if bl_thr is not None else np.zeros(len(ys), dtype=bool)
                ev = evaluate(y_test, yp, ys, tolerance=tol)
                raw_by_sev[sev_key].setdefault(bl.name, []).append(_pack_eval(ev, ms))

            # Random score control baseline (validates no Point-Adjustment metric inflation)
            rng_ctl = np.random.default_rng(cur_seed * 13 + int(sev * 100))
            rand_s = rng_ctl.random(len(y_test))
            rand_p = rand_s > 0.995
            rand_ev = evaluate(y_test, rand_p, rand_s, tolerance=tol)
            raw_by_sev[sev_key].setdefault("random", []).append(_pack_eval(rand_ev, 0.01))

        # 2) Benign Operational Fault False-Positive Stress Test (zero attacks, 6 harmless blips)
        x_benign = _inject_benign_operational_events(x_base, cal_minutes, cur_seed)
        xn_benign = reg.preprocessor.transform_matrix(x_benign)
        benign_member_scores: dict[str, np.ndarray] = {}
        for m in models:
            ts = _score_series(reg, m, xn_benign, cal_minutes, len(grid))
            benign_member_scores[m] = ts
            valid = ~np.isnan(ts)
            thr = member_thrs[m]
            fp_cnt = int(np.sum(ts[valid] > thr)) if thr is not None else 0
            fp_per_hr = fp_cnt / max(len(ts[valid]) / 60.0, 1e-6)
            benign_fp_runs.setdefault(m, []).append({"fp_count": float(fp_cnt), "fp_per_hour": fp_per_hr})
        if has_ensemble:
            ens_b = _combine_ensemble_scores(benign_member_scores, member_thrs, ENSEMBLE_MEMBERS)
            valid = ~np.isnan(ens_b)
            fp_cnt = int(np.sum(ens_b[valid] > 1.0))
            fp_per_hr = fp_cnt / max(len(ens_b[valid]) / 60.0, 1e-6)
            benign_fp_runs.setdefault("ensemble", []).append({"fp_count": float(fp_cnt), "fp_per_hour": fp_per_hr})

    # Aggregate multi-seed results with 95% CIs
    bl_names = {bl.name: bl.display_name for bl in all_baselines(seed=seed)}
    display_map = {
        "ensemble": ("deep", "Ensemble (2-of-3)"),
        "lstmae": ("deep", "LSTM-AE"),
        "tranad": ("deep", "TranAD"),
        "anomtrans": ("deep", "Anomaly Transformer"),
        "gdn": ("deep", "GDN"),
        "random": ("baseline", "Random Control"),
        **{k: ("baseline", v) for k, v in bl_names.items()},
    }

    by_severity: dict[str, dict[str, Any]] = {}
    for sev_key, method_runs in raw_by_sev.items():
        row: dict[str, Any] = {}
        order = [k for k in ("ensemble", "lstmae", "anomtrans", "tranad", "gdn", "isoforest", "pca", "mad", "random") if k in method_runs]
        for k in order:
            kind, dname = display_map.get(k, ("deep", k.upper()))
            row[k] = _aggregate_runs(method_runs[k], kind=kind, display_name=dname)
        by_severity[sev_key] = row

    ablation_summary: dict[str, Any] = {}
    ab_labels = {
        "full_3": "Full Ensemble (LSTM-AE + TranAD + GDN · 2-of-3)",
        "no_gdn": "Without GDN (LSTM-AE + TranAD)",
        "no_tranad": "Without TranAD (LSTM-AE + GDN)",
        "no_lstmae": "Without LSTM-AE (TranAD + GDN)",
    }
    for k, runs in ablation_runs.items():
        if runs:
            ablation_summary[k] = _aggregate_runs(runs, kind="deep", display_name=ab_labels[k])

    benign_summary: dict[str, Any] = {}
    for k in ("ensemble", "lstmae", "tranad", "anomtrans", "gdn"):
        if k in benign_fp_runs:
            fp_m, fp_ci = _mean_ci95([r["fp_count"] for r in benign_fp_runs[k]])
            hr_m, hr_ci = _mean_ci95([r["fp_per_hour"] for r in benign_fp_runs[k]])
            _, dname = display_map.get(k, ("deep", k.upper()))
            benign_summary[k] = {
                "display_name": dname,
                "mean_fp_count": fp_m,
                "fp_count_ci95": fp_ci,
                "mean_fp_per_hour": hr_m,
                "fp_per_hour_ci95": hr_ci,
            }

    summary: dict[str, Any] = {
        "generated_at": utc_now().isoformat(timespec="seconds") + "Z",
        "seed": seed,
        "seeds": seeds,
        "n_seeds": len(seeds),
        "total_attack_windows_evaluated": len(seeds) * n_attacks * duration,
        "generator": "realistic",
        "cal_minutes": cal_minutes,
        "test_minutes": test_minutes,
        "n_attacks": n_attacks,
        "attack_duration": duration,
        "calibration_pct": pct,
        "severities": [f"{s:.2f}" for s in sevs],
        "results": by_severity,
        "ablation": ablation_summary,
        "benign_fp_test": benign_summary,
    }
    if out_json is not None:
        out_path = Path(out_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description="Run multi-seed deep vs baseline severity benchmark sweep")
    ap.add_argument("--models-dir", default=str(Path(__file__).resolve().parents[2] / "models"))
    ap.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parents[2] / "artifacts" / "benchmark_summary.json"),
    )
    ap.add_argument("--seed", type=int, default=101)
    ap.add_argument("--n-seeds", type=int, default=10)
    args = ap.parse_args()

    res = run_benchmark_sweep(args.models_dir, out_json=args.out, seed=args.seed, n_seeds=args.n_seeds)
    print(
        f"Benchmark ({res['n_seeds']} seeds, {res['total_attack_windows_evaluated']} attack windows) "
        f"written to {args.out}"
    )
    for sev, row in res["results"].items():
        line = f"sev={sev}: " + ", ".join(
            f"{k}=VUS:{(v['vus_pr'] or 0):.3f}/PR:{(v['pr_auc'] or 0):.3f}/F1:{(v['f1'] or 0):.3f}"
            for k, v in row.items()
        )
        print(" ", line)
    if res.get("ablation"):
        print("Ablation (sev=1.00):")
        for k, v in res["ablation"].items():
            print(
                f"  {k}: VUS-PR={v['vus_pr']:.3f}±{v['vus_pr_ci95']:.3f} "
                f"PR-AUC={v['pr_auc']:.3f}±{v['pr_auc_ci95']:.3f} "
                f"F1={v['f1']:.3f}±{v['f1_ci95']:.3f} "
                f"FA/hr={v['false_alarm_rate_per_hour']:.2f}"
            )
    if res.get("benign_fp_test"):
        print("Benign Operational Fault FP Test (10 seeds, 6 harmless blips/seed):")
        for k, v in res["benign_fp_test"].items():
            print(f"  {k}: FP={v['mean_fp_count']:.2f}±{v['fp_count_ci95']:.2f} ({v['mean_fp_per_hour']:.2f} FA/hr)")


if __name__ == "__main__":
    main()
