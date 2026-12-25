"""Background telemetry collector running RealisticGenerator (remote) or live SNMP/Ping (lab)."""

from __future__ import annotations

import logging
import random
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.collectors.attack_scenarios import (
    ATTACK_SCENARIOS,
    SCENARIO_BY_TYPE,
    AttackScenario,
    apply_attack_to_sample,
)
from app.collectors.ping_monitor import ping_device, scan_ports
from app.collectors.realistic_feeder import RealisticTelemetryGenerator
from app.collectors.snmp_collector import get_snmp_counters
from app.core.config import settings
from app.core.time import utc_now
from app.repositories.models import Device, SnmpTelemetry
from app.repositories.store import (
    get_config,
    save_ping_result,
    save_snmp_counters,
    save_synthetic_samples,
)
from app.services.detection_service import DetectionService

logger = logging.getLogger(__name__)


class CollectorRunner:
    """Runs telemetry collection + anomaly detection on a background daemon thread."""

    def __init__(
        self,
        session_factory: Callable[[], Session],
        detection_service: DetectionService,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._detection = detection_service
        self._on_event = on_event

        self._lock = threading.Lock()
        self._running = False
        self._thread: threading.Thread | None = None

        self._gen = RealisticTelemetryGenerator(
            device_ids=detection_service.registry.device_ids, seed=42
        )
        self._sim_clock: datetime | None = None
        self._step_counter = 0
        self._next_attack_at = 210
        self._attack_remaining = 0
        self._active_scenario: AttackScenario | None = None
        self._active_targets: set[int] = set(self._gen.device_ids[:5])
        self._attack_severity = 1.0

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, name="telemetry-collector", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def reset_simulation(self) -> None:
        with self._lock:
            self._gen = RealisticTelemetryGenerator(
                device_ids=self._detection.registry.device_ids, seed=random.randint(1, 10000)
            )
            self._sim_clock = None
            self._step_counter = 0
            self._next_attack_at = 210
            self._attack_remaining = 0
            self._active_scenario = None
            self._detection.reset_filters()

    def _next_sim_timestamp(self, db: Session) -> datetime:
        now = utc_now()
        if self._sim_clock is None:
            last_ts = db.scalar(select(func.max(SnmpTelemetry.timestamp)))
            if last_ts is None or last_ts > now:
                # Start synthetic history 48h in the past so fast ticks stay strictly <= wall clock
                self._sim_clock = now - timedelta(hours=48)
            else:
                self._sim_clock = last_ts
        candidate = self._sim_clock + timedelta(minutes=1)
        if candidate > now:
            candidate = now
        self._sim_clock = candidate
        return self._sim_clock

    def trigger_simulated_attack(
        self,
        db: Session,
        attack_type: str,
        severity: float = 1.0,
        duration: int = 2,
    ) -> list[dict[str, Any]]:
        """Immediately inject a realistic attack into the telemetry stream and score each step."""
        scenario = SCENARIO_BY_TYPE.get(attack_type)
        if scenario is None:
            raise ValueError(f"Unsupported attack_type '{attack_type}'")

        outputs: list[dict[str, Any]] = []
        with self._lock:
            # Ensure enough warm-up history exists for the active model
            active_model = get_config(db, "active_model", settings.active_model) or "gdn"
            win = self._detection.registry.required_window(active_model)
            existing_count = db.scalar(select(func.count()).select_from(SnmpTelemetry)) or 0
            needed_warmup = max(0, (win + 2) - (existing_count // max(len(self._gen.device_ids), 1)))
            for _ in range(needed_warmup):
                ts = self._next_sim_timestamp(db)
                save_synthetic_samples(db, self._gen.step(ts, allow_missing=False))

            # Target one complete IEC 62443 station (4 devices: PLC, Switch, HMI, Firewall)
            targets = set(self._gen.device_ids[:4])
            for _ in range(duration):
                ts = self._next_sim_timestamp(db)
                base_samples = self._gen.step(ts, allow_missing=False)
                attacked = [
                    apply_attack_to_sample(s, scenario, severity=severity)
                    if s.device_id in targets
                    else s
                    for s in base_samples
                ]
                save_synthetic_samples(
                    db,
                    attacked,
                    syslog_message=f"{scenario.attack_type}: {scenario.observed_behavior}",
                    syslog_severity="Critical" if scenario.risk_level == "CRITICAL" else "Warning",
                )
                scored = self._detection.score_and_record(
                    db, active_scenario=scenario, is_simulated=True
                )
                if scored is not None:
                    outputs.append(scored)
                    if self._on_event:
                        self._on_event({"type": "score", "data": scored})
        return outputs

    def _run_remote_tick(self, db: Session) -> None:
        cal_mode = get_config(db, "calibration_mode", "1") == "1"

        for _ in range(settings.synthetic_steps_per_tick):
            with self._lock:
                self._step_counter += 1
                ts = self._next_sim_timestamp(db)
                samples = self._gen.step(ts, allow_missing=True)

                scenario_now: AttackScenario | None = None
                if not cal_mode:
                    if self._attack_remaining > 0 and self._active_scenario is not None:
                        scenario_now = self._active_scenario
                        self._attack_remaining -= 1
                        if self._attack_remaining == 0:
                            self._active_scenario = None
                    elif self._step_counter >= self._next_attack_at and random.random() < 0.04:
                        self._active_scenario = random.choice(ATTACK_SCENARIOS)
                        self._attack_severity = random.choice((0.35, 0.65, 1.0))
                        # Pick a random station (4 devices + 1 peer) across all 7 IEC 62443 zones
                        n_devs = len(self._gen.device_ids)
                        start_off = random.randint(0, max(0, n_devs - 5))
                        self._active_targets = set(self._gen.device_ids[start_off : start_off + 5])
                        dur = random.randint(2, 3)
                        self._attack_remaining = dur - 1
                        self._next_attack_at = self._step_counter + dur + random.randint(45, 95)
                        scenario_now = self._active_scenario

                if scenario_now is not None:
                    samples = [
                        apply_attack_to_sample(s, scenario_now, severity=self._attack_severity)
                        if s.device_id in self._active_targets
                        else s
                        for s in samples
                    ]
                    save_synthetic_samples(
                        db,
                        samples,
                        syslog_message=f"{scenario_now.attack_type}: {scenario_now.observed_behavior}",
                        syslog_severity="Warning",
                    )
                else:
                    save_synthetic_samples(db, samples)

            scored = self._detection.score_and_record(db, active_scenario=scenario_now)
            if scored is not None and self._on_event:
                self._on_event({"type": "score", "data": scored})

    def _run_lab_tick(self, db: Session) -> None:
        devices = db.scalars(select(Device).where(Device.is_active.is_(True))).all()
        now = utc_now()
        for dev in devices:
            if not self._running:
                return
            p_res = ping_device(dev.ip_address)
            ports = scan_ports(dev.ip_address) if (settings.enable_port_scan and p_res["is_reachable"]) else []
            save_ping_result(
                db,
                dev.id,
                now,
                bool(p_res["is_reachable"]),
                p_res["latency_ms"],
                int(p_res["packet_loss"]),
                ports,
            )
            if p_res["is_reachable"]:
                counters = get_snmp_counters(dev.ip_address, dev.community, dev.snmp_version)
                if counters:
                    save_snmp_counters(db, dev.id, now, counters)
        scored = self._detection.score_and_record(db)
        if scored is not None and self._on_event:
            self._on_event({"type": "score", "data": scored})

    def _loop(self) -> None:
        while self._running:
            db = self._session_factory()
            try:
                mode = get_config(db, "project_mode", settings.project_mode) or "remote"
                if mode == "remote":
                    self._run_remote_tick(db)
                    wait_sec = settings.synthetic_interval_sec
                else:
                    self._run_lab_tick(db)
                    wait_sec = settings.collection_interval_sec
            except Exception as exc:
                logger.warning("Collector tick failed: %s", exc, exc_info=True)
                wait_sec = 2.0
            finally:
                db.close()

            waited = 0.0
            while waited < wait_sec and self._running:
                time.sleep(0.25)
                waited += 0.25
