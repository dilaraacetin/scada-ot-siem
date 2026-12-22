"""Realistic OT/SCADA normal traffic generator (DB-agnostic, shared by training & live remote mode).

Produces four statistical properties observed in real SCADA telemetry:
  1. Temporal continuity via AR(1) (target lag-1 autocorrelation ~0.8).
  2. Diurnal shift periodicity (24h + 12h harmonics).
  3. Inter-device correlation (shared station factor + plant-wide factor) for GDN.
  4. Non-zero rare baseline activity (SetRequest, BadCommunity, packet loss, routine syslog).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

import numpy as np

from app.ml.constants import DEFAULT_DEVICE_IDS, FEATURES_PER_DEVICE

# Base packets per minute by device role index: PLC, Switch, HMI, Firewall
BASE_PKTS: tuple[int, ...] = (52, 129, 70, 304)

PROFILES: tuple[dict[str, float | str], ...] = (
    {"name": "plc", "noise": 0.06, "setreq_p": 0.010, "badcomm_p": 0.002, "loss_p": 0.020, "syslog_p": 0.015},
    {"name": "switch", "noise": 0.09, "setreq_p": 0.020, "badcomm_p": 0.004, "loss_p": 0.015, "syslog_p": 0.030},
    {"name": "hmi", "noise": 0.12, "setreq_p": 0.015, "badcomm_p": 0.003, "loss_p": 0.025, "syslog_p": 0.025},
    {"name": "firewall", "noise": 0.07, "setreq_p": 0.030, "badcomm_p": 0.008, "loss_p": 0.010, "syslog_p": 0.040},
)

AR_PHI = 0.85
STATION_SIZE = 4
STATION_WEIGHT = 0.45
GLOBAL_WEIGHT = 0.25
MISSING_P = 0.004


@dataclass(frozen=True)
class DeviceTickSample:
    """One minute of raw telemetry for a single device."""

    device_id: int
    timestamp: datetime
    snmp_inpkts: int
    snmp_getnexts: int
    snmp_resp: int
    snmp_setreq: int
    snmp_badcomm: int
    ping_loss: int
    latency_ms: float
    open_ports: list[dict[str, int | str]]
    syslog_warn_count: int
    device_role: str

    def feature_vector(self) -> tuple[float, ...]:
        """Return the 8-element feature tuple matching ``FEATURES_PER_DEVICE``."""
        resp_ratio = (self.snmp_resp / self.snmp_inpkts) if self.snmp_inpkts > 0 else 1.0
        return (
            float(self.snmp_inpkts),
            float(self.snmp_getnexts),
            float(resp_ratio),
            float(self.snmp_setreq),
            float(self.snmp_badcomm),
            float(self.ping_loss),
            float(len(self.open_ports)),
            float(self.syslog_warn_count),
        )


class RealisticTelemetryGenerator:
    """Stateful realistic OT normal traffic generator."""

    def __init__(
        self,
        device_ids: tuple[int, ...] | list[int] = DEFAULT_DEVICE_IDS,
        seed: int = 42,
    ) -> None:
        self.device_ids = list(device_ids)
        self.rng = np.random.RandomState(seed)
        self.dev_state: dict[int, float] = {d: 0.0 for d in self.device_ids}
        self.station_state: dict[int, float] = {}
        self.global_state: float = 0.0
        for d in self.device_ids:
            self.station_state.setdefault(self._station_of(d), 0.0)

    @staticmethod
    def _station_of(did: int) -> int:
        return (did - 1) // STATION_SIZE

    @staticmethod
    def _profile_of(did: int) -> dict[str, float | str]:
        return PROFILES[(did - 1) % 4]

    @staticmethod
    def _base_of(did: int) -> int:
        return BASE_PKTS[(did - 1) % 4]

    def _ar_step(self, prev: float, sigma: float = 1.0) -> float:
        eps = float(self.rng.normal(0.0, sigma * np.sqrt(1.0 - AR_PHI**2)))
        return AR_PHI * prev + eps

    @staticmethod
    def _diurnal(ts: datetime) -> float:
        hour = ts.hour + ts.minute / 60.0
        base = float(np.sin((hour - 6.0) / 24.0 * 2.0 * np.pi))
        second = 0.25 * float(np.sin((hour - 6.0) / 12.0 * 2.0 * np.pi))
        return 1.0 + 0.18 * base + 0.05 * second

    def step(self, ts: datetime, allow_missing: bool = True) -> list[DeviceTickSample]:
        """Generate one minute of normal telemetry across all devices."""
        self.global_state = self._ar_step(self.global_state)
        for st_id in self.station_state:
            self.station_state[st_id] = self._ar_step(self.station_state[st_id])

        diurnal = self._diurnal(ts)
        samples: list[DeviceTickSample] = []

        for did in self.device_ids:
            prof = self._profile_of(did)
            base = self._base_of(did)
            self.dev_state[did] = self._ar_step(self.dev_state[did])

            if allow_missing and self.rng.rand() < MISSING_P:
                continue

            signal = (
                (1.0 - STATION_WEIGHT - GLOBAL_WEIGHT) * self.dev_state[did]
                + STATION_WEIGHT * self.station_state[self._station_of(did)]
                + GLOBAL_WEIGHT * self.global_state
            )
            level = base * diurnal * (1.0 + float(prof["noise"]) * signal)
            inpkts = max(1, int(round(level)))

            gx_ratio = float(np.clip(0.918 + 0.02 * self.rng.randn(), 0.80, 0.99))
            getnexts = max(0, int(round(inpkts * gx_ratio)))

            setreq = int(self.rng.randint(1, 4)) if self.rng.rand() < float(prof["setreq_p"]) * diurnal else 0
            badcomm = int(self.rng.randint(1, 3)) if self.rng.rand() < float(prof["badcomm_p"]) else 0

            resp = inpkts - int(self.rng.binomial(max(inpkts, 1), 0.004))
            resp = max(1, min(resp, inpkts))

            loss = int(self.rng.randint(1, 4)) if self.rng.rand() < float(prof["loss_p"]) else 0
            latency = round(float(np.clip(3.5 * diurnal + 0.8 * self.rng.randn(), 0.4, 40.0)), 1)

            if self.rng.rand() < 0.01:
                ports: list[dict[str, int | str]] = [
                    {"port": 443, "service": "HTTPS"},
                    {"port": 80, "service": "HTTP"},
                ]
            else:
                ports = [{"port": 443, "service": "HTTPS"}]

            syslog_warn = 1 if self.rng.rand() < float(prof["syslog_p"]) * diurnal else 0

            samples.append(
                DeviceTickSample(
                    device_id=did,
                    timestamp=ts,
                    snmp_inpkts=inpkts,
                    snmp_getnexts=getnexts,
                    snmp_resp=resp,
                    snmp_setreq=setreq,
                    snmp_badcomm=badcomm,
                    ping_loss=loss,
                    latency_ms=latency,
                    open_ports=ports,
                    syslog_warn_count=syslog_warn,
                    device_role=str(prof["name"]),
                )
            )
        return samples

    def generate_matrix(
        self,
        minutes: int,
        start: datetime | None = None,
    ) -> tuple[list[datetime], np.ndarray]:
        """Generate an in-memory raw [minutes, N*8] float32 matrix with forward-fill for poll drops."""
        n_feat = len(FEATURES_PER_DEVICE)
        n_devs = len(self.device_ids)
        id_to_slot = {did: idx for idx, did in enumerate(self.device_ids)}
        t0 = start or datetime(2025, 1, 1, 0, 0, 0)

        grid: list[datetime] = []
        mat = np.zeros((minutes, n_devs * n_feat), dtype=np.float32)
        last_seen: dict[int, tuple[float, ...]] = {}

        for t in range(minutes):
            ts = t0 + timedelta(minutes=t)
            grid.append(ts)
            samples = self.step(ts, allow_missing=True)
            seen_now: set[int] = set()
            for s in samples:
                slot = id_to_slot[s.device_id]
                vec = s.feature_vector()
                mat[t, slot * n_feat : (slot + 1) * n_feat] = vec
                last_seen[s.device_id] = vec
                seen_now.add(s.device_id)
            # Forward-fill rate features on missed polls, zero event counts (matching inference grid)
            for did, slot in id_to_slot.items():
                if did in seen_now:
                    continue
                prev = last_seen.get(did)
                if prev is not None:
                    # Indices 0,1,2,5,6 are rate features; 3,4,7 are event counters
                    filled = (prev[0], prev[1], prev[2], 0.0, 0.0, prev[5], prev[6], 0.0)
                else:
                    base = float(self._base_of(did))
                    filled = (base, round(base * 0.918), 1.0, 0.0, 0.0, 0.0, 1.0, 0.0)
                mat[t, slot * n_feat : (slot + 1) * n_feat] = filled

        return grid, mat
