"""Application configuration loaded from environment variables (single source of truth)."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="OT_SIEM_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SCADA OT-SIEM"
    app_version: str = "1.0.0"

    # Storage (SQLite WAL by default; switch to postgresql+psycopg://... via env)
    database_url: str = Field(
        default_factory=lambda: f"sqlite:///{BACKEND_ROOT / 'data' / 'ot_siem.db'}"
    )
    models_dir: Path = Field(default_factory=lambda: BACKEND_ROOT / "models")
    artifacts_dir: Path = Field(default_factory=lambda: BACKEND_ROOT / "artifacts")

    # API Security
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )
    admin_api_key: str = "dev-admin-key-change-me"
    analyst_api_key: str = "dev-analyst-key-change-me"
    rate_limit_per_minute: int = 240

    # Collector & Telemetry
    project_mode: str = "remote"  # 'remote' (RealisticGenerator) | 'lab' (real SNMP/Ping/Syslog)
    active_model: str = "ensemble"
    collection_interval_sec: float = 15.0
    synthetic_interval_sec: float = 1.0
    synthetic_steps_per_tick: int = 2
    syslog_udp_port: int = 5514
    enable_port_scan: bool = False  # Opt-in for OT safety
    retention_days: int = 7

    # Calibration & Alerting
    auto_calibration_min_scores: int = 180
    calibration_percentile: float = 99.5
    hysteresis_window: int = 3
    hysteresis_min_hits: int = 2
    webhook_url: str = ""
    allow_private_webhooks: bool = False


settings = Settings()
