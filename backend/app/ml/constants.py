"""Shared ML constants — single source of truth across training, inference, and XAI."""

from __future__ import annotations

BIN_FREQ = "1min"

FEATURES_PER_DEVICE: tuple[str, ...] = (
    "snmp_inpkts",
    "snmp_getnexts",
    "snmp_resp_ratio",
    "snmp_setreq",
    "snmp_badcomm",
    "ping_loss",
    "ping_ports",
    "syslog_warn",
)

RATE_FEATURES: frozenset[str] = frozenset(
    {
        "snmp_inpkts",
        "snmp_getnexts",
        "snmp_resp_ratio",
        "ping_loss",
        "ping_ports",
    }
)

ALERT_SYSLOG_SEVERITIES: frozenset[str] = frozenset(
    {"Emergency", "Alert", "Critical", "Error", "Warning"}
)

ALLOWED_MODELS: tuple[str, ...] = ("gdn", "tranad", "lstmae", "anomtrans")
ENSEMBLE_MEMBERS: tuple[str, ...] = ("lstmae", "tranad", "gdn")
SELECTABLE_MODELS: tuple[str, ...] = (*ALLOWED_MODELS, "ensemble")

DEFAULT_DEVICE_IDS: tuple[int, ...] = tuple(range(1, 29))


def build_channel_names(device_ids: tuple[int, ...] | list[int] = DEFAULT_DEVICE_IDS) -> list[str]:
    """Return ordered 224-channel names: d{id}_{feature}."""
    return [f"d{did}_{feat}" for did in device_ids for feat in FEATURES_PER_DEVICE]
