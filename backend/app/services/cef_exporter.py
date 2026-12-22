"""RFC/ArcSight CEF (Common Event Format) serializer and optional JSON webhook exporter."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.repositories.models import Incident

logger = logging.getLogger(__name__)

_SEVERITY_TO_CEF: dict[str, int] = {
    "LOW": 3,
    "MEDIUM": 5,
    "HIGH": 8,
    "CRITICAL": 10,
}


def _escape_header(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _escape_ext(value: str) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def format_incident_cef(incident: Incident, device_ip: str = "") -> str:
    """Format an Incident as a valid CEF:0 syslog/SIEM message."""
    sev_num = _SEVERITY_TO_CEF.get(incident.severity.upper(), 7)
    sig_id = _escape_header(incident.mitre_id if incident.mitre_id != "N/A" else f"OT-{incident.id or 0}")
    name = _escape_header(incident.attack_type)

    extensions = [
        f"externalId={incident.id or 0}",
        f"act={_escape_ext(incident.status)}",
        f"app={_escape_ext(incident.protocol)}",
        f"dhost={_escape_ext(incident.affected_device_name or 'unknown')}",
        f"dst={_escape_ext(device_ip or '0.0.0.0')}",
        f"cs1={_escape_ext(incident.affected_zone or 'unknown')}",
        "cs1Label=IEC62443Zone",
        f"cs2={_escape_ext(incident.model)}",
        "cs2Label=DetectionModel",
        f"cs3={_escape_ext(incident.mitre_id)}",
        "cs3Label=MitreIcsTechnique",
        f"cfp1={incident.peak_score:.4f}",
        "cfp1Label=PeakAnomalyScore",
        f"cnt={incident.hit_count}",
    ]
    if incident.threshold is not None:
        extensions.append(f"cfp2={incident.threshold:.4f}")
        extensions.append("cfp2Label=CalibratedThreshold")

    header = f"CEF:0|SCADA-OT-SIEM|OT-Anomaly-Engine|1.0|{sig_id}|{name}|{sev_num}|"
    return header + " ".join(extensions)


def dispatch_webhook(url: str, payload: dict[str, Any], timeout: float = 3.0) -> bool:
    """Fire-and-forget JSON webhook export (never raises into the detection loop)."""
    if not url or not url.strip():
        return False
    try:
        resp = httpx.post(url.strip(), json=payload, timeout=timeout)
        resp.raise_for_status()
        return True
    except Exception as exc:
        logger.warning("Webhook delivery failed (%s): %s", url, exc)
        return False
