"""RFC/ArcSight CEF (Common Event Format) serializer and optional JSON webhook exporter."""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
from typing import Any
from urllib.parse import urlparse

import httpx

from app.repositories.models import Incident

logger = logging.getLogger(__name__)

_SEVERITY_TO_CEF: dict[str, int] = {
    "LOW": 3,
    "MEDIUM": 5,
    "HIGH": 8,
    "CRITICAL": 10,
}

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset({"localhost", "metadata.google.internal"})


def validate_webhook_url(url: str, *, allow_private: bool = False) -> tuple[bool, str]:
    """Validate webhook URL scheme and guard against SSRF to loopback/metadata/private networks."""
    cleaned = (url or "").strip()
    if not cleaned:
        return False, "Empty webhook URL"
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "Webhook URL must use http or https with a valid host"

    host = parsed.hostname.lower()
    if not allow_private:
        if host in _BLOCKED_HOSTNAMES or host.endswith(".local"):
            return False, f"Blocked internal webhook host '{host}'"
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False, f"Blocked non-public webhook IP '{host}'"
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
                for info in infos:
                    ip_str = info[4][0]
                    ip = ipaddress.ip_address(ip_str)
                    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                        return False, f"Webhook host '{host}' resolved to non-public IP '{ip_str}'"
            except OSError:
                # DNS unavailable in offline/sandbox environments; let HTTP client fail cleanly
                pass
    return True, cleaned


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


def dispatch_webhook(
    url: str,
    payload: dict[str, Any],
    timeout: float = 3.0,
    *,
    allow_private: bool = False,
) -> bool:
    """Validate and send JSON webhook export (never raises into the detection loop)."""
    ok, target_or_reason = validate_webhook_url(url, allow_private=allow_private)
    if not ok:
        if url and url.strip():
            logger.warning("Webhook blocked (%s): %s", url, target_or_reason)
        return False
    try:
        resp = httpx.post(target_or_reason, json=payload, timeout=timeout)
        resp.raise_for_status()
        return True
    except Exception as exc:
        logger.warning("Webhook delivery failed (%s): %s", target_or_reason, exc)
        return False


def dispatch_webhook_async(
    url: str,
    payload: dict[str, Any],
    timeout: float = 3.0,
    *,
    allow_private: bool = False,
) -> bool:
    """Validate and dispatch webhook on a background daemon thread so detection is never blocked."""
    ok, target_or_reason = validate_webhook_url(url, allow_private=allow_private)
    if not ok:
        if url and url.strip():
            logger.warning("Webhook blocked (%s): %s", url, target_or_reason)
        return False
    thread = threading.Thread(
        target=dispatch_webhook,
        args=(target_or_reason, dict(payload), timeout),
        kwargs={"allow_private": True},
        name="webhook-dispatch",
        daemon=True,
    )
    thread.start()
    return True
