"""UDP Syslog listener wired directly into unified SyslogTelemetry (feeds both UI and ML)."""

from __future__ import annotations

import logging
import re
import socket
import threading
from collections.abc import Callable
from datetime import datetime

from sqlalchemy.orm import Session

from app.repositories.store import save_syslog_event

logger = logging.getLogger(__name__)

SEVERITY_MAP: dict[int, str] = {
    0: "Emergency",
    1: "Alert",
    2: "Critical",
    3: "Error",
    4: "Warning",
    5: "Notice",
    6: "Informational",
    7: "Debug",
}

FACILITY_MAP: dict[int, str] = {
    0: "kern",
    1: "user",
    2: "mail",
    3: "daemon",
    4: "auth",
    5: "syslog",
    10: "authpriv",
    16: "local0",
    17: "local1",
    18: "local2",
    19: "local3",
}


def parse_syslog_packet(data: bytes, source_ip: str) -> dict[str, str]:
    """Parse RFC 3164/5424 PRI header and message payload."""
    text = data.decode("utf-8", errors="replace").strip()
    m = re.match(r"^<(\d+)>(.*)", text)
    if m:
        pri = int(m.group(1))
        facility = FACILITY_MAP.get(pri >> 3, "local0")
        severity = SEVERITY_MAP.get(pri & 7, "Informational")
        msg = m.group(2).strip()
    else:
        facility = "unknown"
        severity = "Informational"
        msg = text
    return {
        "source_ip": source_ip,
        "facility": facility,
        "severity": severity,
        "message": msg,
    }


class SyslogListener:
    """Background UDP syslog receiver writing to the shared SyslogTelemetry table."""

    def __init__(self, session_factory: Callable[[], Session], port: int = 5514) -> None:
        self._session_factory = session_factory
        self._port = port
        self._running = False
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, name="syslog-listener", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread is not None:
            self._thread.join(timeout=2.5)
            self._thread = None

    def _loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(1.0)
        try:
            sock.bind(("0.0.0.0", self._port))
            logger.info("Syslog listener bound on UDP :%s", self._port)
            while self._running:
                try:
                    data, addr = sock.recvfrom(4096)
                except TimeoutError:
                    continue
                except OSError:
                    break
                parsed = parse_syslog_packet(data, addr[0])
                db = self._session_factory()
                try:
                    save_syslog_event(
                        db,
                        timestamp=datetime.utcnow(),
                        source_ip=parsed["source_ip"],
                        facility=parsed["facility"],
                        severity=parsed["severity"],
                        message=parsed["message"],
                    )
                except Exception as exc:
                    logger.warning("Failed to persist syslog event: %s", exc)
                finally:
                    db.close()
        except OSError as exc:
            logger.warning("Syslog listener could not bind UDP :%s (%s)", self._port, exc)
        finally:
            sock.close()
