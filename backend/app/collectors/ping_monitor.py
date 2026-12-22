"""Cross-platform ICMP ping monitor (macOS/Linux/Windows) and opt-in OT port scanner."""

from __future__ import annotations

import re
import socket
import subprocess
import sys
from typing import Any

OT_PORTS: tuple[tuple[int, str], ...] = (
    (80, "HTTP"),
    (443, "HTTPS"),
    (502, "Modbus TCP"),
    (102, "S7comm"),
    (161, "SNMP"),
    (22, "SSH"),
    (4840, "OPC UA"),
    (20000, "DNP3"),
)


def build_ping_command(ip: str, count: int = 1, timeout_sec: int = 2, platform: str | None = None) -> list[str]:
    """Build OS-appropriate ping command arguments."""
    plat = platform or sys.platform
    if plat == "win32":
        return ["ping", "-n", str(count), "-w", str(timeout_sec * 1000), ip]
    if plat == "darwin":
        # macOS ping uses -W in milliseconds
        return ["ping", "-c", str(count), "-W", str(timeout_sec * 1000), ip]
    # Linux iputils ping uses -W in seconds
    return ["ping", "-c", str(count), "-W", str(timeout_sec), ip]


def parse_ping_output(stdout: str, returncode: int) -> dict[str, Any]:
    """Parse ping stdout from Windows, macOS, or Linux into a uniform dictionary."""
    is_reachable = returncode == 0
    latency_ms: float | None = None

    if is_reachable:
        # Windows: Average = 12ms / Ortalama = 12ms
        m = re.search(r"(?:Average|Ortalama)\s*=\s*(\d+(?:\.\d+)?)\s*ms", stdout, re.IGNORECASE)
        if m:
            latency_ms = float(m.group(1))
        else:
            # Unix/macOS/Windows single packet: time=1.23 ms or time<1ms
            m = re.search(r"time[<=]\s*(\d+(?:\.\d+)?)\s*ms", stdout, re.IGNORECASE)
            latency_ms = float(m.group(1)) if m else 0.5

    loss_m = re.search(r"(\d+(?:\.\d+)?)%\s*(?:packet\s+)?(?:loss|kayıp)", stdout, re.IGNORECASE)
    if loss_m:
        packet_loss = int(round(float(loss_m.group(1))))
    else:
        packet_loss = 0 if is_reachable else 100

    return {
        "is_reachable": is_reachable,
        "latency_ms": latency_ms,
        "packet_loss": packet_loss,
    }


def ping_device(ip: str, count: int = 1, timeout_sec: int = 2) -> dict[str, Any]:
    """Ping a single host safely across platforms."""
    cmd = build_ping_command(ip, count=count, timeout_sec=timeout_sec)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 3, check=False)
        return parse_ping_output(res.stdout, res.returncode)
    except Exception:
        return {"is_reachable": False, "latency_ms": None, "packet_loss": 100}


def scan_ports(
    ip: str,
    ports: tuple[tuple[int, str], ...] = OT_PORTS,
    timeout: float = 0.4,
) -> list[dict[str, Any]]:
    """Opt-in TCP port scan (disabled by default in lab mode to protect legacy PLCs)."""
    open_ports: list[dict[str, Any]] = []
    for port_num, service in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port_num)) == 0:
                open_ports.append({"port": port_num, "service": service})
        except OSError:
            pass
        finally:
            sock.close()
    return open_ports
