"""OT Firmware inventory defaults and Siemens ProductCERT / OT Firewall CVE advisory catalog."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class OtAdvisory:
    cve_id: str
    advisory_id: str
    vendor: str
    product_match: str  # substring matched against device name
    affected_below: tuple[int, int, int]
    fixed_in: str
    cvss: float
    severity: str  # CRITICAL | HIGH | MEDIUM
    title: str
    summary: str


OT_ADVISORIES: tuple[OtAdvisory, ...] = (
    OtAdvisory(
        cve_id="CVE-2022-38465",
        advisory_id="SSA-568427",
        vendor="Siemens",
        product_match="SIMATIC S7-1200",
        affected_below=(4, 5, 2),
        fixed_in="v4.6.1",
        cvss=9.3,
        severity="CRITICAL",
        title="SIMATIC S7-1200 Global Private Key Extraction",
        summary="Hardcoded private key exposure enables impersonation of protected PLC engineering communication.",
    ),
    OtAdvisory(
        cve_id="CVE-2023-28489",
        advisory_id="SSA-804943",
        vendor="Siemens",
        product_match="SIMATIC S7-1200",
        affected_below=(4, 6, 0),
        fixed_in="v4.6.1",
        cvss=7.5,
        severity="HIGH",
        title="SIMATIC S7-1200 Crafted Packet Denial of Service",
        summary="Malformed PROFINET/SNMP frames can trigger an unscheduled PLC defect state requiring manual recovery.",
    ),
    OtAdvisory(
        cve_id="CVE-2023-39150",
        advisory_id="SSA-421036",
        vendor="Siemens",
        product_match="SCALANCE XB208",
        affected_below=(4, 4, 0),
        fixed_in="v4.4.1",
        cvss=7.5,
        severity="HIGH",
        title="SCALANCE X-200 SNMP/Web Management Stack DoS",
        summary="Unauthenticated SNMP/HTTP flood can exhaust management plane memory on industrial Ethernet switches.",
    ),
    OtAdvisory(
        cve_id="CVE-2022-46354",
        advisory_id="SSA-729140",
        vendor="Siemens",
        product_match="KTP700",
        affected_below=(17, 0, 0),
        fixed_in="v17.0.5",
        cvss=8.1,
        severity="HIGH",
        title="SIMATIC HMI Basic Panel Session Credential Exposure",
        summary="Weak session validation on legacy WinCC Runtime panels allows unauthorized operator screen control.",
    ),
    OtAdvisory(
        cve_id="CVE-2022-46354",
        advisory_id="SSA-729140",
        vendor="Siemens",
        product_match="TP700",
        affected_below=(17, 0, 0),
        fixed_in="v17.0.5",
        cvss=8.1,
        severity="HIGH",
        title="SIMATIC HMI Comfort Panel Session Credential Exposure",
        summary="Weak session validation on legacy WinCC Runtime panels allows unauthorized operator screen control.",
    ),
    OtAdvisory(
        cve_id="CVE-2023-27997",
        advisory_id="FG-IR-23-097",
        vendor="OT-Sec",
        product_match="OT Firewall",
        affected_below=(7, 4, 0),
        fixed_in="v7.4.3",
        cvss=9.8,
        severity="CRITICAL",
        title="OT Perimeter Firewall Pre-Auth Remote Code Execution",
        summary="Heap buffer overflow in remote management/VPN interface allows unauthenticated conduit bypass.",
    ),
)


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse ``v4.4.1`` or ``16.0.0`` into ``(4, 4, 1)``."""
    clean = (version or "").strip().lstrip("vV")
    parts = clean.split(".")
    nums: list[int] = []
    for p in parts[:3]:
        digits = "".join(ch for ch in p if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def default_vendor_and_firmware(device_id: int, device_type: str, zone: str) -> tuple[str, str]:
    """Deterministic realistic firmware baseline (mix of patched and unpatched stations)."""
    dtype = device_type.lower()
    unpatched_zones = {
        "Zone-L1-Wastewater-Pump2",
        "Zone-L2-Wastewater-Plant",
        "Zone-L1-Potable-Pump1",
    }
    needs_patch = zone in unpatched_zones or device_id in {1, 8}

    if dtype == "plc":
        return ("Siemens", "v4.4.1" if needs_patch else "v4.6.1")
    if dtype == "switch":
        return ("Siemens", "v4.3.0" if needs_patch else "v4.4.1")
    if dtype == "hmi":
        return ("Siemens", "v16.0.0" if needs_patch else "v17.0.5")
    if dtype == "firewall":
        return ("OT-Sec", "v7.2.4" if zone == "Zone-L2-Wastewater-Plant" or device_id == 4 else "v7.4.3")
    return ("Generic OT", "v1.0.0")


def match_device_advisories(device_name: str, firmware_version: str) -> list[dict[str, Any]]:
    """Return matching unpatched CVE advisories sorted by descending CVSS score."""
    if not firmware_version:
        return []
    ver = parse_semver(firmware_version)
    name_up = (device_name or "").upper()
    matched: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    for adv in OT_ADVISORIES:
        if adv.product_match.upper() not in name_up:
            continue
        key = (adv.cve_id, adv.advisory_id)
        if key in seen_keys:
            continue
        if ver < adv.affected_below:
            seen_keys.add(key)
            matched.append(
                {
                    "cve_id": adv.cve_id,
                    "advisory_id": adv.advisory_id,
                    "vendor": adv.vendor,
                    "cvss": adv.cvss,
                    "severity": adv.severity,
                    "title": adv.title,
                    "summary": adv.summary,
                    "fixed_in": adv.fixed_in,
                }
            )
    matched.sort(key=lambda x: (-float(x["cvss"]), str(x["cve_id"])))
    return matched
