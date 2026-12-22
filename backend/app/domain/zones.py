"""IEC 62443 Zone/Conduit taxonomy and default 28-device Water SCADA topology."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DefaultDeviceSpec:
    id: int
    name: str
    ip_address: str
    device_type: str  # plc | switch | hmi | firewall
    station_name: str
    zone: str
    conduit: str
    security_level: str  # SL-1 .. SL-4
    criticality: str  # low | medium | high | critical
    snmp_version: str = "2c"
    community: str = "public"


_STATIONS: tuple[tuple[str, str, str, str], ...] = (
    ("AS-Terfi 1", "192.168.41", "Zone-L1-Wastewater-Pump1", "Conduit-WW-Remote1"),
    ("AS-Terfi 2", "192.168.42", "Zone-L1-Wastewater-Pump2", "Conduit-WW-Remote2"),
    ("AS-Aritma", "192.168.43", "Zone-L2-Wastewater-Plant", "Conduit-WW-Core"),
    ("IS-Aritma", "192.168.31", "Zone-L2-Potable-Plant", "Conduit-DW-Core"),
    ("IS-Terfi 1", "192.168.32", "Zone-L1-Potable-Pump1", "Conduit-DW-Remote1"),
    ("IS-Terfi 2", "192.168.33", "Zone-L1-Potable-Pump2", "Conduit-DW-Remote2"),
    ("IS-Depo", "192.168.34", "Zone-L1-Potable-Reservoir", "Conduit-DW-Storage"),
)

_ROLE_TEMPLATES: tuple[tuple[str, str, str, str, str], ...] = (
    ("SIMATIC S7-1200", "10", "plc", "SL-3", "critical"),
    ("SCALANCE XB208", "20", "switch", "SL-2", "high"),
    ("KTP700", "30", "hmi", "SL-2", "high"),
    ("OT Firewall", "1", "firewall", "SL-3", "critical"),
)


def build_default_devices() -> list[DefaultDeviceSpec]:
    """Return the 28-device water SCADA inventory matching device_ids 1..28."""
    specs: list[DefaultDeviceSpec] = []
    did = 1
    for station, subnet, zone, conduit in _STATIONS:
        for name, octet, dtype, sl, crit in _ROLE_TEMPLATES:
            dev_name = "TP700" if (station == "AS-Aritma" and dtype == "hmi") else name
            specs.append(
                DefaultDeviceSpec(
                    id=did,
                    name=f"{station} {dev_name}",
                    ip_address=f"{subnet}.{octet}",
                    device_type=dtype,
                    station_name=station,
                    zone=zone,
                    conduit=conduit,
                    security_level=sl,
                    criticality=crit,
                )
            )
            did += 1
    return specs
