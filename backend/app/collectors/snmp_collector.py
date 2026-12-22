"""SNMP MIB-2 collector built on the pure-Python SNMP v1/v2c client."""

from __future__ import annotations

from app.collectors.snmp_client import snmp_get

SNMP_STAT_OIDS: dict[str, str] = {
    "1.3.6.1.2.1.11.1.0": "snmpInPkts",
    "1.3.6.1.2.1.11.2.0": "snmpOutPkts",
    "1.3.6.1.2.1.11.3.0": "snmpInBadVersions",
    "1.3.6.1.2.1.11.4.0": "snmpInBadCommunityNames",
    "1.3.6.1.2.1.11.6.0": "snmpInASNParseErrs",
    "1.3.6.1.2.1.11.15.0": "snmpInGetRequests",
    "1.3.6.1.2.1.11.16.0": "snmpInGetNexts",
    "1.3.6.1.2.1.11.17.0": "snmpInSetRequests",
    "1.3.6.1.2.1.11.19.0": "snmpInTraps",
    "1.3.6.1.2.1.11.28.0": "snmpOutGetResponses",
}

SYSTEM_OIDS: dict[str, str] = {
    "1.3.6.1.2.1.1.1.0": "sysDescr",
    "1.3.6.1.2.1.1.3.0": "sysUpTime",
    "1.3.6.1.2.1.1.5.0": "sysName",
}


def _version_int(version: str) -> int:
    return 0 if str(version).strip() == "1" else 1


def get_snmp_counters(
    host: str,
    community: str = "public",
    version: str = "2c",
    timeout: float = 3.0,
) -> dict[str, int]:
    """Fetch MIB-2 SNMP group counters as integers."""
    raw = snmp_get(host, community, list(SNMP_STAT_OIDS.keys()), timeout=timeout, version=_version_int(version))
    out: dict[str, int] = {}
    for oid, val in raw.items():
        name = SNMP_STAT_OIDS.get(oid)
        if name is None:
            continue
        try:
            out[name] = int(val)
        except (TypeError, ValueError):
            out[name] = 0
    return out


def get_system_info(
    host: str,
    community: str = "public",
    version: str = "2c",
    timeout: float = 3.0,
) -> dict[str, str]:
    raw = snmp_get(host, community, list(SYSTEM_OIDS.keys()), timeout=timeout, version=_version_int(version))
    return {SYSTEM_OIDS[oid]: str(val) for oid, val in raw.items() if oid in SYSTEM_OIDS}
