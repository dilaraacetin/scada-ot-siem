"""Lightweight pure-Python SNMP v1/v2c client using raw UDP sockets and ASN.1/BER encoding.

Supports SNMP GET and WALK for both SNMPv1 (version=0) and SNMPv2c (version=1) with zero
external dependencies.
"""

from __future__ import annotations

import logging
import random
import socket
from collections.abc import Sequence

logger = logging.getLogger(__name__)

SnmpValue = int | str | bytes | None


def _encode_length(length: int) -> bytes:
    """Encode BER definite length."""
    if length < 0x80:
        return bytes([length])
    if length < 0x100:
        return bytes([0x81, length])
    if length < 0x10000:
        return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])
    return bytes([0x83, (length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF])


def _encode_integer(value: int) -> bytes:
    """Encode a signed integer as ASN.1 BER INTEGER."""
    if value == 0:
        payload = b"\x00"
    elif value > 0:
        payload = value.to_bytes((value.bit_length() + 8) // 8, "big")
    else:
        length = (value.bit_length() + 9) // 8
        payload = (value + (1 << (length * 8))).to_bytes(length, "big")
    return b"\x02" + _encode_length(len(payload)) + payload


def _encode_string(value: str | bytes) -> bytes:
    """Encode an ASN.1 BER OCTET STRING."""
    data = value.encode("utf-8") if isinstance(value, str) else value
    return b"\x04" + _encode_length(len(data)) + data


def _encode_oid(oid_str: str) -> bytes:
    """Encode a dotted OID string as ASN.1 BER OBJECT IDENTIFIER."""
    parts = [int(x) for x in oid_str.strip(".").split(".")]
    if len(parts) < 2:
        parts += [0] * (2 - len(parts))

    encoded = bytes([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        if part < 128:
            encoded += bytes([part])
        else:
            chunks: list[int] = []
            val = part
            chunks.append(val & 0x7F)
            val >>= 7
            while val > 0:
                chunks.append((val & 0x7F) | 0x80)
                val >>= 7
            encoded += bytes(reversed(chunks))

    return b"\x06" + _encode_length(len(encoded)) + encoded


def _encode_null() -> bytes:
    """Encode ASN.1 NULL."""
    return b"\x05\x00"


def _encode_sequence(data: bytes) -> bytes:
    """Encode ASN.1 SEQUENCE."""
    return b"\x30" + _encode_length(len(data)) + data


def _build_get_request(
    community: str,
    oids: Sequence[str],
    request_id: int | None = None,
    version: int = 0,
) -> tuple[bytes, int]:
    """Build an SNMP GetRequest packet (``version=0`` for v1, ``version=1`` for v2c)."""
    req_id = random.randint(1, 2_147_483_647) if request_id is None else request_id

    varbinds = b"".join(_encode_sequence(_encode_oid(oid) + _encode_null()) for oid in oids)
    varbind_list = _encode_sequence(varbinds)

    pdu_data = _encode_integer(req_id) + _encode_integer(0) + _encode_integer(0) + varbind_list
    pdu = b"\xa0" + _encode_length(len(pdu_data)) + pdu_data

    msg = _encode_sequence(_encode_integer(version) + _encode_string(community) + pdu)
    return msg, req_id


def _build_getnext_request(
    community: str,
    oid: str,
    request_id: int | None = None,
    version: int = 0,
) -> tuple[bytes, int]:
    """Build an SNMP GetNextRequest packet (``version=0`` for v1, ``version=1`` for v2c)."""
    req_id = random.randint(1, 2_147_483_647) if request_id is None else request_id

    varbind_list = _encode_sequence(_encode_sequence(_encode_oid(oid) + _encode_null()))
    pdu_data = _encode_integer(req_id) + _encode_integer(0) + _encode_integer(0) + varbind_list
    pdu = b"\xa1" + _encode_length(len(pdu_data)) + pdu_data

    msg = _encode_sequence(_encode_integer(version) + _encode_string(community) + pdu)
    return msg, req_id


def _decode_length(data: bytes, offset: int) -> tuple[int, int]:
    """Decode BER definite length and return ``(length, next_offset)``."""
    if data[offset] < 0x80:
        return data[offset], offset + 1
    num_bytes = data[offset] & 0x7F
    length = 0
    for i in range(num_bytes):
        length = (length << 8) | data[offset + 1 + i]
    return length, offset + 1 + num_bytes


def _decode_oid(data: bytes) -> str:
    """Decode an OID from BER payload bytes."""
    if not data:
        return ""
    parts = [str(data[0] // 40), str(data[0] % 40)]
    i = 1
    while i < len(data):
        val = 0
        while i < len(data) and data[i] & 0x80:
            val = (val << 7) | (data[i] & 0x7F)
            i += 1
        if i < len(data):
            val = (val << 7) | data[i]
            i += 1
        parts.append(str(val))
    return ".".join(parts)


def _decode_value(data: bytes, offset: int) -> tuple[int | None, SnmpValue, int]:
    """Decode one ASN.1 BER TLV value and return ``(tag, value, next_offset)``."""
    if offset >= len(data):
        return None, None, offset

    tag = data[offset]
    length, val_start = _decode_length(data, offset + 1)
    val_end = val_start + length
    raw = data[val_start:val_end]

    value: SnmpValue
    if tag == 0x02:  # INTEGER
        value = int.from_bytes(raw, "big", signed=True)
    elif tag == 0x04:  # OCTET STRING
        value = raw.decode("utf-8", errors="replace")
    elif tag == 0x06:  # OID
        value = _decode_oid(raw)
    elif tag == 0x05:  # NULL
        value = None
    elif tag == 0x40:  # IpAddress
        value = ".".join(str(b) for b in raw) if length == 4 else raw.hex()
    elif tag in (0x41, 0x42, 0x43, 0x46):  # Counter32, Gauge32, TimeTicks, Counter64
        value = int.from_bytes(raw, "big", signed=False)
    elif tag == 0x44:  # Opaque
        value = raw.hex()
    elif tag in (0x80, 0x81, 0x82):  # noSuchObject, noSuchInstance, endOfMibView
        value = None
    elif tag in (0x30, 0xA0, 0xA1, 0xA2):  # SEQUENCE or PDU container
        value = raw
    else:
        try:
            value = str(int.from_bytes(raw, "big", signed=False))
        except Exception:
            value = raw.hex()

    return tag, value, val_end


def _parse_response(data: bytes) -> list[tuple[str, SnmpValue]]:
    """Parse an SNMP GetResponse packet and extract ``(oid, value)`` varbinds."""
    results: list[tuple[str, SnmpValue]] = []

    try:
        if not data or data[0] != 0x30:
            return results

        _, offset = _decode_length(data, 1)
        _, _, offset = _decode_value(data, offset)  # version
        _, _, offset = _decode_value(data, offset)  # community

        _, pdu_start = _decode_length(data, offset + 1)
        _, _, pos = _decode_value(data, pdu_start)  # request-id
        _, error_status, pos = _decode_value(data, pos)
        _, _, pos = _decode_value(data, pos)  # error-index

        if isinstance(error_status, int) and error_status != 0:
            return results

        _, varbind_list_data, _ = _decode_value(data, pos)
        if not isinstance(varbind_list_data, bytes):
            return results

        vb_pos = 0
        while vb_pos < len(varbind_list_data):
            if varbind_list_data[vb_pos] != 0x30:
                break
            vb_len, vb_data_start = _decode_length(varbind_list_data, vb_pos + 1)
            vb_end = vb_data_start + vb_len

            _, oid_value, inner_pos = _decode_value(varbind_list_data, vb_data_start)
            val_tag, val_value, _ = _decode_value(varbind_list_data, inner_pos)

            if isinstance(oid_value, str) and oid_value and val_tag not in (0x80, 0x81, 0x82) and val_value is not None:
                results.append((oid_value, val_value))

            vb_pos = vb_end
    except Exception as exc:
        logger.debug("SNMP response parse failed: %s", exc)

    return results


def snmp_get(
    host: str,
    community: str,
    oids: Sequence[str],
    port: int = 161,
    timeout: float = 5.0,
    version: int = 0,
) -> dict[str, SnmpValue]:
    """Issue batched SNMP GET requests and return ``{oid: value}``."""
    results: dict[str, SnmpValue] = {}
    batch_size = 15

    try:
        for i in range(0, len(oids), batch_size):
            batch = oids[i : i + batch_size]
            packet, _ = _build_get_request(community, batch, version=version)

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            try:
                sock.sendto(packet, (host, port))
                response, _ = sock.recvfrom(65535)
                for oid, value in _parse_response(response):
                    results[oid] = value
            except TimeoutError:
                logger.debug("SNMP GET timeout querying %s:%s", host, port)
            finally:
                sock.close()
    except OSError as exc:
        logger.debug("SNMP GET network error (%s:%s): %s", host, port, exc)

    return results


def snmp_walk(
    host: str,
    community: str,
    base_oid: str,
    port: int = 161,
    timeout: float = 5.0,
    max_results: int = 100,
    version: int = 0,
) -> list[tuple[str, SnmpValue]]:
    """Walk an SNMP subtree via GetNextRequest and return ``[(oid, value), ...]``."""
    results: list[tuple[str, SnmpValue]] = []
    current_oid = base_oid
    prefix = base_oid.rstrip(".") + "."

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        for _ in range(max_results):
            packet, _ = _build_getnext_request(community, current_oid, version=version)
            sock.sendto(packet, (host, port))
            try:
                response, _ = sock.recvfrom(65535)
            except TimeoutError:
                break

            parsed = _parse_response(response)
            if not parsed:
                break

            oid, value = parsed[0]
            if not oid.startswith(prefix) and oid != base_oid:
                break

            results.append((oid, value))
            current_oid = oid
    except OSError as exc:
        logger.debug("SNMP WALK network error (%s:%s): %s", host, port, exc)
    finally:
        sock.close()

    return results
