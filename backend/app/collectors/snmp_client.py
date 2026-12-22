"""
Lightweight SNMP v1/v2c Client
Pure Python — no external dependencies.

Implements SNMP GET and WALK using raw UDP sockets with ASN.1/BER encoding.
Supports both SNMPv1 (version=0) and SNMPv2c (version=1).
"""

import random
import socket


def _encode_length(length):
    """BER length encoding."""
    if length < 0x80:
        return bytes([length])
    elif length < 0x100:
        return bytes([0x81, length])
    elif length < 0x10000:
        return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])
    else:
        return bytes([0x83, (length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF])


def _encode_integer(value):
    """Encode integer as ASN.1."""
    if value == 0:
        payload = b'\x00'
    elif value > 0:
        payload = value.to_bytes((value.bit_length() + 8) // 8, 'big')
    else:
        # Negative integers
        length = (value.bit_length() + 9) // 8
        payload = (value + (1 << (length * 8))).to_bytes(length, 'big')
    return b'\x02' + _encode_length(len(payload)) + payload


def _encode_string(value):
    """Encode octet string."""
    data = value.encode('utf-8') if isinstance(value, str) else value
    return b'\x04' + _encode_length(len(data)) + data


def _encode_oid(oid_str):
    """Encode OID as ASN.1."""
    parts = [int(x) for x in oid_str.strip('.').split('.')]
    if len(parts) < 2:
        parts += [0] * (2 - len(parts))

    encoded = bytes([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        if part < 128:
            encoded += bytes([part])
        else:
            # Multi-byte encoding
            chunks = []
            val = part
            chunks.append(val & 0x7F)
            val >>= 7
            while val > 0:
                chunks.append((val & 0x7F) | 0x80)
                val >>= 7
            encoded += bytes(reversed(chunks))

    return b'\x06' + _encode_length(len(encoded)) + encoded


def _encode_null():
    """Encode NULL."""
    return b'\x05\x00'


def _encode_sequence(data):
    """Encode SEQUENCE."""
    return b'\x30' + _encode_length(len(data)) + data


def _build_get_request(community, oids, request_id=None, version=0):
    """Build SNMP GET request packet. version=0 for v1, version=1 for v2c."""
    if request_id is None:
        request_id = random.randint(1, 2147483647)

    # Varbind list
    varbinds = b''
    for oid in oids:
        varbind = _encode_sequence(_encode_oid(oid) + _encode_null())
        varbinds += varbind
    varbind_list = _encode_sequence(varbinds)

    # PDU (GetRequest = 0xA0)
    pdu_data = _encode_integer(request_id) + _encode_integer(0) + _encode_integer(0) + varbind_list
    pdu = b'\xA0' + _encode_length(len(pdu_data)) + pdu_data

    # SNMP message: version 0 = v1, version 1 = v2c
    ver = _encode_integer(version)
    comm = _encode_string(community)
    msg = _encode_sequence(ver + comm + pdu)

    return msg, request_id


def _build_getnext_request(community, oid, request_id=None, version=0):
    """Build SNMP GETNEXT request packet. version=0 for v1, version=1 for v2c."""
    if request_id is None:
        request_id = random.randint(1, 2147483647)

    varbind = _encode_sequence(_encode_oid(oid) + _encode_null())
    varbind_list = _encode_sequence(varbind)

    # PDU (GetNextRequest = 0xA1)
    pdu_data = _encode_integer(request_id) + _encode_integer(0) + _encode_integer(0) + varbind_list
    pdu = b'\xA1' + _encode_length(len(pdu_data)) + pdu_data

    ver = _encode_integer(version)
    comm = _encode_string(community)
    msg = _encode_sequence(ver + comm + pdu)

    return msg, request_id


def _decode_length(data, offset):
    """Decode BER length."""
    if data[offset] < 0x80:
        return data[offset], offset + 1
    num_bytes = data[offset] & 0x7F
    length = 0
    for i in range(num_bytes):
        length = (length << 8) | data[offset + 1 + i]
    return length, offset + 1 + num_bytes


def _decode_value(data, offset):
    """Decode an ASN.1 value. Returns (tag, value, next_offset)."""
    if offset >= len(data):
        return None, None, offset

    tag = data[offset]
    length, val_start = _decode_length(data, offset + 1)
    val_end = val_start + length

    if tag == 0x02:  # INTEGER
        value = int.from_bytes(data[val_start:val_end], 'big', signed=True)
    elif tag == 0x04:  # OCTET STRING
        try:
            value = data[val_start:val_end].decode('utf-8', errors='replace')
        except Exception:
            value = data[val_start:val_end].hex()
    elif tag == 0x06:  # OID
        value = _decode_oid(data[val_start:val_end])
    elif tag == 0x05:  # NULL
        value = None
    elif tag == 0x40:  # IpAddress
        if length == 4:
            value = '.'.join(str(b) for b in data[val_start:val_end])
        else:
            value = data[val_start:val_end].hex()
    elif tag == 0x41:  # Counter32
        value = int.from_bytes(data[val_start:val_end], 'big', signed=False)
    elif tag == 0x42:  # Gauge32
        value = int.from_bytes(data[val_start:val_end], 'big', signed=False)
    elif tag == 0x43:  # TimeTicks
        value = int.from_bytes(data[val_start:val_end], 'big', signed=False)
    elif tag == 0x44:  # Opaque
        value = data[val_start:val_end].hex()
    elif tag == 0x46:  # Counter64
        value = int.from_bytes(data[val_start:val_end], 'big', signed=False)
    elif tag in (0x80, 0x81, 0x82):  # noSuchObject, noSuchInstance, endOfMibView
        value = None
    elif tag == 0x30:  # SEQUENCE
        value = data[val_start:val_end]
    elif tag in (0xA0, 0xA1, 0xA2):  # PDU types
        value = data[val_start:val_end]
    else:
        try:
            value = str(int.from_bytes(data[val_start:val_end], 'big', signed=False))
        except Exception:
            value = data[val_start:val_end].hex()

    return tag, value, val_end


def _decode_oid(data):
    """Decode OID from BER bytes."""
    if not data:
        return ''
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
    return '.'.join(parts)


def _parse_response(data):
    """Parse SNMP response and extract varbinds."""
    results = []

    try:
        # Skip outer SEQUENCE tag
        tag, offset = data[0], 0
        if tag != 0x30:
            return results

        _, offset = _decode_length(data, 1)

        # Version
        _, _, offset = _decode_value(data, offset)

        # Community
        _, _, offset = _decode_value(data, offset)

        # PDU (response = 0xA2)
        _, pdu_start = _decode_length(data, offset + 1)

        # Request ID
        _, _, pos = _decode_value(data, pdu_start)

        # Error Status
        _, error_status, pos = _decode_value(data, pos)

        # Error Index
        _, _, pos = _decode_value(data, pos)

        if error_status and error_status != 0:
            return results

        # Varbind List (SEQUENCE)
        _, varbind_list_data, _ = _decode_value(data, pos)
        if varbind_list_data is None:
            return results

        # Parse individual varbinds
        vb_pos = 0
        while vb_pos < len(varbind_list_data):
            # Each varbind is a SEQUENCE
            vb_tag = varbind_list_data[vb_pos]
            if vb_tag != 0x30:
                break
            vb_len, vb_data_start = _decode_length(varbind_list_data, vb_pos + 1)
            vb_end = vb_data_start + vb_len

            # OID
            _, oid_value, inner_pos = _decode_value(varbind_list_data, vb_data_start)

            # Value
            val_tag, val_value, _ = _decode_value(varbind_list_data, inner_pos)

            if oid_value and val_tag not in (0x80, 0x81, 0x82) and val_value is not None:
                results.append((oid_value, val_value))

            vb_pos = vb_end

    except Exception as e:
        print(f"[SNMP Parse Error] {e}")

    return results


def snmp_get(host, community, oids, port=161, timeout=5, version=0):
    """
    SNMP GET request. version=0 for v1 (default), version=1 for v2c.
    Returns dict of OID -> value.
    """
    results = {}

    try:
        # Batch into groups (max ~20 per request)
        batch_size = 15
        for i in range(0, len(oids), batch_size):
            batch = oids[i:i + batch_size]
            packet, req_id = _build_get_request(community, batch, version=version)

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)

            try:
                sock.sendto(packet, (host, port))
                response, _ = sock.recvfrom(65535)

                for oid, value in _parse_response(response):
                    results[oid] = value
            except TimeoutError:
                print(f"[SNMP] Timeout querying {host}")
            finally:
                sock.close()

    except Exception as e:
        print(f"[SNMP Error] {e}")

    return results


def snmp_walk(host, community, base_oid, port=161, timeout=5, max_results=100, version=0):
    """
    SNMP WALK (using GetNext). version=0 for v1 (default), version=1 for v2c.
    Returns list of (oid, value) tuples.
    """
    results = []
    current_oid = base_oid

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)

        for _ in range(max_results):
            packet, req_id = _build_getnext_request(community, current_oid, version=version)
            sock.sendto(packet, (host, port))

            try:
                response, _ = sock.recvfrom(65535)
            except TimeoutError:
                break

            parsed = _parse_response(response)
            if not parsed:
                break

            oid, value = parsed[0]

            # Check if we've left the subtree
            if not oid.startswith(base_oid.rstrip('.') + '.') and oid != base_oid:
                break

            results.append((oid, value))
            current_oid = oid

        sock.close()

    except Exception as e:
        print(f"[SNMP Walk Error] {e}")

    return results


if __name__ == '__main__':
    # Test
    import sys
    sys.stdout.reconfigure(encoding='utf-8')

    host = '192.168.56.101'
    community = 'public'

    print("=== SNMP GET Test ===")
    data = snmp_get(host, community, [
        '1.3.6.1.2.1.1.1.0',  # sysDescr
        '1.3.6.1.2.1.1.5.0',  # sysName
        '1.3.6.1.2.1.1.3.0',  # sysUpTime
        '1.3.6.1.2.1.6.5.0',  # tcpActiveOpens
    ])
    for oid, val in data.items():
        print(f"  {oid} = {val}")

    print("\n=== SNMP WALK Test (interfaces) ===")
    ifaces = snmp_walk(host, community, '1.3.6.1.2.1.2.2.1.2')
    for oid, val in ifaces:
        print(f"  {oid} = {val}")

    print("\nDone!")
