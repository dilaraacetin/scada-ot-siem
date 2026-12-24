"""Targeted tests for DB layer, IEC 62443 seeding, SNMP delta fix, syslog ML wiring, and ping parser."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
from sqlalchemy.orm import sessionmaker

from app.collectors.attack_scenarios import ATTACK_SCENARIOS, inject_attacks_on_matrix
from app.collectors.ping_monitor import build_ping_command, parse_ping_output
from app.collectors.realistic_feeder import RealisticTelemetryGenerator
from app.collectors.snmp_client import (
    _build_get_request,
    _build_getnext_request,
    _decode_oid,
    _encode_integer,
    _encode_length,
    _encode_oid,
    _encode_sequence,
    _encode_string,
    _parse_response,
)
from app.collectors.syslog_listener import parse_syslog_packet
from app.core.database import build_engine, init_db
from app.ml.constants import DEFAULT_DEVICE_IDS
from app.repositories.store import (
    build_recent_raw_matrix,
    cleanup_retention,
    save_ping_result,
    save_snmp_counters,
    save_synthetic_samples,
    save_syslog_event,
    seed_default_devices,
)


def _make_session(tmp_path: Path):
    eng = build_engine(f"sqlite:///{tmp_path / 'test.db'}")
    init_db(eng)
    Session = sessionmaker(bind=eng, autoflush=False, autocommit=False)
    return Session()


def test_snmp_first_poll_delta_zero_and_counter_wrap(tmp_path: Path) -> None:
    db = _make_session(tmp_path)
    assert seed_default_devices(db) == 28
    t0 = datetime(2026, 6, 1, 12, 0, 0)

    # First poll with large cumulative counter since boot MUST produce delta == 0 (no fake spike)
    r1 = save_snmp_counters(db, 1, t0, {"snmpInPkts": 5_000_000, "snmpOutGetResponses": 4_999_000})
    assert r1.in_pkts_delta == 0
    assert r1.resp_delta == 0

    # Normal increment produces exact delta
    r2 = save_snmp_counters(db, 1, t0 + timedelta(minutes=1), {"snmpInPkts": 5_000_060, "snmpOutGetResponses": 4_999_058})
    assert r2.in_pkts_delta == 60
    assert r2.resp_delta == 58

    # Reboot reset (counter drops from 5M to 10) must not produce negative or huge fake delta
    r3 = save_snmp_counters(db, 1, t0 + timedelta(minutes=2), {"snmpInPkts": 10, "snmpOutGetResponses": 10})
    assert r3.in_pkts_delta == 0
    db.close()


def test_syslog_error_and_critical_reach_ml_feature_matrix(tmp_path: Path) -> None:
    db = _make_session(tmp_path)
    seed_default_devices(db)

    gen = RealisticTelemetryGenerator(seed=1)
    t0 = datetime(2026, 6, 1, 12, 0, 0)
    for m in range(20):
        save_synthetic_samples(db, gen.step(t0 + timedelta(minutes=m), allow_missing=False))

    # Inject real RFC syslog Critical (<130> = local0/Critical) and Error (<131>) for Device 1 (192.168.41.10)
    ts_last = t0 + timedelta(minutes=19)
    for raw_pkt in (b"<130>PLC unauthorized write blocked", b"<131>SNMP auth failure"):
        parsed = parse_syslog_packet(raw_pkt, "192.168.41.10")
        assert parsed["severity"] in {"Critical", "Error"}
        save_syslog_event(
            db,
            timestamp=ts_last,
            source_ip=parsed["source_ip"],
            facility=parsed["facility"],
            severity=parsed["severity"],
            message=parsed["message"],
        )

    x_raw, grid = build_recent_raw_matrix(db, window_minutes=15)
    assert x_raw is not None and grid is not None
    assert x_raw.shape[1] == 224
    # Device 1 syslog_warn channel is index 7; must count Critical + Error events (>= 2)
    assert x_raw[-1, 7] >= 2.0
    db.close()


def test_cross_platform_ping_command_and_parser() -> None:
    assert "-c" in build_ping_command("192.168.41.10", platform="darwin")
    assert "-n" in build_ping_command("192.168.41.10", platform="win32")

    mac_out = "64 bytes from 192.168.41.10: icmp_seq=0 ttl=64 time=2.41 ms\n1 packets transmitted, 1 packets received, 0.0% packet loss"
    p_mac = parse_ping_output(mac_out, 0)
    assert p_mac["is_reachable"] and p_mac["latency_ms"] == 2.41 and p_mac["packet_loss"] == 0

    win_out = "Reply from 192.168.41.10: bytes=32 time=4ms TTL=64\n    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),\n    Minimum = 4ms, Maximum = 4ms, Average = 4ms"
    p_win = parse_ping_output(win_out, 0)
    assert p_win["is_reachable"] and p_win["latency_ms"] == 4.0 and p_win["packet_loss"] == 0

    down = parse_ping_output("100.0% packet loss", 1)
    assert not down["is_reachable"] and down["packet_loss"] == 100


def test_retention_cleanup_deletes_old_rows_and_preserves_recent(tmp_path: Path) -> None:
    db = _make_session(tmp_path)
    seed_default_devices(db)
    now = datetime(2026, 6, 20, 12, 0, 0)

    save_ping_result(db, 1, now - timedelta(days=10), True, 2.0, 0)
    save_ping_result(db, 1, now - timedelta(days=1), True, 2.5, 0)

    deleted = cleanup_retention(db, retention_days=7, reference_time=now)
    assert deleted["ping_telemetry"] == 1
    db.close()


def test_snmp_client_ber_encoding_and_request_builder() -> None:
    assert _encode_integer(0) == b"\x02\x01\x00"
    assert _encode_integer(127) == b"\x02\x01\x7f"
    oid_bytes = _encode_oid("1.3.6.1.2.1.11.1.0")
    assert oid_bytes.startswith(b"\x06")
    assert oid_bytes[2] == 43  # 40*1 + 3

    pkt, req_id = _build_get_request("public", ["1.3.6.1.2.1.11.1.0"], request_id=42, version=1)
    assert req_id == 42
    assert pkt[0] == 0x30  # ASN.1 SEQUENCE
    assert b"public" in pkt

    nxt_pkt, nxt_id = _build_getnext_request("public", "1.3.6.1.2.1.11", request_id=99, version=1)
    assert nxt_id == 99
    assert b"\xa1" in nxt_pkt  # GetNextRequest PDU tag

    # OID decode round-trip & GetResponse parser verification
    assert _decode_oid(oid_bytes[2:]) == "1.3.6.1.2.1.11.1.0"
    varbind = _encode_sequence(_encode_oid("1.3.6.1.2.1.11.1.0") + _encode_integer(1234))
    pdu_body = _encode_integer(42) + _encode_integer(0) + _encode_integer(0) + _encode_sequence(varbind)
    pdu = b"\xa2" + _encode_length(len(pdu_body)) + pdu_body
    resp_pkt = _encode_sequence(_encode_integer(1) + _encode_string("public") + pdu)
    assert _parse_response(resp_pkt) == [("1.3.6.1.2.1.11.1.0", 1234)]


def test_randomized_attack_targets_span_beyond_first_station() -> None:
    gen = RealisticTelemetryGenerator(device_ids=DEFAULT_DEVICE_IDS, seed=42)
    grid, x_base = gen.generate_matrix(minutes=60)
    schedule = [
        (10, 2, ATTACK_SCENARIOS[0]),
        (25, 2, ATTACK_SCENARIOS[3]),
        (40, 2, ATTACK_SCENARIOS[5]),
    ]
    x_atk, y_true = inject_attacks_on_matrix(
        x_base, grid, list(DEFAULT_DEVICE_IDS), schedule, severity=1.0, rng=np.random.default_rng(7)
    )
    assert int(y_true.sum()) == 6
    diff = np.abs(x_atk - x_base).sum(axis=0)
    modified_devices = {idx // 8 + 1 for idx in np.nonzero(diff > 1e-3)[0]}
    # Seeded random selection must hit devices outside the first 5
    assert any(d > 5 for d in modified_devices)
