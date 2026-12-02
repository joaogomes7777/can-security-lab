"""The periodic broadcast frames: do they match the DBC contract?

This answers the open question from week 1: who guarantees the C++ encoder
and the DBC agree? These tests do. If someone changes the byte order or the
scale in one place only, a test here goes red.
"""

import time

import can
import pytest

from conftest import IFACE


@pytest.fixture
def bus():
    b = can.Bus(channel=IFACE, interface="socketcan")
    yield b
    b.shutdown()


def collect(bus, duration=1.2):
    """Return all frames seen on the bus for `duration` seconds."""
    frames = []
    deadline = time.time() + duration
    while time.time() < deadline:
        msg = bus.recv(timeout=deadline - time.time())
        if msg is not None:
            frames.append(msg)
    return frames


def test_all_periodic_ids_present(ecu, bus, dbc):
    """All four messages from the DBC appear on the bus."""
    seen = {msg.arbitration_id for msg in collect(bus)}
    for name in ("Heartbeat", "VehicleSpeed", "EngineData", "DoorStatus"):
        msg_id = dbc.get_message_by_name(name).frame_id
        assert msg_id in seen, f"{name} (0x{msg_id:X}) never seen on the bus"


def test_speed_decodes_in_range(ecu, bus, dbc):
    """Decoded speed stays within the simulated 0..120 km/h drive cycle."""
    speed_id = dbc.get_message_by_name("VehicleSpeed").frame_id
    values = [
        dbc.decode_message(m.arbitration_id, m.data)["Speed"]
        for m in collect(bus)
        if m.arbitration_id == speed_id
    ]
    assert values, "no VehicleSpeed frames decoded"
    assert all(0.0 <= v <= 120.5 for v in values), f"speed out of range: {values}"


def test_heartbeat_counter_increments(ecu, bus, dbc):
    """The heartbeat counter counts up (modulo 256)."""
    hb_id = dbc.get_message_by_name("Heartbeat").frame_id
    counters = [
        dbc.decode_message(m.arbitration_id, m.data)["Counter"]
        for m in collect(bus)
        if m.arbitration_id == hb_id
    ]
    assert len(counters) >= 5
    deltas = [(b - a) % 256 for a, b in zip(counters, counters[1:])]
    assert all(d == 1 for d in deltas), f"counter not monotonic: {counters}"


def test_speed_period_is_100ms(ecu, bus, dbc):
    """VehicleSpeed is sent about every 100 ms (not double, not half)."""
    speed_id = dbc.get_message_by_name("VehicleSpeed").frame_id
    stamps = [m.timestamp for m in collect(bus) if m.arbitration_id == speed_id]
    assert len(stamps) >= 5
    gaps = [b - a for a, b in zip(stamps, stamps[1:])]
    average = sum(gaps) / len(gaps)
    assert 0.08 < average < 0.12, f"period off: {average*1000:.0f} ms"
