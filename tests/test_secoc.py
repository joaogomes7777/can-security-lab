"""SecOC-protected door commands: authentication works, forgery is rejected.

These are DEFENCE tests. Next we add the attack tests that prove replay and
spoofing now fail against the secure command (0x3F0) but still work against
the insecure one (0x3E0).
"""

import os
import socket
import struct
import sys
import time

import can

from conftest import IFACE

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import secoc  # noqa: E402

PLAIN_ID = 0x3E0
SECURE_ID = 0x3F0
CAN_FMT = "=IB3x8s"


def send_raw(can_id, payload):
    s = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
    s.bind((IFACE,))
    data = bytes(payload) + b"\x00" * (8 - len(payload))
    s.send(struct.pack(CAN_FMT, can_id, len(payload), data))
    s.close()


def read_locked(timeout=1.5):
    """Return the Locked bit from the latest DoorStatus (0x130), or None."""
    bus = can.Bus(channel=IFACE, interface="socketcan")
    try:
        deadline = time.time() + timeout
        locked = None
        while time.time() < deadline:
            msg = bus.recv(timeout=deadline - time.time())
            if msg is not None and msg.arbitration_id == 0x130:
                locked = (msg.data[0] >> 4) & 0x01  # bit 4 = Locked
        return locked
    finally:
        bus.shutdown()


def test_ecu_starts_locked(ecu):
    assert read_locked() == 1


def test_plain_unlock_works(ecu):
    """The insecure command unlocks with no authentication (the baseline)."""
    send_raw(PLAIN_ID, [0x02])          # unlock
    time.sleep(0.2)
    assert read_locked() == 0


def test_authenticated_unlock_works(ecu):
    """A correctly signed SecOC command unlocks."""
    send_raw(SECURE_ID, secoc.secure_frame_data(SECURE_ID, 0x02, 1))
    time.sleep(0.2)
    assert read_locked() == 0


def test_tampered_mac_is_rejected(ecu):
    """A SecOC command with a wrong MAC is ignored: the car stays locked."""
    payload = bytearray(secoc.secure_frame_data(SECURE_ID, 0x02, 1))
    payload[-1] ^= 0xFF                  # corrupt the last MAC byte
    send_raw(SECURE_ID, bytes(payload))
    time.sleep(0.2)
    assert read_locked() == 1            # still locked: forgery rejected
