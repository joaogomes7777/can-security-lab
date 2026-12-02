"""Shared pytest fixtures for the CAN security lab.

The tests are BLACK BOX: they talk to the ECU only over the (virtual) CAN
bus, exactly like a real diagnostic tester or an attacker would. They never
look at the ECU's internal C++ variables.

Each test gets a FRESH ECU process, so one test can never leave state (an
unlock, a lockout) that silently changes the next one.
"""

import os
import socket
import struct
import subprocess
import time
from pathlib import Path

import can
import cantools
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
IFACE = os.environ.get("ECU_IFACE", "vcan0")
ECU_BIN = REPO_ROOT / "build" / "ecu" / "ecu"
DBC_PATH = REPO_ROOT / "dbc" / "vehicle.dbc"

# The weak SecurityAccess secret (the tester/attacker knows the algorithm).
SECURITY_SECRET = 0x1234

RESPONSE_ID = 0x7E8
PHYSICAL_ID = 0x7E0
FUNCTIONAL_ID = 0x7DF


@pytest.fixture(scope="session")
def dbc():
    """The DBC database, loaded once for the whole test session."""
    return cantools.database.load_file(DBC_PATH)


def _wait_for_heartbeat(timeout=3.0):
    """Block until a Heartbeat (0x100) frame appears, proving the ECU is up."""
    bus = can.Bus(channel=IFACE, interface="socketcan")
    try:
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = bus.recv(timeout=deadline - time.time())
            if msg is not None and msg.arbitration_id == 0x100:
                return True
        return False
    finally:
        bus.shutdown()


@pytest.fixture
def ecu():
    """Start a fresh ECU bound to IFACE; stop it when the test ends."""
    assert ECU_BIN.exists(), f"ECU binary not found at {ECU_BIN} (build it first)"
    proc = subprocess.Popen(
        [str(ECU_BIN), IFACE],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    if not _wait_for_heartbeat():
        proc.terminate()
        err = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
        pytest.fail(f"ECU did not start on {IFACE}. stderr:\n{err}")
    yield proc
    proc.terminate()
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


class Diag:
    """An ISO-TP diagnostic tester: send a request, get the reassembled reply."""

    def __init__(self, tx_id=PHYSICAL_ID, rx_id=RESPONSE_ID):
        self.sock = socket.socket(socket.AF_CAN, socket.SOCK_DGRAM, socket.CAN_ISOTP)
        self.sock.bind((IFACE, rx_id, tx_id))
        self.sock.settimeout(1.0)

    def request(self, data, expect_reply=True):
        """Send bytes; return the response bytes, or None on no reply."""
        self.sock.send(bytes(data))
        if not expect_reply:
            return None
        try:
            return self.sock.recv(4095)
        except socket.timeout:
            return None

    def unlock(self):
        """Run the full weak SecurityAccess handshake. Returns True on success."""
        self.request([0x10, 0x03])                      # extended session
        seed_resp = self.request([0x27, 0x01])          # request seed
        assert seed_resp and seed_resp[0] == 0x67
        seed = (seed_resp[2] << 8) | seed_resp[3]
        key = seed ^ SECURITY_SECRET
        key_resp = self.request([0x27, 0x02, key >> 8, key & 0xFF])
        return key_resp == bytes([0x67, 0x02])

    def close(self):
        self.sock.close()


@pytest.fixture
def diag(ecu):
    """A physical-addressing diagnostic tester (0x7E0 -> 0x7E8)."""
    d = Diag()
    yield d
    d.close()
