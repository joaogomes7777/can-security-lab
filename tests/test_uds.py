"""UDS: reading data, sessions, and the (intentionally weak) SecurityAccess."""

import pytest

from conftest import SECURITY_SECRET


def test_read_vin(diag):
    """22 F1 90 returns 62 F1 90 + the 17-character VIN (needs ISO-TP)."""
    resp = diag.request([0x22, 0xF1, 0x90])
    assert resp is not None
    assert resp[:3] == bytes([0x62, 0xF1, 0x90])
    assert resp[3:].decode("ascii") == "JG0CANLAB00000001"


def test_read_unknown_did_rejected(diag):
    """A DID that does not exist is refused with NRC 0x31."""
    assert diag.request([0x22, 0x12, 0x34]) == bytes([0x7F, 0x22, 0x31])


def test_security_denied_in_default_session(diag):
    """27 is not allowed before entering the extended session."""
    assert diag.request([0x27, 0x01]) == bytes([0x7F, 0x27, 0x7F])


def test_write_denied_without_unlock(diag):
    """2E on the odometer is refused (NRC 0x33) until unlocked."""
    diag.request([0x10, 0x03])
    assert diag.request([0x2E, 0x01, 0x01, 0, 0, 0x27, 0x10]) == bytes([0x7F, 0x2E, 0x33])


def test_wrong_key_rejected(diag):
    """A wrong key gets NRC 0x35 (invalidKey)."""
    diag.request([0x10, 0x03])
    diag.request([0x27, 0x01])
    assert diag.request([0x27, 0x02, 0x00, 0x00]) == bytes([0x7F, 0x27, 0x35])


def test_unlock_succeeds(diag):
    """The weak seed^secret handshake unlocks the ECU."""
    assert diag.unlock() is True


def test_odometer_fraud(diag):
    """Unlock, then rewrite the odometer, then read it back changed."""
    before = diag.request([0x22, 0x01, 0x01])
    assert before[:3] == bytes([0x62, 0x01, 0x01])

    assert diag.unlock() is True
    written = diag.request([0x2E, 0x01, 0x01, 0x00, 0x00, 0x27, 0x10])
    assert written == bytes([0x6E, 0x01, 0x01])

    after = diag.request([0x22, 0x01, 0x01])
    assert after[3:] == bytes([0x00, 0x00, 0x27, 0x10])  # 10000 km
    assert after != before


def test_session_change_relocks(diag):
    """Changing session after unlock must drop the unlock."""
    assert diag.unlock() is True
    diag.request([0x10, 0x03])  # re-enter extended: still a session change
    assert diag.request([0x2E, 0x01, 0x01, 0, 0, 0, 1]) == bytes([0x7F, 0x2E, 0x33])


def test_lockout_after_three_bad_keys(diag):
    """Three wrong keys trigger NRC 0x36, then 0x37 while locked out."""
    diag.request([0x10, 0x03])
    codes = []
    for _ in range(3):
        diag.request([0x27, 0x01])
        resp = diag.request([0x27, 0x02, 0x00, 0x00])
        codes.append(resp[2])
    assert codes == [0x35, 0x35, 0x36]
    # Immediately after lockout, even requesting a seed is refused.
    assert diag.request([0x27, 0x01]) == bytes([0x7F, 0x27, 0x37])
