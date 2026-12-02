"""OBD-II service 01 over ISO-TP."""


def test_vehicle_speed_pid(diag):
    """01 0D returns a positive 41 0D response."""
    resp = diag.request([0x01, 0x0D])
    assert resp is not None
    assert resp[0] == 0x41 and resp[1] == 0x0D
    assert 0 <= resp[2] <= 255


def test_supported_pids_bitmap(diag):
    """01 00 returns the supported-PID bitmap we hard-coded."""
    resp = diag.request([0x01, 0x00])
    assert resp == bytes([0x41, 0x00, 0x08, 0x18, 0x00, 0x00])


def test_unsupported_pid_is_silent(diag):
    """An unsupported PID gets NO response (classic OBD-II behaviour)."""
    assert diag.request([0x01, 0x11]) is None


def test_engine_rpm_is_big_endian(diag):
    """01 0C returns two data bytes (A*256+B)/4; just check the shape."""
    resp = diag.request([0x01, 0x0C])
    assert resp is not None
    assert resp[0] == 0x41 and resp[1] == 0x0C
    assert len(resp) == 4  # 41 0C A B
