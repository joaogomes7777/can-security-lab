"""SecOC message authentication, Python side (must match ecu/src/secoc.cpp).

The shared key lives in both the legitimate tester and the ECU. The attacker
does NOT have it, and watching the bus never reveals it: HMAC is one-way.
"""

import hashlib
import hmac

# 128-bit shared key -- identical to secoc::kKey in the C++ ECU.
KEY = bytes([
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c])

MAC_LEN = 3  # truncated MAC: 24 bits on the bus


def mac(data: bytes) -> bytes:
    """First MAC_LEN bytes of HMAC-SHA256(KEY, data)."""
    return hmac.new(KEY, data, hashlib.sha256).digest()[:MAC_LEN]


def secure_frame_data(can_id: int, cmd: int, counter: int) -> bytes:
    """Build the 5-byte payload [cmd, counter, mac0, mac1, mac2]."""
    signed = bytes([(can_id >> 8) & 0xFF, can_id & 0xFF, cmd, counter])
    return bytes([cmd, counter]) + mac(signed)
