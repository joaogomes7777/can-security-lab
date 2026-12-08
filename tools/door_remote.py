#!/usr/bin/env python3
"""A legitimate key fob: send AUTHENTICATED lock/unlock commands (SecOC).

It holds the shared key and an ever-increasing freshness counter (persisted in
a file so it keeps advancing across runs). The attacker cannot do this without
the key.

Usage: door_remote.py [lock|unlock] [iface]
"""

import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(__file__))
import secoc  # noqa: E402

SECURE_ID = 0x3F0
CMD = {"lock": 0x01, "unlock": 0x02}
COUNTER_FILE = os.path.join(os.path.dirname(__file__), ".door_counter")
CAN_FRAME_FMT = "=IB3x8s"


def next_counter() -> int:
    last = 0
    if os.path.exists(COUNTER_FILE):
        with open(COUNTER_FILE) as f:
            last = int(f.read().strip() or "0")
    counter = (last + 1) & 0xFF
    with open(COUNTER_FILE, "w") as f:
        f.write(str(counter))
    return counter


def main() -> None:
    action = sys.argv[1] if len(sys.argv) > 1 else "unlock"
    iface = sys.argv[2] if len(sys.argv) > 2 else "vcan0"
    if action not in CMD:
        print("usage: door_remote.py [lock|unlock] [iface]")
        sys.exit(1)

    counter = next_counter()
    payload = secoc.secure_frame_data(SECURE_ID, CMD[action], counter)
    data = payload + b"\x00" * (8 - len(payload))
    frame = struct.pack(CAN_FRAME_FMT, SECURE_ID, len(payload), data)

    sock = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
    sock.bind((iface,))
    sock.send(frame)
    sock.close()
    print(f"[remote] sent authenticated {action.upper()} "
          f"(counter {counter}, mac {payload[2:].hex()})")


if __name__ == "__main__":
    main()
