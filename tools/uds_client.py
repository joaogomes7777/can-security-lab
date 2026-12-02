#!/usr/bin/env python3
"""Tiny interactive UDS / OBD-II client over a kernel ISO-TP socket.

Type a request in hex (e.g. "22 F1 90") and see the decoded response.
Extra commands:
  key XXXX   compute the SecurityAccess key for seed XXXX
  q          quit

A background thread sends TesterPresent (3E 80, no response) every 2 s,
like real diagnostic testers do, so the ECU does not drop the session.
"""

import socket
import sys
import threading

# !!! The tester knows the (weak) seed/key algorithm. In real life this
# algorithm lives inside workshop tools, which is exactly why attackers
# reverse-engineer them.
SECURITY_SECRET = 0x1234

KEEP_ALIVE = bytes([0x3E, 0x80])
KEEP_ALIVE_PERIOD_S = 2.0

NRC_NAMES = {
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceededNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x7F: "serviceNotSupportedInActiveSession",
}


def describe(response: bytes) -> str:
    if len(response) >= 3 and response[0] == 0x7F:
        name = NRC_NAMES.get(response[2], "unknown NRC")
        return f"NEGATIVE to service {response[1]:02X}: {name}"
    if response and response[0] >= 0x40:
        text = response[3:].decode("ascii", errors="replace") if response[0] == 0x62 else ""
        extra = f'  "{text}"' if text.isprintable() and text else ""
        if response[0] == 0x67 and len(response) == 4:
            extra = f"  seed = {response[2]:02X}{response[3]:02X}"
        return f"POSITIVE to service {response[0] - 0x40:02X}{extra}"
    return ""


def keep_alive(sock: socket.socket, lock: threading.Lock, stop: threading.Event) -> None:
    while not stop.wait(KEEP_ALIVE_PERIOD_S):
        with lock:
            sock.send(KEEP_ALIVE)


def main() -> None:
    iface = sys.argv[1] if len(sys.argv) > 1 else "vcan0"
    sock = socket.socket(socket.AF_CAN, socket.SOCK_DGRAM, socket.CAN_ISOTP)
    sock.bind((iface, 0x7E8, 0x7E0))  # (interface, rx_id, tx_id)
    sock.settimeout(1.0)

    lock = threading.Lock()
    stop = threading.Event()
    threading.Thread(target=keep_alive, args=(sock, lock, stop), daemon=True).start()

    print(f"UDS client on {iface}: tx 0x7E0, rx 0x7E8 (TesterPresent every 2 s).")
    print("Type hex, 'key XXXX' to compute a key, or 'q' to quit.")

    while True:
        try:
            line = input("uds> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if line.lower() in ("q", "quit", "exit"):
            break
        if not line:
            continue

        if line.lower().startswith("key "):
            seed = int(line[4:].replace(" ", ""), 16)
            key = seed ^ SECURITY_SECRET
            print(f"  seed {seed:04X} ^ {SECURITY_SECRET:04X} = key {key:04X}")
            print(f"  send: 27 02 {key >> 8:02X} {key & 0xFF:02X}")
            continue

        try:
            request = bytes.fromhex(line)
        except ValueError:
            print("  please type hex bytes, e.g. 22 F1 90")
            continue

        with lock:
            sock.send(request)
        try:
            response = sock.recv(4095)
        except socket.timeout:
            print("  (no response)")
            continue
        print(f"  {response.hex(' ').upper()}")
        print(f"  {describe(response)}")

    stop.set()


if __name__ == "__main__":
    main()
