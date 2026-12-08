#!/usr/bin/env python3
"""
isotp_min.py - the few lines of ISO-TP the fuzzer needs.

We lean on the Linux kernel's built-in ISO-TP stack (the CAN_ISOTP socket type),
exactly like tools/uds_client.py does, so segmentation and flow control are
handled for us. A request longer than 7 bytes is split into First/Consecutive
frames by the kernel; we just send and receive whole UDS messages.
"""
import socket


class IsoTp:
    def __init__(self, iface: str, tx_id: int = 0x7E0, rx_id: int = 0x7E8):
        self.sock = socket.socket(socket.AF_CAN, socket.SOCK_DGRAM,
                                  socket.CAN_ISOTP)
        # bind takes (interface, rx_id, tx_id)
        self.sock.bind((iface, rx_id, tx_id))
        self.sock.settimeout(0.1)

    def send(self, data: bytes) -> None:
        try:
            self.sock.send(data)
        except OSError:
            # a too-long / malformed message can be rejected locally; that is
            # fine - the point is to probe the ECU, not to crash the fuzzer.
            pass

    def recv(self, timeout: float = 0.1):
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(4095)
        except (socket.timeout, OSError):
            return None

    def close(self):
        self.sock.close()
