#!/usr/bin/env python3
"""A simple frequency-based Intrusion Detection System (IDS) for CAN.

Each message ID has a fixed cadence (0x123 every 100 ms -> ~10/s). If an
attacker injects extra 0x123 frames, the rate roughly doubles. The IDS learns
each ID's normal rate, then alarms on IDs that arrive far too often, or on IDs
it never saw while learning.

This detects spoofing/flooding WITHOUT any cryptography -- it is a monitor,
not a fix. Authentication (SecOC, next lesson) is what actually stops the
attack; an IDS tells you it is happening.

Usage: ids.py [iface] [learn_s] [window_s]
"""

import socket
import struct
import sys
import time
from collections import Counter

CAN_FRAME_FMT = "=IB3x8s"
CAN_FRAME_SIZE = struct.calcsize(CAN_FRAME_FMT)


class FrequencyIDS:
    """Learns a per-ID rate (messages/second), then flags anomalies."""

    def __init__(self, tolerance=1.5):
        self.tolerance = tolerance
        self.baseline = {}  # can_id -> rate (msgs/s)

    def learn(self, rates):
        self.baseline = dict(rates)

    def check(self, rates):
        """Return a list of (can_id, observed, expected, reason)."""
        alarms = []
        for can_id, rate in rates.items():
            if can_id not in self.baseline:
                alarms.append((can_id, rate, 0.0, "unknown ID (never seen)"))
            elif rate > self.baseline[can_id] * self.tolerance:
                alarms.append((can_id, rate, self.baseline[can_id], "rate too high"))
        return alarms


def count_rates(iface, duration):
    """Sniff for `duration` seconds; return {can_id: messages per second}."""
    sock = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
    sock.bind((iface,))
    sock.settimeout(0.5)
    counts = Counter()
    end = time.time() + duration
    while time.time() < end:
        try:
            raw = sock.recv(CAN_FRAME_SIZE)
        except socket.timeout:
            continue
        can_id = struct.unpack(CAN_FRAME_FMT, raw)[0] & socket.CAN_SFF_MASK
        counts[can_id] += 1
    sock.close()
    return {cid: n / duration for cid, n in counts.items()}


def main():
    iface = sys.argv[1] if len(sys.argv) > 1 else "vcan0"
    learn_s = float(sys.argv[2]) if len(sys.argv) > 2 else 3.0
    window_s = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0

    ids = FrequencyIDS()
    print(f"[ids] learning normal traffic on {iface} for {learn_s:.0f} s ...")
    ids.learn(count_rates(iface, learn_s))
    for cid, rate in sorted(ids.baseline.items()):
        print(f"[ids]   0x{cid:03X}: {rate:.1f} msg/s")

    print("[ids] monitoring (Ctrl+C to stop) ...")
    try:
        while True:
            alarms = ids.check(count_rates(iface, window_s))
            for can_id, obs, exp, reason in alarms:
                print(f"[ids] !! ALARM 0x{can_id:03X}: {obs:.1f} msg/s "
                      f"(expected ~{exp:.1f}) -- {reason}")
    except KeyboardInterrupt:
        print("\n[ids] stopped")


if __name__ == "__main__":
    main()
