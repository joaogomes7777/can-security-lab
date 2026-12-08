#!/usr/bin/env python3
"""
can_fuzzer.py - a tiny mutational fuzzer for the UDS server over ISO-TP.

Idea
----
UDS requests are just byte strings. We keep a small corpus of "seed" requests
that are structurally valid, then repeatedly:
  1. pick a seed,
  2. mutate it (flip bits, change bytes, grow/shrink it, inject random bytes),
  3. send it to the ECU over ISO-TP,
  4. check the ECU is still alive by watching its 0x100 heartbeat.

If the heartbeat stops, the ECU crashed on the request we just sent, so we
record that request (the "crash input") to crashes/ and carry on.

This is deliberately simple: no coverage feedback, no state-machine model. It
is enough to find the planted memory bugs in the VULNERABLE build.

Run the ECU built with -DVULNERABLE=ON first, then:
    python3 fuzzer/can_fuzzer.py --iface vcan0 --iterations 2000
"""
import argparse
import os
import random
import sys
import time

try:
    import can  # python-can, only needed for the heartbeat watcher
except ImportError:
    can = None

import isotp_min  # tiny local ISO-TP helper (see fuzzer/isotp_min.py)

HEARTBEAT_ID = 0x100
REQ_ID = 0x7E0
RESP_ID = 0x7E8
CRASH_DIR = os.path.join(os.path.dirname(__file__), "crashes")

# Structurally valid requests the mutator starts from.
SEED_CORPUS = [
    bytes([0x10, 0x03]),              # DiagnosticSessionControl -> Extended
    bytes([0x22, 0xF1, 0x90]),        # ReadDataByIdentifier VIN
    bytes([0x22, 0x01, 0x01]),        # ReadDataByIdentifier odometer
    bytes([0x27, 0x01]),              # SecurityAccess requestSeed
    bytes([0x3E, 0x00]),              # TesterPresent
    bytes([0x23, 0x00]),              # (planted) ReadMemoryByIndex
    bytes([0xBF, 0x02, 0xAA, 0xBB]),  # (planted) DiagEcho
]


def mutate(data: bytes, rng: random.Random) -> bytes:
    b = bytearray(data)
    strategy = rng.randint(0, 4)
    if strategy == 0 and b:                      # flip one bit
        i = rng.randrange(len(b))
        b[i] ^= 1 << rng.randrange(8)
    elif strategy == 1 and b:                    # replace one byte
        b[rng.randrange(len(b))] = rng.randrange(256)
    elif strategy == 2:                          # append random bytes
        b.extend(rng.randrange(256) for _ in range(rng.randint(1, 16)))
    elif strategy == 3 and len(b) > 1:           # truncate
        b = b[: rng.randint(1, len(b) - 1)]
    else:                                        # make a length byte lie
        if len(b) >= 2:
            b[1] = rng.randrange(256)            # e.g. BF <huge-len>
    return bytes(b)


class Heartbeat:
    """Watches 0x100. The ECU beats every 100 ms, so we can attribute a crash
    to the exact request just sent: after each input we wait a short window for
    the *next* beat; if it never comes, that input killed the ECU."""

    def __init__(self, iface):
        self.bus = can.interface.Bus(channel=iface, interface="socketcan")

    def drain(self) -> None:
        # throw away heartbeats already waiting, so the next wait is fresh
        while self.bus.recv(timeout=0.0) is not None:
            pass

    def beats_within(self, timeout: float) -> bool:
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                return False
            msg = self.bus.recv(timeout=remaining)
            if msg is not None and msg.arbitration_id == HEARTBEAT_ID:
                return True


def save_crash(data: bytes, n: int):
    os.makedirs(CRASH_DIR, exist_ok=True)
    path = os.path.join(CRASH_DIR, f"crash_{n:04d}.bin")
    with open(path, "wb") as fh:
        fh.write(data)
    print(f"  [!] CRASH on input {data.hex(' ')}  -> saved {os.path.relpath(path)}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="vcan0")
    ap.add_argument("--iterations", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=0xC0FFEE)
    args = ap.parse_args()

    if can is None:
        sys.exit("python-can not installed: pip install python-can")

    rng = random.Random(args.seed)
    hb = Heartbeat(args.iface)
    tp = isotp_min.IsoTp(args.iface, tx_id=REQ_ID, rx_id=RESP_ID)

    # The ECU beats every 100 ms. If no beat arrives in DEAD_WINDOW (6 beats),
    # the ECU is dead. Kept tight so the crash is pinned to the request we just
    # sent, not to one sent later while we waited.
    DEAD_WINDOW = 0.6

    print(f"Fuzzing {args.iface}: {args.iterations} iterations, seed={args.seed:#x}")
    if not hb.beats_within(3.0):
        print("  [!] no heartbeat before we started - is the ECU running?")

    crashes = 0
    for i in range(1, args.iterations + 1):
        payload = mutate(rng.choice(SEED_CORPUS), rng)
        hb.drain()                     # forget beats seen before this input
        tp.send(payload)
        tp.recv(timeout=0.02)          # read & discard any UDS answer
        if not hb.beats_within(DEAD_WINDOW):
            crashes += 1
            save_crash(payload, crashes)   # <- the exact request that killed it
            # give the operator a chance to restart the (crashed) ECU
            print("  ... restart the ECU; waiting for its heartbeat ...")
            while not hb.beats_within(1.0):
                time.sleep(0.2)
            print("  ... ECU back, continuing.")
        if i % 200 == 0:
            print(f"  {i}/{args.iterations} sent, {crashes} crash(es) so far")

    print(f"Done. {crashes} crashing input(s) in {CRASH_DIR}/")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nstopped.")
