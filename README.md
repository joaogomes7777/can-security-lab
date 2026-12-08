# CAN Security Lab

[![CI](https://github.com/joaogomes7777/can-security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/joaogomes7777/can-security-lab/actions/workflows/ci.yml)

A software-only automotive security test bench on Linux. A simulated ECU
written in C++ talks on a virtual CAN bus (SocketCAN `vcan`), and Python
tools test it, attack it, defend it and fuzz it. No hardware is needed.

![demo](docs/demo.gif)

## What it covers

| Area | What is implemented |
|---|---|
| Bus | SocketCAN raw sockets, `vcan0`, periodic frames described in a DBC file |
| Diagnostics | OBD-II service 01 and UDS (ISO 14229) over ISO-TP (ISO 15765-2) using the kernel `CAN_ISOTP` stack |
| UDS services | `0x10` sessions, `0x22`/`0x2E` read/write by identifier, `0x27` SecurityAccess, `0x3E` TesterPresent, S3 timeout, NRCs |
| Attacks | sniffing a weak seed/key, speed spoofing, replaying a door command |
| Defenses | frequency-based IDS, AUTOSAR-style SecOC (truncated HMAC-SHA256 + freshness counter) |
| Fuzzing | mutational UDS fuzzer with crash detection, AddressSanitizer build with planted bugs |
| Quality | 29 black-box pytest tests, GitHub Actions CI on every push |

## Architecture

```mermaid
flowchart TB
    subgraph ECU["ECU process (C++17)"]
        PER["Periodic frames<br/>0x100 heartbeat · 0x123 speed<br/>0x124 engine · 0x130 doors"]
        DIAG["OBD-II + UDS server<br/>ISO-TP 0x7E0/0x7DF → 0x7E8"]
        DOOR["Door controller<br/>0x3E0 plain · 0x3F0 SecOC"]
    end

    BUS(("vcan0<br/>virtual CAN bus"))
    DBC[["dbc/vehicle.dbc"]]

    subgraph PY["Python tooling: sees the ECU only through the bus"]
        TESTS["tests/<br/>pytest + CI"]
        TOOLS["tools/<br/>tester · key fob"]
        ATK["attacker/<br/>sniff · spoof · replay"]
        IDS["defender/<br/>frequency IDS"]
        FUZZ["fuzzer/<br/>UDS fuzzer"]
    end

    PER --> BUS
    DIAG <--> BUS
    DOOR ---|lock / unlock commands| BUS
    BUS <--> TESTS
    BUS <--> TOOLS
    BUS <--> ATK
    BUS --> IDS
    BUS <--> FUZZ
    DBC -. decodes .- BUS
```

Every Python tool sees the ECU exactly as a real tester would: only through
the bus. The tests start a fresh ECU process for each test case.

## Repository layout

```
ecu/        C++ ECU: CAN and ISO-TP sockets (RAII), signals, OBD-II, UDS, SecOC, door logic
dbc/        vehicle.dbc, the contract for the periodic frames
tools/      uds_client.py (interactive tester), door_remote.py (key fob), secoc.py
attacker/   sniff_security.py, spoof_speed.py, replay_door.py
defender/   ids.py, frequency-based intrusion detection
fuzzer/     can_fuzzer.py, isotp_min.py, FUZZING_REPORT.md
tests/      black-box tests (pytest)
```

## Quick start

### Requirements

- Linux with the `vcan` and `can-isotp` kernel modules. On WSL2 this means a
  custom kernel with `CONFIG_CAN_VCAN` and `CONFIG_CAN_ISOTP` enabled.
- `cmake`, `g++` (C++17), `libssl-dev`, `can-utils`
- Python 3.12

```bash
sudo apt install cmake g++ libssl-dev can-utils
```

### Set up the virtual bus

```bash
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0
```

### Build and run the ECU

```bash
cmake -S ecu -B build/ecu
cmake --build build/ecu
./build/ecu/ecu vcan0
```

### Watch and decode the traffic

```bash
candump vcan0
candump vcan0 | python3 -m cantools decode dbc/vehicle.dbc
```

### Talk diagnostics to it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

python3 tools/uds_client.py vcan0
uds> 22 F1 90        # read the VIN
uds> 10 03           # enter the extended session
uds> 27 01           # request a seed, e.g. the reply is 67 01 1A 2B
uds> key 1A2B        # compute the key for that seed (prints the 27 02 request)
uds> 27 02 08 1F     # send the key it printed
```

## Attacks and defenses

| # | Attack | Script | Result | Defense |
|---|---|---|---|---|
| 1 | Sniff one SecurityAccess handshake. With `key = seed XOR secret`, one capture reveals the secret | `attacker/sniff_security.py` | Attacker unlocks the ECU and rewrites the odometer | Use a real challenge-response (cryptographic key derivation), never a fixed XOR |
| 2 | Flood fake `0x123` VehicleSpeed frames | `attacker/spoof_speed.py vcan0 200` | The bus carries the forged speed | `defender/ids.py` detects the doubled frame rate |
| 3 | Capture a door unlock and replay it | `attacker/replay_door.py` | Works on `0x3E0` (no auth). Fails on `0x3F0` | SecOC: 3-byte HMAC-SHA256 over ID + command + counter, and a freshness counter that rejects old frames |

Try attack 3 by hand:

```bash
python3 attacker/replay_door.py vcan0        # terminal 1: waits for a command
cansend vcan0 3E0#02                          # terminal 2: plain unlock, replay works
python3 tools/door_remote.py unlock vcan0     # terminal 2: SecOC unlock, replay is rejected
```

The weak seed/key and the plain `0x3E0` command are weak on purpose: they are
the targets. SecOC on `0x3F0` is the real defense.

## Fuzzing

`fuzzer/can_fuzzer.py` mutates a corpus of valid UDS requests (bit flips,
byte changes, truncation, lying length fields) and sends them over ISO-TP.
After each request it waits for the next `0x100` heartbeat. If none arrives,
the ECU died on that exact request, and the request is saved to
`fuzzer/crashes/`.

A separate build, `-DVULNERABLE=ON`, adds two UDS services with planted
memory bugs and compiles with AddressSanitizer. The normal build does not
contain them.

```bash
cmake -S ecu -B build-fuzz -DVULNERABLE=ON && cmake --build build-fuzz
ASAN_OPTIONS=abort_on_error=1 ./build-fuzz/ecu vcan0      # terminal 1
python3 fuzzer/can_fuzzer.py --iface vcan0 --iterations 2000   # terminal 2
```

The fuzzer found the heap-buffer-overflow in the `0xBF` service with the input
`BF 0A AA BB`. Full results are in [fuzzer/FUZZING_REPORT.md](fuzzer/FUZZING_REPORT.md).

## Tests and CI

```bash
cmake --build build/ecu
pytest -v
```

29 tests cover the periodic frames, OBD-II, UDS (DID reads and writes, NRCs,
session-dependent access, SecurityAccess lockout), SecOC, and each attack. The suite runs in GitHub
Actions on every push: the workflow loads `vcan`, builds the ECU and runs
pytest. See [.github/workflows/ci.yml](.github/workflows/ci.yml).

## Disclaimer

This is a learning lab on a virtual bus. The weak mechanisms and planted bugs
exist so they can be attacked. Do not run the attack tools against vehicles or
networks you do not own.
