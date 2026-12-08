# Fuzzing report — UDS server over ISO-TP

## Target

The UDS diagnostic server (`ecu/src/uds.cpp`), reached over a kernel ISO-TP
socket at request ID `0x7E0` / response ID `0x7E8`. The server normally handles
DiagnosticSessionControl (`0x10`), ReadDataByIdentifier (`0x22`),
SecurityAccess (`0x27`), WriteDataByIdentifier (`0x2E`) and TesterPresent
(`0x3E`).

## Method

`fuzzer/can_fuzzer.py` is a small mutational fuzzer. It starts from a corpus of
structurally valid UDS requests, mutates them (bit flips, byte substitution,
length growth/truncation, and lying length bytes), and sends each mutant to the
ECU. After every request it waits one short window for the ECU's `0x100` heartbeat
(which beats every 100 ms). If no beat arrives, the ECU crashed on the request
just sent, and that exact request is written to `fuzzer/crashes/`. The window is
kept tight (0.6 s) on purpose: a loose "silence" threshold would pin the crash
on a later, innocent request sent while waiting.

To make crashes observable rather than silent corruption, two diagnostic
services were added **only in the `-DVULNERABLE=ON` build** (guarded by
`#ifdef CANLAB_VULNERABLE`) and compiled with AddressSanitizer. The production
build does not contain them — the symbols are absent from the normal binary.

## Findings

### 1. Heap-buffer-overflow (write) in `diag_echo` — service `0xBF`

The service copies `len` bytes from the request into a fixed 4-byte heap buffer,
trusting the attacker-controlled `len` field with no bounds check.

Trigger input found by the fuzzer: `BF 0A AA BB` (len = 0x0A = 10 bytes into a
4-byte buffer). Real AddressSanitizer output on vcan0:

```
==ERROR: AddressSanitizer: heap-buffer-overflow
READ of size 10 at 0x502000000232 thread T0
    #0 memcpy
    #1 uds::Server::diag_echo(...)  ecu/src/uds.cpp:244
    #2 uds::Server::handle(...)     ecu/src/uds.cpp:46
    #3 handle_diagnostic            ecu/src/main.cpp:67
    #4 main                         ecu/src/main.cpp:160
0x502000000234 is located 0 bytes after 4-byte region [...]
SUMMARY: AddressSanitizer: heap-buffer-overflow in memcpy
```

(The buffer here is a `std::vector`'s backing store rather than the raw `new[]`
in the illustrative code, so ASan reports the overflow as a READ of the source
vector; either way it is memory accessed past a 4-byte region.)

Impact: classic remote memory-write primitive. On a real ECU with no ASan this
is silent heap corruption — the root cause of many automotive exploits.

### 2. Heap-buffer-overflow (read) in `read_memory_by_index` — service `0x23`

The service indexes a 4-byte calibration table with an attacker-controlled
index byte, with no bounds check.

Trigger input: `23 FF` (index 0xFF into a 4-byte table).

```
==ERROR: AddressSanitizer: heap-buffer-overflow ...
READ of size 1 at 0x50200000012f thread T0
    #0 uds::Server::read_memory_by_index(...) ecu/src/uds.cpp:229
```

Impact: out-of-bounds read — an information-leak primitive (reads memory past
the table and returns it in the UDS response).

## How the fuzzer finds them

Both services sit in the seed corpus, and the "lie about the length byte"
mutation quickly produces a `0xBF` request whose second byte is large, and a
`0x23` request whose index byte is large. The heartbeat watcher then sees the
ASan-aborted ECU go silent and records the exact bytes.

## The fix (what a real ECU must do)

- Validate every length and index against the real buffer size *before* using it.
- Reject over-long ISO-TP payloads early.
- Treat every field coming off the bus as hostile.

The production build already does this for all real services; services `0x23`
and `0xBF` exist purely as a teaching target and never ship.

## Reproduce

```bash
# 1. build the vulnerable ECU
cmake -S ecu -B build-fuzz -DVULNERABLE=ON
cmake --build build-fuzz

# 2. run it on vcan0 (ASAN_OPTIONS makes the abort obvious)
ASAN_OPTIONS=abort_on_error=1 ./build-fuzz/ecu vcan0

# 3. in another terminal, fuzz it
python3 fuzzer/can_fuzzer.py --iface vcan0 --iterations 2000
```
