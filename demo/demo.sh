#!/usr/bin/env bash
# A scripted ~1 minute tour of the lab, meant to be recorded with asciinema:
#   asciinema rec -c ./demo/demo.sh docs/demo.cast
#
# Needs: vcan0 up, both ECU builds (build/ecu/ecu and build-fuzz/ecu),
# and the Python venv active.
set -u
cd "$(dirname "$0")/.."
IFACE=${1:-vcan0}

say()  { printf '\n\033[1;36m# %s\033[0m\n' "$*"; sleep 1.5; }
show() { printf '\033[1;32m$\033[0m %s\n' "$*"; sleep 0.8; }
cleanup() { kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; }
trap cleanup EXIT

clear
say "CAN Security Lab: a C++ ECU on a virtual CAN bus, tested from Python"
show "./build/ecu/ecu $IFACE &"
./build/ecu/ecu "$IFACE" >/dev/null 2>&1 &
ECU=$!
sleep 1

say "1. Periodic frames, decoded with the DBC file"
show "candump -n 8 $IFACE | python3 -m cantools decode -s dbc/vehicle.dbc"
candump -n 8 "$IFACE" | python3 -m cantools decode -s dbc/vehicle.dbc
sleep 2

say "2. UDS over ISO-TP: read the VIN (ReadDataByIdentifier F190)"
show "python3 tools/uds_client.py $IFACE"
printf 'uds> 22 F1 90\n'
printf '22 F1 90\n' | python3 tools/uds_client.py "$IFACE" 2>/dev/null \
    | sed 's/uds> //g' | grep '^  '
sleep 2

say "3. Attack: spoof the vehicle speed. A frequency IDS raises the alarm"
show "python3 defender/ids.py $IFACE 3 1 &"
python3 -u defender/ids.py "$IFACE" 3 1 &
IDS=$!
sleep 3.5
show "python3 attacker/spoof_speed.py $IFACE 250 3"
python3 -u attacker/spoof_speed.py "$IFACE" 250 3
sleep 1.5
kill "$IDS" 2>/dev/null; wait "$IDS" 2>/dev/null

say "4. Fuzzing UDS against the build with planted bugs + AddressSanitizer"
kill "$ECU" 2>/dev/null; wait "$ECU" 2>/dev/null
rm -rf fuzzer/crashes
show "ASAN_OPTIONS=abort_on_error=1 ./build-fuzz/ecu $IFACE &"
ASAN_OPTIONS=abort_on_error=1 ./build-fuzz/ecu "$IFACE" >/dev/null 2>/tmp/asan.log &
disown  # the crash is the point: don't let bash print "Aborted (core dumped)"
sleep 1
show "python3 fuzzer/can_fuzzer.py --iface $IFACE --iterations 500"
timeout 6 python3 -u fuzzer/can_fuzzer.py --iface "$IFACE" --iterations 500
show "grep -A3 'ERROR: AddressSanitizer' /tmp/asan.log"
# trim addresses and long paths so the trace fits the recording
grep -m1 -A3 "ERROR: AddressSanitizer" /tmp/asan.log | sed -E \
    -e 's/ on address.*//' -e 's/ at 0x[0-9a-f]+//' -e 's/0x[0-9a-f]+ in //' \
    -e 's/\(std::vector<.*> const&\)/(...)/' -e "s#$PWD/##" \
    -e 's#/usr/include/x86_64-linux-gnu/bits/##'

say "Done: the fuzzer pinned a heap-buffer-overflow to one exact UDS request."
sleep 2
