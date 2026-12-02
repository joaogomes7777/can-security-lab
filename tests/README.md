# Black-box tests

These tests talk to the ECU only over the virtual CAN bus, like a real
diagnostic tester would. Each test starts a fresh ECU process.

## Run locally

```bash
# vcan0 must exist (the systemd unit creates it at boot)
cmake --build build/ecu
source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -v
```

Stop any manually-started ECU first, or it will share the bus with the
one the tests start.
