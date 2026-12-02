#pragma once

#include <linux/can.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// RAII wrapper around a kernel ISO-TP socket (ISO 15765-2).
// The kernel does segmentation, reassembly and flow control:
// this class only ever sees complete messages (up to 4095 bytes).
class IsoTpSocket {
public:
    IsoTpSocket(const std::string& ifname, canid_t rx_id, canid_t tx_id);
    ~IsoTpSocket();

    IsoTpSocket(const IsoTpSocket&) = delete;
    IsoTpSocket& operator=(const IsoTpSocket&) = delete;

    int fd() const { return fd_; }

    // Returns false (and logs) on failure instead of throwing:
    // a misbehaving tester must never be able to crash the ECU.
    bool send(const std::vector<std::uint8_t>& payload);

    // Reads one complete message. Call it only when poll() says the
    // socket is readable. Returns std::nullopt on a protocol error.
    std::optional<std::vector<std::uint8_t>> receive();

private:
    int fd_ = -1;
};
