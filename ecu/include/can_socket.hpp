#pragma once

#include <linux/can.h>

#include <chrono>
#include <optional>
#include <string>
#include <vector>

// RAII wrapper around a raw SocketCAN socket.
// The socket is opened in the constructor and closed in the destructor,
// so it can never leak, even if an exception is thrown.
class CanSocket {
public:
    explicit CanSocket(const std::string& ifname);
    ~CanSocket();

    // A socket has exactly one owner: copying would lead to a double close().
    CanSocket(const CanSocket&) = delete;
    CanSocket& operator=(const CanSocket&) = delete;

    int fd() const { return fd_; }

    void send(const can_frame& frame);

    // Waits up to `timeout` for one frame.
    // Returns std::nullopt if nothing arrived (or a signal interrupted the wait).
    std::optional<can_frame> receive(std::chrono::milliseconds timeout);

    // Asks the kernel to deliver only frames matching these filters.
    void set_filters(const std::vector<can_filter>& filters);

private:
    int fd_ = -1;
};
