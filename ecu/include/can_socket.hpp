#pragma once

#include <linux/can.h>

#include <string>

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

    void send(const can_frame& frame);

private:
    int fd_ = -1;
};
