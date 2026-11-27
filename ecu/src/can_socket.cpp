#include "can_socket.hpp"

#include <linux/can/raw.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>

namespace {

[[noreturn]] void throw_errno(const std::string& what, int err) {
    throw std::runtime_error(what + ": " + std::strerror(err));
}

}  // namespace

CanSocket::CanSocket(const std::string& ifname) {
    fd_ = ::socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (fd_ < 0) {
        throw_errno("socket", errno);
    }

    sockaddr_can addr{};
    addr.can_family = AF_CAN;
    addr.can_ifindex = static_cast<int>(::if_nametoindex(ifname.c_str()));

    if (addr.can_ifindex == 0 ||
        ::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        // If a constructor throws, the destructor never runs:
        // we must release the socket ourselves before throwing.
        const int err = errno;
        ::close(fd_);
        throw_errno("cannot bind to " + ifname, err);
    }
}

CanSocket::~CanSocket() {
    if (fd_ >= 0) {
        ::close(fd_);
    }
}

void CanSocket::send(const can_frame& frame) {
    const ssize_t n = ::write(fd_, &frame, sizeof(frame));
    if (n != static_cast<ssize_t>(sizeof(frame))) {
        throw_errno("write", errno);
    }
}

std::optional<can_frame> CanSocket::receive(std::chrono::milliseconds timeout) {
    pollfd pfd{};
    pfd.fd = fd_;
    pfd.events = POLLIN;  // "tell me when there is something to read"

    const int ready = ::poll(&pfd, 1, static_cast<int>(timeout.count()));
    if (ready < 0) {
        if (errno == EINTR) {
            return std::nullopt;  // interrupted by Ctrl+C: not an error
        }
        throw_errno("poll", errno);
    }
    if (ready == 0) {
        return std::nullopt;  // timeout, nothing arrived
    }

    can_frame frame{};
    const ssize_t n = ::read(fd_, &frame, sizeof(frame));
    if (n < 0) {
        throw_errno("read", errno);
    }
    if (n != static_cast<ssize_t>(sizeof(frame))) {
        return std::nullopt;  // not a classic CAN frame: ignore it
    }
    return frame;
}

void CanSocket::set_filters(const std::vector<can_filter>& filters) {
    const auto size = static_cast<socklen_t>(filters.size() * sizeof(can_filter));
    if (::setsockopt(fd_, SOL_CAN_RAW, CAN_RAW_FILTER, filters.data(), size) < 0) {
        throw_errno("setsockopt(CAN_RAW_FILTER)", errno);
    }
}
