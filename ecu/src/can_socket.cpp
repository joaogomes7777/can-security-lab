#include "can_socket.hpp"

#include <net/if.h>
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
