#include "isotp_socket.hpp"

#include <linux/can/isotp.h>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <stdexcept>

namespace {

constexpr std::size_t kMaxMessage = 4095;  // ISO-TP limit on classic CAN

[[noreturn]] void throw_errno(const std::string& what, int err) {
    throw std::runtime_error(what + ": " + std::strerror(err));
}

}  // namespace

IsoTpSocket::IsoTpSocket(const std::string& ifname, canid_t rx_id, canid_t tx_id) {
    fd_ = ::socket(PF_CAN, SOCK_DGRAM, CAN_ISOTP);
    if (fd_ < 0) {
        throw_errno("socket(CAN_ISOTP)", errno);
    }

    // Pad every frame we send to 8 bytes with 0x00, like real ECUs do.
    can_isotp_options opts{};
    opts.flags = CAN_ISOTP_TX_PADDING;
    opts.txpad_content = 0x00;

    sockaddr_can addr{};
    addr.can_family = AF_CAN;
    addr.can_ifindex = static_cast<int>(::if_nametoindex(ifname.c_str()));
    addr.can_addr.tp.rx_id = rx_id;  // we listen here
    addr.can_addr.tp.tx_id = tx_id;  // we answer (and send Flow Control) here

    if (::setsockopt(fd_, SOL_CAN_ISOTP, CAN_ISOTP_OPTS, &opts, sizeof(opts)) < 0 ||
        addr.can_ifindex == 0 ||
        ::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        const int err = errno;
        ::close(fd_);
        throw_errno("cannot open ISO-TP socket on " + ifname, err);
    }
}

IsoTpSocket::~IsoTpSocket() {
    if (fd_ >= 0) {
        ::close(fd_);
    }
}

bool IsoTpSocket::send(const std::vector<std::uint8_t>& payload) {
    const ssize_t n = ::write(fd_, payload.data(), payload.size());
    if (n != static_cast<ssize_t>(payload.size())) {
        std::cerr << "isotp send failed: " << std::strerror(errno) << '\n';
        return false;
    }
    return true;
}

std::optional<std::vector<std::uint8_t>> IsoTpSocket::receive() {
    std::array<std::uint8_t, kMaxMessage> buffer{};
    const ssize_t n = ::read(fd_, buffer.data(), buffer.size());
    if (n < 0) {
        // e.g. ECOMM (timeout) or EILSEQ (wrong sequence number) when the
        // other side sends broken ISO-TP. Log it and carry on.
        if (errno != EINTR && errno != EAGAIN) {
            std::cerr << "isotp receive error: " << std::strerror(errno) << '\n';
        }
        return std::nullopt;
    }
    return std::vector<std::uint8_t>(buffer.begin(), buffer.begin() + n);
}
