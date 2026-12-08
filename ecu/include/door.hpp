#pragma once

#include <linux/can.h>

#include <cstdint>

// Door lock controller, with an insecure and a SecOC-protected command.
namespace door {

constexpr canid_t kPlainCmdId = 0x3E0;   // UNAUTHENTICATED (the vulnerable one)
constexpr canid_t kSecureCmdId = 0x3F0;  // SecOC-protected

constexpr std::uint8_t kCmdLock = 0x01;
constexpr std::uint8_t kCmdUnlock = 0x02;

struct Result {
    bool accepted;
    const char* reason;
};

class Controller {
public:
    bool locked() const { return locked_; }

    // 0x3E0: [cmd]. No checks at all -- the insecure baseline.
    Result handle_plain(const can_frame& frame);

    // 0x3F0: [cmd][counter][mac0][mac1][mac2]. Checks the MAC, then freshness.
    Result handle_secure(const can_frame& frame);

private:
    bool locked_ = true;
    std::uint8_t last_counter_ = 0;
    bool have_counter_ = false;
};

}  // namespace door
