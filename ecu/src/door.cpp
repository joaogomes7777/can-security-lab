#include "door.hpp"

#include "secoc.hpp"

#include <cstring>
#include <vector>

namespace door {
namespace {

bool apply(bool& locked, std::uint8_t cmd) {
    if (cmd == kCmdLock) {
        locked = true;
        return true;
    }
    if (cmd == kCmdUnlock) {
        locked = false;
        return true;
    }
    return false;  // unknown command
}

// A counter is "newer" if it advanced by 1..127 (wrapping), so an old
// (replayed) counter is rejected.
bool is_newer(std::uint8_t counter, std::uint8_t last) {
    const std::uint8_t diff = static_cast<std::uint8_t>(counter - last);
    return diff != 0 && diff < 128;
}

}  // namespace

Result Controller::handle_plain(const can_frame& frame) {
    if (frame.len < 1) {
        return {false, "empty"};
    }
    if (!apply(locked_, frame.data[0])) {
        return {false, "unknown cmd"};
    }
    return {true, "applied (NO AUTH)"};
}

Result Controller::handle_secure(const can_frame& frame) {
    if (frame.len != 2 + secoc::kMacLen) {
        return {false, "bad length"};
    }
    const std::uint8_t cmd = frame.data[0];
    const std::uint8_t counter = frame.data[1];

    // The MAC covers the ID, the command and the freshness counter.
    const std::vector<std::uint8_t> signed_bytes = {
        static_cast<std::uint8_t>(kSecureCmdId >> 8),
        static_cast<std::uint8_t>(kSecureCmdId & 0xFF), cmd, counter};
    const auto expected = secoc::mac(signed_bytes);

    if (std::memcmp(expected.data(), &frame.data[2], secoc::kMacLen) != 0) {
        return {false, "bad MAC (spoofed)"};
    }
    if (have_counter_ && !is_newer(counter, last_counter_)) {
        return {false, "stale counter (replay)"};
    }
    if (!apply(locked_, cmd)) {
        return {false, "unknown cmd"};
    }
    last_counter_ = counter;
    have_counter_ = true;
    return {true, "applied (authenticated)"};
}

}  // namespace door
