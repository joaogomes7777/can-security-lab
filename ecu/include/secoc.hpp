#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

// Minimal SecOC-style message authentication (AUTOSAR SecOC, simplified).
//
// A protected message carries a freshness counter and a truncated MAC.
// The MAC is HMAC-SHA256 over (id, payload, counter) using a shared 128-bit
// key. Watching the bus reveals nothing about the key, so an attacker cannot
// forge a valid MAC -- unlike the weak seed^secret, where one capture was
// enough.
namespace secoc {

// 128-bit shared key. In a real ECU this is provisioned securely and NEVER
// travels on the bus. The attacker does not have it. (This is a lab constant.)
constexpr std::array<std::uint8_t, 16> kKey = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};

constexpr std::size_t kMacLen = 3;  // truncated MAC: 24 bits on the bus

// First kMacLen bytes of HMAC-SHA256(kKey, data).
std::array<std::uint8_t, kMacLen> mac(const std::vector<std::uint8_t>& data);

}  // namespace secoc
