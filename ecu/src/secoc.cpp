#include "secoc.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <stdexcept>

namespace secoc {

std::array<std::uint8_t, kMacLen> mac(const std::vector<std::uint8_t>& data) {
    unsigned char full[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (HMAC(EVP_sha256(), kKey.data(), static_cast<int>(kKey.size()),
             data.data(), data.size(), full, &len) == nullptr ||
        len < kMacLen) {
        throw std::runtime_error("HMAC failed");
    }
    std::array<std::uint8_t, kMacLen> out{};
    for (std::size_t i = 0; i < kMacLen; ++i) {
        out[i] = full[i];
    }
    return out;
}

}  // namespace secoc
