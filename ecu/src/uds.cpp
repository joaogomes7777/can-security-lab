#include "uds.hpp"

#include <string>
#include <cstring>

namespace uds {
namespace {

const std::string kVin = "JG0CANLAB00000001";      // 17 characters
const std::string kEcuSerial = "CANLAB-ECU-0001";

std::uint8_t positive(std::uint8_t sid) {
    return static_cast<std::uint8_t>(sid + kPositiveOffset);
}

}  // namespace

Bytes negative_response(std::uint8_t sid, std::uint8_t code) {
    return {kNegativeResponse, sid, code};
}

Server::Server() : rng_(std::random_device{}()) {}

std::optional<Bytes> Server::handle(const Bytes& request, Clock::time_point now) {
    if (request.empty()) {
        return std::nullopt;
    }
    last_request_ = now;  // any request keeps the session alive

    const std::uint8_t sid = request[0];
    switch (sid) {
        case kSidSessionControl:
            return session_control(request);
        case kSidReadDataById:
            return read_data_by_id(request);
        case kSidSecurityAccess:
            return security_access(request, now);
        case kSidWriteDataById:
            return write_data_by_id(request);
        case kSidTesterPresent:
            return tester_present(request);
#ifdef CANLAB_VULNERABLE
        case kSidReadMemByIndex:
            return read_memory_by_index(request);
        case kSidDiagEcho:
            return diag_echo(request);
#endif
        default:
            return negative_response(sid, nrc::kServiceNotSupported);
    }
}

bool Server::tick(Clock::time_point now) {
    if (session_ != Session::Default && now - last_request_ > kS3Timeout) {
        session_ = Session::Default;
        lock();
        return true;
    }
    return false;
}

void Server::lock() {
    unlocked_ = false;
    pending_seed_.reset();
}

// 10 xx: DiagnosticSessionControl
std::optional<Bytes> Server::session_control(const Bytes& request) {
    if (request.size() != 2) {
        return negative_response(kSidSessionControl, nrc::kIncorrectLength);
    }
    const bool suppress = (request[1] & kSuppressPositiveResponse) != 0;
    const std::uint8_t sub = request[1] & 0x7F;

    switch (sub) {
        case static_cast<std::uint8_t>(Session::Default):
            session_ = Session::Default;
            break;
        case static_cast<std::uint8_t>(Session::Extended):
            session_ = Session::Extended;
            break;
        default:
            return negative_response(kSidSessionControl, nrc::kSubFunctionNotSupported);
    }
    lock();  // every session change drops the security unlock

    if (suppress) {
        return std::nullopt;
    }
    // P2 = 0x0032 (50 ms), P2* = 0x01F4 (500 x 10 ms = 5 s)
    return Bytes{positive(kSidSessionControl), sub, 0x00, 0x32, 0x01, 0xF4};
}

// 22 DID_hi DID_lo: ReadDataByIdentifier (one DID per request)
Bytes Server::read_data_by_id(const Bytes& request) const {
    if (request.size() != 3) {
        return negative_response(kSidReadDataById, nrc::kIncorrectLength);
    }
    const auto did = static_cast<std::uint16_t>((request[1] << 8) | request[2]);  // big-endian
    Bytes response{positive(kSidReadDataById), request[1], request[2]};

    switch (did) {
        case kDidVin:
            response.insert(response.end(), kVin.begin(), kVin.end());
            return response;
        case kDidEcuSerial:
            response.insert(response.end(), kEcuSerial.begin(), kEcuSerial.end());
            return response;
        case kDidOdometer:  // 4 bytes, big-endian
            response.push_back(static_cast<std::uint8_t>(odometer_km_ >> 24));
            response.push_back(static_cast<std::uint8_t>(odometer_km_ >> 16));
            response.push_back(static_cast<std::uint8_t>(odometer_km_ >> 8));
            response.push_back(static_cast<std::uint8_t>(odometer_km_));
            return response;
        default:
            return negative_response(kSidReadDataById, nrc::kRequestOutOfRange);
    }
}

// 27 01: requestSeed  |  27 02 KK KK: sendKey
Bytes Server::security_access(const Bytes& request, Clock::time_point now) {
    if (session_ == Session::Default) {
        return negative_response(kSidSecurityAccess, nrc::kServiceNotSupportedInSession);
    }
    if (request.size() < 2) {
        return negative_response(kSidSecurityAccess, nrc::kIncorrectLength);
    }
    if (now < locked_until_) {
        return negative_response(kSidSecurityAccess, nrc::kTimeDelayNotExpired);
    }

    const std::uint8_t sub = request[1];

    if (sub == 0x01) {  // requestSeed
        if (request.size() != 2) {
            return negative_response(kSidSecurityAccess, nrc::kIncorrectLength);
        }
        if (unlocked_) {
            return Bytes{positive(kSidSecurityAccess), 0x01, 0x00, 0x00};  // 0000 = already unlocked
        }
        std::uniform_int_distribution<int> dist(1, 0xFFFF);  // never 0
        const auto seed = static_cast<std::uint16_t>(dist(rng_));
        pending_seed_ = seed;
        return Bytes{positive(kSidSecurityAccess), 0x01,
                     static_cast<std::uint8_t>(seed >> 8),
                     static_cast<std::uint8_t>(seed & 0xFF)};
    }

    if (sub == 0x02) {  // sendKey
        if (request.size() != 4) {
            return negative_response(kSidSecurityAccess, nrc::kIncorrectLength);
        }
        if (!pending_seed_) {
            return negative_response(kSidSecurityAccess, nrc::kRequestSequenceError);
        }
        const auto key = static_cast<std::uint16_t>((request[2] << 8) | request[3]);
        const auto expected = static_cast<std::uint16_t>(*pending_seed_ ^ kSecuritySecret);
        pending_seed_.reset();  // a seed can be used only once

        if (key == expected) {
            unlocked_ = true;
            failed_attempts_ = 0;
            return Bytes{positive(kSidSecurityAccess), 0x02};
        }
        if (++failed_attempts_ >= kMaxKeyAttempts) {
            failed_attempts_ = 0;
            locked_until_ = now + kLockoutDelay;
            return negative_response(kSidSecurityAccess, nrc::kExceededAttempts);
        }
        return negative_response(kSidSecurityAccess, nrc::kInvalidKey);
    }

    return negative_response(kSidSecurityAccess, nrc::kSubFunctionNotSupported);
}

// 2E DID_hi DID_lo data...: WriteDataByIdentifier (only the odometer)
Bytes Server::write_data_by_id(const Bytes& request) {
    if (session_ == Session::Default) {
        return negative_response(kSidWriteDataById, nrc::kServiceNotSupportedInSession);
    }
    if (request.size() < 3) {
        return negative_response(kSidWriteDataById, nrc::kIncorrectLength);
    }
    const auto did = static_cast<std::uint16_t>((request[1] << 8) | request[2]);
    if (did != kDidOdometer) {
        return negative_response(kSidWriteDataById, nrc::kRequestOutOfRange);
    }
    if (!unlocked_) {
        return negative_response(kSidWriteDataById, nrc::kSecurityAccessDenied);
    }
    if (request.size() != 7) {  // SID + 2 DID + 4 data bytes
        return negative_response(kSidWriteDataById, nrc::kIncorrectLength);
    }
    odometer_km_ = (static_cast<std::uint32_t>(request[3]) << 24) |
                   (static_cast<std::uint32_t>(request[4]) << 16) |
                   (static_cast<std::uint32_t>(request[5]) << 8) |
                   static_cast<std::uint32_t>(request[6]);
    return Bytes{positive(kSidWriteDataById), request[1], request[2]};
}

// 3E 00: TesterPresent ("I'm still here")
std::optional<Bytes> Server::tester_present(const Bytes& request) {
    if (request.size() != 2) {
        return negative_response(kSidTesterPresent, nrc::kIncorrectLength);
    }
    const bool suppress = (request[1] & kSuppressPositiveResponse) != 0;
    if ((request[1] & 0x7F) != 0x00) {
        return negative_response(kSidTesterPresent, nrc::kSubFunctionNotSupported);
    }
    if (suppress) {
        return std::nullopt;
    }
    return Bytes{positive(kSidTesterPresent), 0x00};
}


#ifdef CANLAB_VULNERABLE

// 23 <index>: read a byte from a small calibration table.
// BUG (planted): the index from the request is used WITHOUT a bounds check,
// so a large index reads past the end of the array (global-buffer-overflow).
Bytes Server::read_memory_by_index(const Bytes& request) {
    if (request.size() != 2) {
        return negative_response(kSidReadMemByIndex, nrc::kIncorrectLength);
    }
    // 4-byte calibration table on the heap.
    auto* calibration = new std::uint8_t[4]{0x11, 0x22, 0x33, 0x44};
    const std::uint8_t index = request[1];           // attacker-controlled
    const std::uint8_t value = calibration[index];   // <-- no bounds check!
    delete[] calibration;
    return Bytes{static_cast<std::uint8_t>(kSidReadMemByIndex + kPositiveOffset),
                 index, value};
}

// BF <len> <bytes...>: echo the first <len> bytes back.
// BUG (planted): <len> from the request is trusted and used to copy into a
// fixed 4-byte heap buffer, overflowing it when len > 4 (heap-buffer-overflow).
Bytes Server::diag_echo(const Bytes& request) {
    if (request.size() < 2) {
        return negative_response(kSidDiagEcho, nrc::kIncorrectLength);
    }
    const std::uint8_t len = request[1];          // attacker-controlled
    auto* buffer = new std::uint8_t[4];
    std::memcpy(buffer, request.data() + 2, len); // <-- overflow when len > 4!
    Bytes out{static_cast<std::uint8_t>(kSidDiagEcho + kPositiveOffset)};
    out.insert(out.end(), buffer, buffer + 4);
    delete[] buffer;
    return out;
}
#endif

}  // namespace uds
