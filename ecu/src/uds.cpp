#include "uds.hpp"

#include <string>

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
        case kSidTesterPresent:
            return tester_present(request);
        default:
            return negative_response(sid, nrc::kServiceNotSupported);
    }
}

bool Server::tick(Clock::time_point now) {
    if (session_ != Session::Default && now - last_request_ > kS3Timeout) {
        session_ = Session::Default;
        return true;
    }
    return false;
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

}  // namespace uds
