#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <vector>

// Minimal UDS (ISO 14229) server.
namespace uds {

using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;

// Service IDs (SID).
constexpr std::uint8_t kSidSessionControl = 0x10;
constexpr std::uint8_t kSidReadDataById = 0x22;
constexpr std::uint8_t kSidTesterPresent = 0x3E;
constexpr std::uint8_t kNegativeResponse = 0x7F;
constexpr std::uint8_t kPositiveOffset = 0x40;
constexpr std::uint8_t kSuppressPositiveResponse = 0x80;  // bit 7 of a sub-function

// Negative Response Codes (NRC).
namespace nrc {
constexpr std::uint8_t kServiceNotSupported = 0x11;
constexpr std::uint8_t kSubFunctionNotSupported = 0x12;
constexpr std::uint8_t kIncorrectLength = 0x13;
constexpr std::uint8_t kRequestOutOfRange = 0x31;
}  // namespace nrc

// Data Identifiers (DID).
constexpr std::uint16_t kDidEcuSerial = 0xF18C;
constexpr std::uint16_t kDidVin = 0xF190;
constexpr std::uint16_t kDidOdometer = 0x0101;  // custom, 4 bytes, km

enum class Session : std::uint8_t { Default = 0x01, Extended = 0x03 };

// S3: without any request for this long, fall back to the default session.
constexpr auto kS3Timeout = std::chrono::seconds(5);

class Server {
public:
    // Handles one complete request. Returns the response to send,
    // or std::nullopt when nothing must be sent.
    std::optional<Bytes> handle(const Bytes& request, Clock::time_point now);

    // Call regularly. Returns true if the S3 timer expired just now.
    bool tick(Clock::time_point now);

    Session session() const { return session_; }

private:
    std::optional<Bytes> session_control(const Bytes& request);
    Bytes read_data_by_id(const Bytes& request) const;
    std::optional<Bytes> tester_present(const Bytes& request);

    Session session_ = Session::Default;
    Clock::time_point last_request_{};
    std::uint32_t odometer_km_ = 123456;
};

// Builds [0x7F, SID, NRC].
Bytes negative_response(std::uint8_t sid, std::uint8_t code);

}  // namespace uds
