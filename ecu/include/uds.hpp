#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <random>
#include <vector>

// Minimal UDS (ISO 14229) server.
namespace uds {

using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;

// Service IDs (SID).
constexpr std::uint8_t kSidSessionControl = 0x10;
constexpr std::uint8_t kSidReadDataById = 0x22;
constexpr std::uint8_t kSidSecurityAccess = 0x27;
constexpr std::uint8_t kSidWriteDataById = 0x2E;
constexpr std::uint8_t kSidTesterPresent = 0x3E;
#ifdef CANLAB_VULNERABLE
constexpr std::uint8_t kSidReadMemByIndex = 0x23;  // (bug) read memory by index
constexpr std::uint8_t kSidDiagEcho = 0xBF;        // (bug) echo payload
#endif
constexpr std::uint8_t kNegativeResponse = 0x7F;
constexpr std::uint8_t kPositiveOffset = 0x40;
constexpr std::uint8_t kSuppressPositiveResponse = 0x80;  // bit 7 of a sub-function

// Negative Response Codes (NRC).
namespace nrc {
constexpr std::uint8_t kServiceNotSupported = 0x11;
constexpr std::uint8_t kSubFunctionNotSupported = 0x12;
constexpr std::uint8_t kIncorrectLength = 0x13;
constexpr std::uint8_t kRequestSequenceError = 0x24;
constexpr std::uint8_t kRequestOutOfRange = 0x31;
constexpr std::uint8_t kSecurityAccessDenied = 0x33;
constexpr std::uint8_t kInvalidKey = 0x35;
constexpr std::uint8_t kExceededAttempts = 0x36;
constexpr std::uint8_t kTimeDelayNotExpired = 0x37;
constexpr std::uint8_t kServiceNotSupportedInSession = 0x7F;
}  // namespace nrc

// Data Identifiers (DID).
constexpr std::uint16_t kDidEcuSerial = 0xF18C;
constexpr std::uint16_t kDidVin = 0xF190;
constexpr std::uint16_t kDidOdometer = 0x0101;  // custom, 4 bytes, km, writable

enum class Session : std::uint8_t { Default = 0x01, Extended = 0x03 };

// S3: without any request for this long, fall back to the default session.
constexpr auto kS3Timeout = std::chrono::seconds(5);

// SecurityAccess. !!! INSECURE ON PURPOSE (this is a security lab) !!!
// key = seed XOR secret: seeing ONE seed/key pair reveals the secret.
constexpr std::uint16_t kSecuritySecret = 0x1234;
constexpr int kMaxKeyAttempts = 3;
constexpr auto kLockoutDelay = std::chrono::seconds(10);

class Server {
public:
    Server();

    // Handles one complete request. Returns the response to send,
    // or std::nullopt when nothing must be sent.
    std::optional<Bytes> handle(const Bytes& request, Clock::time_point now);

    // Call regularly. Returns true if the S3 timer expired just now.
    bool tick(Clock::time_point now);

    Session session() const { return session_; }
    bool unlocked() const { return unlocked_; }

private:
    std::optional<Bytes> session_control(const Bytes& request);
    Bytes read_data_by_id(const Bytes& request) const;
    Bytes security_access(const Bytes& request, Clock::time_point now);
    Bytes write_data_by_id(const Bytes& request);
    std::optional<Bytes> tester_present(const Bytes& request);
    void lock();  // forget the unlock and any pending seed
#ifdef CANLAB_VULNERABLE
    Bytes read_memory_by_index(const Bytes& request);  // BUG: planted on purpose
    Bytes diag_echo(const Bytes& request);             // BUG: planted on purpose
#endif

    Session session_ = Session::Default;
    Clock::time_point last_request_{};
    std::uint32_t odometer_km_ = 123456;

    bool unlocked_ = false;
    std::optional<std::uint16_t> pending_seed_;
    int failed_attempts_ = 0;
    Clock::time_point locked_until_{};
    std::mt19937 rng_;
};

// Builds [0x7F, SID, NRC].
Bytes negative_response(std::uint8_t sid, std::uint8_t code);

}  // namespace uds
