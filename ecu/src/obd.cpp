#include "obd.hpp"

#include <algorithm>
#include <cmath>

namespace obd {
namespace {

std::uint8_t clamp_u8(double value) {
    return static_cast<std::uint8_t>(std::clamp(std::round(value), 0.0, 255.0));
}

}  // namespace

std::optional<std::vector<std::uint8_t>> handle_service01(
    const std::vector<std::uint8_t>& request, const VehicleState& state) {
    // Exactly [0x01, PID]. Validate the size BEFORE reading the bytes.
    if (request.size() != 2 || request[0] != kServiceCurrentData) {
        return std::nullopt;
    }

    const std::uint8_t pid = request[1];
    std::vector<std::uint8_t> response{
        static_cast<std::uint8_t>(kServiceCurrentData + kPositiveResponseOffset), pid};

    switch (pid) {
        case kPidSupported01To20:
            // Bitmap: PID n is bit (31 - (n-1)). Here: 0x05, 0x0C, 0x0D.
            response.insert(response.end(), {0x08, 0x18, 0x00, 0x00});
            return response;

        case kPidCoolantTemp:  // A - 40 = degC
            response.push_back(clamp_u8(state.coolant_c + 40.0));
            return response;

        case kPidEngineRpm: {  // (256*A + B) / 4 = rpm, big-endian!
            const auto raw = static_cast<std::uint16_t>(
                std::clamp(std::round(state.engine_rpm * 4.0), 0.0, 65535.0));
            response.push_back(static_cast<std::uint8_t>(raw >> 8));
            response.push_back(static_cast<std::uint8_t>(raw & 0xFF));
            return response;
        }

        case kPidVehicleSpeed:  // A = km/h
            response.push_back(clamp_u8(state.speed_kmh));
            return response;

        default:
            return std::nullopt;
    }
}

}  // namespace obd
