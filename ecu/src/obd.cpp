#include "obd.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <initializer_list>

namespace obd {
namespace {

std::uint8_t clamp_u8(double value) {
    return static_cast<std::uint8_t>(std::clamp(std::round(value), 0.0, 255.0));
}

// Builds "[len] 41 PID data..." padded to 8 bytes, as OBD-II expects.
can_frame make_response(std::uint8_t pid, std::initializer_list<std::uint8_t> data) {
    can_frame frame{};  // zeroed: padding bytes are 0x00
    frame.can_id = kResponseId;
    frame.len = 8;
    frame.data[0] = static_cast<std::uint8_t>(2 + data.size());  // bytes that follow
    frame.data[1] = kServiceCurrentData + kPositiveResponseOffset;
    frame.data[2] = pid;
    std::copy(data.begin(), data.end(), &frame.data[3]);
    return frame;
}

}  // namespace

std::optional<can_frame> handle_request(const can_frame& request,
                                        const VehicleState& state) {
    // 1. Only standard 11-bit data frames sent to us.
    const bool is_standard_data =
        (request.can_id & (CAN_EFF_FLAG | CAN_RTR_FLAG | CAN_ERR_FLAG)) == 0;
    const canid_t id = request.can_id & CAN_SFF_MASK;
    if (!is_standard_data ||
        (id != kFunctionalRequestId && id != kPhysicalRequestId)) {
        return std::nullopt;
    }

    // 2. Validate the frame BEFORE reading its bytes.
    //    data[0] says how many bytes follow; it must fit inside `len`.
    if (request.len < 3) {
        return std::nullopt;
    }
    const std::uint8_t payload_len = request.data[0];
    if (payload_len < 2 || payload_len > 7 || payload_len >= request.len) {
        return std::nullopt;
    }

    // 3. Only service 0x01 is implemented.
    if (request.data[1] != kServiceCurrentData) {
        return std::nullopt;
    }

    // 4. Answer the PID. Unsupported PIDs get no answer (J1979 behaviour).
    switch (request.data[2]) {
        case kPidSupported01To20:
            // Bitmap: PID n is bit (31 - (n-1)). Here: 0x05, 0x0C, 0x0D.
            return make_response(kPidSupported01To20, {0x08, 0x18, 0x00, 0x00});

        case kPidCoolantTemp:  // A - 40 = degC
            return make_response(kPidCoolantTemp, {clamp_u8(state.coolant_c + 40.0)});

        case kPidEngineRpm: {  // (256*A + B) / 4 = rpm, big-endian!
            const auto raw = static_cast<std::uint16_t>(
                std::clamp(std::round(state.engine_rpm * 4.0), 0.0, 65535.0));
            return make_response(kPidEngineRpm,
                                 {static_cast<std::uint8_t>(raw >> 8),
                                  static_cast<std::uint8_t>(raw & 0xFF)});
        }

        case kPidVehicleSpeed:  // A = km/h
            return make_response(kPidVehicleSpeed, {clamp_u8(state.speed_kmh)});

        default:
            return std::nullopt;
    }
}

}  // namespace obd
