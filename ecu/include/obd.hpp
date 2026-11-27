#pragma once

#include "signals.hpp"

#include <linux/can.h>

#include <optional>

// Minimal OBD-II (SAE J1979) responder: service 0x01 "show current data".
namespace obd {

constexpr canid_t kFunctionalRequestId = 0x7DF;  // "to all ECUs"
constexpr canid_t kPhysicalRequestId = 0x7E0;    // "to engine ECU #1"
constexpr canid_t kResponseId = 0x7E8;           // engine ECU #1 answers here

constexpr std::uint8_t kServiceCurrentData = 0x01;
constexpr std::uint8_t kPositiveResponseOffset = 0x40;  // 0x01 -> 0x41

constexpr std::uint8_t kPidSupported01To20 = 0x00;
constexpr std::uint8_t kPidCoolantTemp = 0x05;
constexpr std::uint8_t kPidEngineRpm = 0x0C;
constexpr std::uint8_t kPidVehicleSpeed = 0x0D;

// Returns the response frame, or std::nullopt if the request must be ignored
// (wrong ID, malformed, unsupported service or PID).
std::optional<can_frame> handle_request(const can_frame& request,
                                        const VehicleState& state);

}  // namespace obd
