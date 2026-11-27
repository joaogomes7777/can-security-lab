#pragma once

#include <linux/can.h>

#include <array>
#include <cstdint>

// CAN IDs, must match dbc/vehicle.dbc.
namespace can_ids {
constexpr canid_t kHeartbeat = 0x100;
constexpr canid_t kVehicleSpeed = 0x123;
constexpr canid_t kEngineData = 0x124;
constexpr canid_t kDoorStatus = 0x130;
}  // namespace can_ids

// Physical state of the simulated vehicle.
struct VehicleState {
    double speed_kmh = 0.0;
    double engine_rpm = 800.0;
    double coolant_c = 20.0;
    std::array<bool, 4> door_open{};  // FL, FR, RL, RR; {} = all false
    bool locked = true;
};

// Each function builds one frame exactly as described in the DBC
// (Intel / little-endian byte order).
can_frame encode_heartbeat(std::uint8_t counter);
can_frame encode_vehicle_speed(const VehicleState& state);
can_frame encode_engine_data(const VehicleState& state);
can_frame encode_door_status(const VehicleState& state);
