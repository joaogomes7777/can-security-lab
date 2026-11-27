#include "signals.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>

namespace {

// physical -> raw:  raw = (physical - offset) / factor,
// rounded and clamped so it always fits in the signal's bits.
std::uint32_t to_raw(double physical, double factor, double offset,
                     std::uint32_t max_raw) {
    const double raw = std::round((physical - offset) / factor);
    return static_cast<std::uint32_t>(
        std::clamp(raw, 0.0, static_cast<double>(max_raw)));
}

// Writes a 16-bit value in Intel order: low byte first.
void put_u16_le(can_frame& frame, std::size_t pos, std::uint32_t value) {
    frame.data[pos] = static_cast<std::uint8_t>(value & 0xFF);
    frame.data[pos + 1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
}

can_frame make_frame(canid_t id, std::uint8_t len) {
    can_frame frame{};  // all bytes zeroed
    frame.can_id = id;
    frame.len = len;
    return frame;
}

}  // namespace

can_frame encode_heartbeat(std::uint8_t counter) {
    can_frame frame = make_frame(can_ids::kHeartbeat, 1);
    frame.data[0] = counter;
    return frame;
}

can_frame encode_vehicle_speed(const VehicleState& state) {
    can_frame frame = make_frame(can_ids::kVehicleSpeed, 2);
    put_u16_le(frame, 0, to_raw(state.speed_kmh, 0.01, 0.0, 0xFFFF));
    return frame;
}

can_frame encode_engine_data(const VehicleState& state) {
    can_frame frame = make_frame(can_ids::kEngineData, 3);
    put_u16_le(frame, 0, to_raw(state.engine_rpm, 0.25, 0.0, 0xFFFF));
    frame.data[2] = static_cast<std::uint8_t>(to_raw(state.coolant_c, 1.0, -40.0, 0xFF));
    return frame;
}

can_frame encode_door_status(const VehicleState& state) {
    can_frame frame = make_frame(can_ids::kDoorStatus, 1);
    std::uint8_t bits = 0;
    for (std::size_t i = 0; i < state.door_open.size(); ++i) {
        if (state.door_open[i]) {
            bits |= static_cast<std::uint8_t>(1U << i);  // bit i = door i
        }
    }
    if (state.locked) {
        bits |= 1U << 4;
    }
    frame.data[0] = bits;
    return frame;
}
